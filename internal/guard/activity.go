package guard

import (
	"reflect"
	"slices"
	"time"

	"github.com/avazar/zaslon/internal/config"
)

const (
	activityWindow = 15 * time.Minute
	serviceHistory = 20
)

// IPCheck contains one accepted general measurement, including failed services.
// Service lists are from that check, even if the user later edits the config.
type IPCheck struct {
	ID                         uint64
	At                         time.Time
	Services, Services6        []string
	Answers, Answers6          []string
	Votes, Votes6              int
	Conflict, Conflict6        bool
	IP, Country, IP6, Country6 string
}

type ExitStats struct {
	Changes, CountryChanges int
	Countries               []string
}

func (s ExitStats) Unstable() bool { return s.CountryChanges >= 4 }

type Activity struct {
	LastEdit         Event
	Decisions        []Event
	Pending          bool
	Checks           []IPCheck
	IPv4, IPv6       ExitStats
	Freezes, Resumes int
}

type change struct {
	at       time.Time
	from, to string
}

type exitHistory struct {
	at      time.Time
	ip, cc  string
	changes []change
}

func (h *exitHistory) observe(now time.Time, ip, cc string) {
	h.prune(now)
	if ip == "" {
		return
	}
	if h.ip != "" && ip != h.ip && now.Sub(h.at) <= activityWindow {
		h.changes = append(h.changes, change{now, h.cc, cc})
	}
	if ip != h.ip || cc != "" {
		h.cc = cc
	}
	h.ip, h.at = ip, now
}

func (h *exitHistory) prune(now time.Time) {
	for len(h.changes) > 0 && now.Sub(h.changes[0].at) >= activityWindow {
		h.changes = h.changes[1:]
	}
}

func (h *exitHistory) recent(now time.Time) (s ExitStats) {
	h.prune(now)
	s.Changes = len(h.changes)
	for _, c := range h.changes {
		if c.from == "" || c.to == "" || c.from == c.to {
			continue
		}
		s.CountryChanges++
		for _, cc := range []string{c.from, c.to} {
			if !slices.Contains(s.Countries, cc) {
				s.Countries = append(s.Countries, cc)
			}
		}
	}
	return s
}

type pauseCounts struct {
	at              time.Time
	frozen, resumed int
}

type activity struct {
	lastEdit  Event
	decisions []Event
	checks    []IPCheck
	v4, v6    exitHistory
	pauses    []pauseCounts
}

// Keep the decision trail independent of route-change bursts and repeated
// service errors. The full local history still contains all event types.
func (a *activity) recordDecision(e Event) {
	switch e.Kind {
	case EvPermission:
		a.lastEdit = e
	case EvFrozen, EvHoldReason, EvResumed, EvProcessError:
	default:
		return
	}
	if len(a.decisions) == 12 {
		a.decisions = a.decisions[1:]
	}
	a.decisions = append(a.decisions, e)
}

func (a *activity) countPause(now time.Time, freeze bool) {
	for len(a.pauses) > 0 && now.Sub(a.pauses[0].at) >= activityWindow {
		a.pauses = a.pauses[1:]
	}
	if len(a.pauses) == 0 || a.pauses[len(a.pauses)-1].at.Unix() != now.Unix() {
		a.pauses = append(a.pauses, pauseCounts{at: now})
	}
	p := &a.pauses[len(a.pauses)-1]
	if freeze {
		p.frozen++
	} else {
		p.resumed++
	}
}

func (g *Guard) recordGeneral(now time.Time, r ProbeResult) {
	a := &g.activity
	check := IPCheck{
		ID: r.ID, At: now, IP: r.IP, Country: r.Country, IP6: r.IP6, Country6: r.Country6,
		Services: slices.Clone(g.cfg.IPServices), Services6: slices.Clone(g.cfg.IPv6Services),
		Answers: slices.Clone(r.Answers), Answers6: slices.Clone(r.Answers6),
		Votes: r.Votes, Votes6: r.Votes6, Conflict: len(r.Others) > 0, Conflict6: r.IPv6Conflicting,
	}
	if len(a.checks) == serviceHistory {
		a.checks = a.checks[1:]
	}
	a.checks = append(a.checks, check)
	// Never infer a switch from the winning vote of a split poll.
	if r.Err == nil && !check.Conflict && r.Votes >= g.cfg.Need() {
		a.v4.observe(now, r.IP, r.Country)
	}
	if g.cfg.CheckIPv6 && !check.Conflict6 && !r.IPv6Unknown && r.Votes6 >= g.cfg.Need6() {
		a.v6.observe(now, r.IP6, r.Country6)
	}
}

// Diagnostics takes one consistent snapshot on demand. The enforcement loop
// never needs to format or copy the service history.
func (g *Guard) Diagnostics(now time.Time) (Snapshot, Activity) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := &g.activity
	out := Activity{Checks: slices.Clone(a.checks), IPv4: a.v4.recent(now), IPv6: a.v6.recent(now), Pending: !g.verified}
	out.Decisions = slices.Clone(a.decisions)
	if now.Sub(a.lastEdit.At) < 2*time.Minute {
		out.LastEdit = a.lastEdit
	}
	for _, p := range a.pauses {
		if now.Sub(p.at) < activityWindow {
			out.Freezes += p.frozen
			out.Resumes += p.resumed
		}
	}
	return g.snapshot(now), out
}

// PermissionEdit describes a panel action, independently of any later check.
// Value and App are local diagnostics and must never be copied into a public report.
type PermissionEdit struct {
	Op, App, Value, Result string
	Current, IPv6          bool
}

// EditPermission serializes validation, persistence and the audit record with
// policy changes. A duplicate or failed write never invalidates a running check.
func (g *Guard) EditPermission(now time.Time, edit PermissionEdit, apply func(*config.Config) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	return g.editPermission(now, edit, apply)
}

func (g *Guard) editPermission(now time.Time, edit PermissionEdit, apply func(*config.Config) error) error {
	c := g.cfg.Clone()
	e := Event{Kind: EvPermission}
	err := apply(c)
	switch {
	case err != nil:
		edit.Result, edit.Value = "invalid", ""
	case reflect.DeepEqual(c, g.cfg):
		edit.Result = "unchanged"
	default:
		if err = g.persist(c); err != nil {
			edit.Result = "failed"
		} else {
			edit.Result = "saved"
			before := g.probeID
			g.apply(now, c)
			if g.probeID != before {
				e.CheckID = g.probeID
			}
		}
	}
	if err != nil {
		e.Error = DiagnosticText(err.Error())
	}
	edit.Value = DiagnosticText(edit.Value)
	e.Edit = edit
	g.emit(now, e)
	return err
}
