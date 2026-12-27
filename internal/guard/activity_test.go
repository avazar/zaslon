package guard

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/config"
)

func TestExitChangesUseConfirmedChecksWithinOneFamily(t *testing.T) {
	h := newHarness(t, "0.0.0.0/0", "::/0")
	h.step(0)
	first := ProbeResult{IP: "192.0.2.1", Country: "KZ", Votes: 2, IP6: "2001:db8::1", Country6: "RU", Votes6: 2}
	second := ProbeResult{IP: "192.0.2.2", Country: "RU", Votes: 2, IP6: first.IP6, Country6: first.Country6, Votes6: 2}
	h.probeFull(first)
	split := second
	split.Others = []string{first.IP}
	h.probeFull(split)
	low := second
	low.Votes = 1
	h.probeFull(low)
	h.g.HandleProbe(h.now, ProbeResult{ID: 1, IP: second.IP, Country: "RU", Votes: 3})
	_, a := h.g.Diagnostics(h.now)
	if a.IPv4.Changes != 0 || a.IPv6.Changes != 0 || len(a.Checks) != 3 || !a.Checks[1].Conflict {
		t.Fatalf("conflicting, stale or low-quorum check counted: %+v", a)
	}
	for i, r := range []ProbeResult{second, first, second, first} {
		h.step(time.Second)
		h.probeFull(r)
		_, a = h.g.Diagnostics(h.now)
		if a.IPv4.Unstable() != (i == 3) || a.IPv4.CountryChanges != i+1 || a.IPv6.Unstable() {
			t.Fatal(i, a.IPv4, a.IPv6)
		}
	}
	for range 25 {
		h.probeFull(first)
	}
	_, a = h.g.Diagnostics(h.now)
	if !slices.Equal(a.IPv4.Countries, []string{"KZ", "RU"}) || len(a.Checks) != serviceHistory || !a.IPv4.Unstable() {
		t.Fatal(a)
	}
	_, a = h.g.Diagnostics(h.now.Add(activityWindow))
	if a.IPv4.Changes != 0 || a.IPv4.Unstable() || a.Freezes != 0 || a.Resumes != 0 {
		t.Fatal(a)
	}
}

func TestIPv6ChangesAndGeneralResultOnlyCountedOnce(t *testing.T) {
	h := newHarness(t, "0.0.0.0/0", "::/0")
	h.step(0)
	h.g.checkingDomains = true
	r := ProbeResult{ID: h.g.probeID, Part: GeneralMeasurement, IP: "192.0.2.1", Country: "KZ", Votes: 2, IP6: "2001:db8::1", Country6: "RU", Votes6: 2, Answers: []string{"192.0.2.1", "timeout"}}
	h.g.HandleProbe(h.now, r)
	h.g.HandleProbe(h.now, r)
	r.Part = CompleteProbe
	h.g.HandleProbe(h.now, r)
	r.Answers[0] = "changed"
	r.IP6, r.Country6 = "2001:db8::2", "KZ"
	r.IPv6Conflicting = true
	h.probeFull(r)
	_, a := h.g.Diagnostics(h.now)
	if len(a.Checks) != 2 || a.Checks[0].Answers[0] != r.IP || a.IPv6.Changes != 0 {
		t.Fatal(a)
	}
	r.IPv6Conflicting = false
	h.probeFull(r)
	_, a = h.g.Diagnostics(h.now)
	if a.IPv4.Changes != 0 || a.IPv6.CountryChanges != 1 {
		t.Fatal(a)
	}
}

func TestPermissionAuditTracksSaveWithoutDisturbingPolicyOnFailure(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probe("192.0.2.1", "KZ")
	add := func(c *config.Config) error { c.Allow.AddCountry("KZ"); return nil }
	change := PermissionEdit{Op: "add_country", Value: "KZ"}
	failure := errors.New("profile read only")
	h.g.d.SaveConfig = func(*config.Config) error { return failure }
	before := h.probes
	if err := h.g.EditPermission(h.now, change, add); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	s, a := h.g.Diagnostics(h.now)
	if a.LastEdit.Edit.Result != "failed" || a.LastEdit.Error == "" || h.probes != before || !s.Config.Allow.IsEmpty() || s.Frozen == 0 {
		t.Fatal(a.LastEdit, s.Status)
	}
	saves := 0
	h.g.d.SaveConfig = func(*config.Config) error { saves++; return nil }
	if err := h.g.EditPermission(h.now, change, add); err != nil {
		t.Fatal(err)
	}
	_, a = h.g.Diagnostics(h.now)
	check := a.LastEdit.CheckID
	if !a.Pending || a.LastEdit.Edit.Result != "saved" || check == 0 || check != h.g.probeID {
		t.Fatal(a)
	}
	if err := h.g.EditPermission(h.now, change, add); err != nil {
		t.Fatal(err)
	}
	_, a = h.g.Diagnostics(h.now)
	if a.LastEdit.Edit.Result != "unchanged" || saves != 1 || !a.Pending || h.probes != before+1 {
		t.Fatal(a, saves)
	}
	h.probe("192.0.2.1", "KZ")
	s, a = h.g.Diagnostics(h.now)
	if a.Pending || s.Frozen != 0 || a.Freezes == 0 || a.Resumes == 0 || !slices.ContainsFunc(s.History, func(e Event) bool { return e.Kind == EvResumed && e.CheckID == check }) {
		t.Fatal(s.History, a)
	}
}

func TestNetworkBurstDoesNotEraseDecisionTrail(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probe("192.0.2.1", "RU")
	for range historyLen + 10 {
		h.g.emit(h.now, Event{Kind: EvNetChanged, Details: []string{"interface=18"}})
	}
	s, a := h.g.Diagnostics(h.now)
	if len(s.History) != historyLen || s.History[0].Kind != EvNetChanged || len(a.Decisions) == 0 ||
		!slices.ContainsFunc(a.Decisions, func(e Event) bool { return e.Reason == IPNotAllowed }) {
		t.Fatal(a.Decisions)
	}
}
