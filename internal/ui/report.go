package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/avazar/zaslon/internal/app"
	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
	"github.com/avazar/zaslon/internal/procs"
)

var countryCode = regexp.MustCompile("^[A-Z]{2}$")

func reportCountry(cc string) string {
	if countryCode.MatchString(cc) {
		return cc
	}
	return "?"
}

func reportCountries(countries []string) string {
	if len(countries) == 0 {
		return "-"
	}
	var codes []string
	for _, cc := range countries {
		codes = append(codes, reportCountry(cc))
	}
	return strings.Join(codes, ",")
}

func reportRule(a config.Allow) string {
	nets := 0
	for _, ip := range a.IPs {
		if strings.Contains(ip, "/") {
			nets++
		}
	}
	return fmt.Sprintf("countries=%s IP=%d CIDR=%d", reportCountries(a.Countries), len(a.IPs)-nets, nets)
}

func reportApp(r *app.Report, name string) string {
	if name == "" {
		return "shared"
	}
	for _, p := range procs.Presets {
		if p.Name == name || p.ID == name {
			return p.ID
		}
	}
	return r.Alias("App", strings.ToLower(name))
}

func reportAddress(r *app.Report, ip, cc string, allow config.Allow) string {
	if ip == "" {
		return "-"
	}
	match := "outside"
	if allow.Matches(ip, cc) {
		match = "match"
	} else if cc == "" && len(allow.Countries) > 0 {
		match = "unknown"
	}
	return fmt.Sprintf("%s(%s) %s", r.Alias("IP", ip), reportCountry(cc), match)
}

func reportEndpoint(r *app.Report, endpoint string, defaults []string) string {
	if slices.Contains(defaults, endpoint) {
		if u, err := url.Parse(endpoint); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return r.Alias("Host", endpoint)
}

func reportServices(r *app.Report, c guard.IPCheck) {
	family := func(label string, services, answers, defaults []string) {
		var values []string
		for i, value := range answers {
			if i >= len(services) {
				break
			}
			switch value {
			case "error", "timeout", "family", "invalid":
			default:
				value = r.Alias("IP", value)
			}
			values = append(values, reportEndpoint(r, services[i], defaults)+"="+value)
		}
		if len(values) > 0 {
			r.Line("#%d %s %s", c.ID, label, strings.Join(values, " "))
		}
	}
	family("v4", c.Services, c.Answers, config.DefaultIPServices)
	family("v6", c.Services6, c.Answers6, config.DefaultIPv6Services)
}

func reportEvent(r *app.Report, e guard.Event) {
	var detail string
	switch e.Kind {
	case guard.EvPermission:
		edit := e.Edit
		// Localize only known operations. No error string or unvalidated input.
		value := ""
		switch edit.Op {
		case "add_ip", "remove_ip":
			value = r.Alias("IP", edit.Value)
		case "add_country", "remove_country":
			value = reportCountry(edit.Value)
		case "trust_network", "untrust_network":
			value = r.Alias("Network", edit.Value)
		}
		detail = strings.Join([]string{reportApp(r, edit.App), T("edit." + edit.Op), value, T("edit." + edit.Result)}, " ")
	case guard.EvIPChanged, guard.EvOnline:
		detail = r.Alias("IP", e.IP) + " (" + reportCountry(e.Country) + ")"
	case guard.EvOffline:
		detail = "offline"
	case guard.EvProcessError:
		detail = "process error"
	case guard.EvFrozen, guard.EvHoldReason, guard.EvResumed, guard.EvDomainCheck:
		var names []string
		for _, name := range e.Apps {
			names = append(names, reportApp(r, name))
		}
		kind := map[guard.EventKind]string{guard.EvFrozen: "pause", guard.EvHoldReason: "held", guard.EvResumed: "resume", guard.EvDomainCheck: "domain"}[e.Kind]
		detail = strings.TrimSpace(kind + " " + strings.Join(names, ",") + " " + reasonKey(e.Reason))
		for _, p := range e.Problems {
			if slices.Contains([]string{"timeout", "error", "http", "denied", "country", "missing", "expired", "no_address"}, p.Code) {
				detail += " " + r.Alias("Host", p.Endpoint) + " " + p.Code
			}
		}
	default:
		return
	}
	if e.CheckID != 0 {
		detail = fmt.Sprintf("#%d %s", e.CheckID, detail)
	}
	r.Line("%s %s", e.At.Local().Format("15:04:05"), detail)
}

// Use only typed state, whitelisted constants and report-local aliases.
// No raw network details, command lines, log tails, URLs or process errors.
func reportBody(version string, s guard.Snapshot, a guard.Activity) string {
	var r app.Report
	cfg := s.Config
	if config.DisplayLanguage() == "en" {
		r.Line("**What did you do, what did you expect, and what happened?**\n\n**Diagnostics**\n```")
	} else {
		r.Line("**Что вы сделали, чего ожидали и что произошло?**\n\n**Диагностика**\n```")
	}
	r.Line("Zaslon %s · %s/%s", version, runtime.GOOS, runtime.GOARCH)
	if s.Reason != guard.NoReason {
		r.Line("%s", reasonText(s.Reason))
	}
	_, trusted := cfg.Trusted(s.NetID)
	r.Line("status=%s trusted=%t checking=%t errors=%d", panelStatus(s), trusted, s.Checking, len(s.Errors))
	r.Line("\n%s", T("edit.shared"))
	r.Line("shared %s", reportRule(cfg.Allow))
	dns := cfg.DNSCheck
	if !slices.Contains([]string{"warn", "block", "off"}, dns) {
		dns = "?"
	}
	r.Line("DNS=%s alert=%t IPv6=%t ignoreMissing4=%t ignoreMissing6=%t", dns, s.DNSLeak, cfg.CheckIPv6, cfg.IPUnavailableAction == config.IgnoreFailure, cfg.IPv6UnavailableAction == config.IgnoreFailure)
	if len(a.Checks) > 0 {
		last := a.Checks[len(a.Checks)-1]
		r.Line("#%d %s", last.ID, last.At.Local().Format("15:04:05"))
	}
	r.Line("IPv4 %s votes=%d/%d need=%d conflict=%t", reportAddress(&r, s.IP, s.Country, cfg.Allow), s.Votes, len(cfg.IPServices), cfg.Need(), len(s.Others) > 0)
	if cfg.CheckIPv6 {
		r.Line("IPv6 %s votes=%d/%d need=%d unknown=%t conflict=%t", reportAddress(&r, s.IP6, s.Country6, cfg.Allow), s.Votes6, len(cfg.IPv6Services), cfg.Need6(), s.IPv6Unknown, s.IPv6Conflicting)
	}
	r.Line("\n15 min · pause=%d resume=%d", a.Freezes, a.Resumes)
	for i, stat := range []guard.ExitStats{a.IPv4, a.IPv6} {
		if i == 0 || cfg.CheckIPv6 {
			r.Line("%s IP changes=%d country changes=%d (%s)", []string{"v4", "v6"}[i], stat.Changes, stat.CountryChanges, reportCountries(stat.Countries))
		}
	}
	// Keep the most recent action even after the bounded event history rolls.
	if a.LastEdit.ID != 0 {
		reportEvent(&r, a.LastEdit)
	}
	r.Line("\napps=%d frozen=%d", len(procs.Targets(cfg)), s.Frozen)
	for _, gr := range s.Groups {
		rule, own := cfg.AppRules[gr.Key]
		scope := "shared"
		if own {
			scope = "own " + reportRule(rule)
		} else {
			rule = cfg.Allow
		}
		for _, name := range gr.Apps {
			reason := ""
			if gr.Reason != guard.NoReason {
				reason = " · " + reasonText(gr.Reason)
			}
			r.Line("%s %s running=%t frozen=%d domains=%t%s", reportApp(&r, name), scope, slices.Contains(gr.Running, name), s.FrozenApps[appID(name)], cfg.DomainCheckEnabled(gr.Key), reason)
		}
		for _, d := range gr.Domains {
			v4, v6 := reportAddress(&r, d.IP, d.Country, rule), reportAddress(&r, d.IP6, d.Country6, rule)
			if d.Timeout {
				v4 = "timeout"
			} else if d.Error != "" {
				v4 = "error"
			}
			if d.IPv6Timeout {
				v6 = "timeout"
			} else if d.IPv6Error != "" {
				v6 = "error"
			}
			r.Line("  %s v4=%s v6=%s", reportEndpoint(&r, d.Endpoint, config.DefaultDomains(gr.Key)), v4, v6)
		}
	}
	if len(a.Checks) > 0 {
		reportServices(&r, a.Checks[len(a.Checks)-1])
	}
	seen := map[uint64]bool{a.LastEdit.ID: true}
	for i := len(a.Decisions) - 1; i >= 0; i-- {
		e := a.Decisions[i]
		if !seen[e.ID] {
			reportEvent(&r, e)
			seen[e.ID] = true
		}
	}
	for i := len(s.History) - 1; i >= 0; i-- {
		if e := s.History[i]; !seen[e.ID] || e.ID == 0 {
			reportEvent(&r, e)
		}
	}
	for i := len(a.Checks) - 2; i >= 0 && i >= len(a.Checks)-4; i-- {
		reportServices(&r, a.Checks[i])
	}
	return r.Body()
}

func appID(name string) string {
	for _, p := range procs.Presets {
		if p.Name == name {
			return p.ID
		}
	}
	return strings.ToLower(name)
}

// A running panel is focused by OpenPanel, so both new and existing windows
// pick up the tray's request on their next local state refresh.
func (s *Server) RequestReport() {
	s.reportRequested.Store(true)
	OpenPanel()
}

func (s *Server) previewReport(w http.ResponseWriter, _ *http.Request) {
	s.reportRequested.Store(false)
	snap, activity := s.G.Diagnostics(time.Now())
	body := reportBody(s.Version, snap, activity)
	s.reportMu.Lock()
	s.reportDraft = body
	s.reportMu.Unlock()
	writeJSON(w, map[string]string{"body": body})
}
