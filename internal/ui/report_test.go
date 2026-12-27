package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/avazar/zaslon/internal/app"
	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
)

func TestReportUsesOnlyPublicFieldsAndCorrelatesMeasurements(t *testing.T) {
	const (
		ip       = "192.0.2.10"
		other    = "198.51.100.55"
		v6       = "2001:db8:0:1::4"
		custom   = "PrivateBrowser"
		endpoint = "https://private.api.example/cdn-cgi/trace"
		mac      = "5c:62:8b:c0:3e:c6"
	)
	cfg := config.Default()
	cfg.Allow = config.Allow{Countries: []string{"KZ"}, IPs: []string{"10.0.0.0/8"}}
	cfg.CustomApps = []config.CustomApp{{Name: custom, Match: []string{"C:/Users/secret/profile"}}}
	cfg.Apps = []string{"claude"}
	cfg.AppRules = map[string]config.Allow{"privatebrowser": {IPs: []string{ip}}}
	cfg.DomainChecksEnabled["privatebrowser"] = true
	cfg.TrustedNetworks = []config.TrustedNetwork{{Name: "private-wifi", ID: mac}}
	s := guard.Snapshot{Config: cfg, IP: ip, Country: "KZ", IP6: v6, Country6: "RU", Votes: 3, Status: guard.Suspect, Reason: guard.IPv6Leak,
		Frozen: 2, FrozenApps: map[string]int{"claude": 2}, NetID: mac, Network: "private-wifi",
		DNS: "10.1.1.1", Errors: []string{"C:/Users/secret/zaslon.log"}, RouteProxy: "proxy-secret",
		Groups: []guard.GroupState{
			{Apps: []string{"Claude"}, Running: []string{"Claude"}, Frozen: 2, Reason: guard.IPv6Leak},
			{Key: "privatebrowser", Apps: []string{custom}, Domains: []guard.DomainResult{{Endpoint: endpoint, IP: ip, Country: "KZ", IPv6Error: "private failure"}}},
		},
		History: []guard.Event{
			{ID: 1, Kind: guard.EvIPChanged, IP: other, Country: "RU"},
			{ID: 2, Kind: guard.EvHoldReason, Apps: []string{custom}, Reason: guard.DomainIPNotAllowed, Problems: []guard.CheckProblem{{Endpoint: endpoint, Code: "denied", Info: other}}},
			{ID: 3, Kind: guard.EvNetChanged, Details: []string{strings.Repeat("tun_incy interface=18 ", 500)}},
			{ID: 4, Kind: guard.EvProcessError, Error: "C:/Users/secret/config.yaml"},
		},
	}
	a := guard.Activity{Freezes: 4, Resumes: 3, IPv4: guard.ExitStats{Changes: 8, CountryChanges: 8, Countries: []string{"KZ", "RU"}},
		LastEdit: guard.Event{ID: 5, Kind: guard.EvPermission, Edit: guard.PermissionEdit{Op: "add_ip", App: "privatebrowser", Value: ip, Result: "saved"}},
		Checks:   []guard.IPCheck{{ID: 7, Services: []string{config.DefaultIPServices[0], "https://private/token?key=secret"}, Answers: []string{ip, other}, Services6: []string{config.DefaultIPv6Services[0]}, Answers6: []string{"2001:db8:0:1:0:0:0:4"}}},
	}
	for _, lang := range []string{"ru", "en"} {
		old := config.DisplayLanguage()
		config.SetDisplayLanguage(lang)
		body := reportBody("1.4.5", s, a)
		config.SetDisplayLanguage(old)
		for _, raw := range []string{ip, other, "2001:", "private", "secret", mac, "tun_incy", "10.0.", "10.1.", "interface="} {
			if strings.Contains(strings.ToLower(body), raw) {
				t.Fatalf("exposed %q in %s", raw, body)
			}
		}
		for _, expected := range []string{"IP-1(KZ) match", "IP-2(RU) outside", "IP-3 (RU)", "api.ipify.org=IP-1", "api6.ipify.org=IP-2", "Host-1", "App-1", "claude shared", "frozen=2", "CIDR=1", "country changes=8", "pause=4 resume=3"} {
			if !strings.Contains(body, expected) {
				t.Fatalf("missing %q in %s", expected, body)
			}
		}
		u, err := url.Parse(app.ReportURL(body))
		if err != nil || u.Query().Get("body") != body || u.Host != "github.com" || !utf8.ValidString(body) || len(u.String()) > 7600 {
			t.Fatal(u, err)
		}
	}
}

func TestReportPreviewIsLocalAndDraftCannotBeSubstituted(t *testing.T) {
	s, _, _ := startServer(t)
	s.reportRequested.Store(true)
	w := httptest.NewRecorder()
	s.previewReport(w, httptest.NewRequest(http.MethodPost, "/api/report/preview", nil))
	var draft struct{ Body string }
	if err := json.Unmarshal(w.Body.Bytes(), &draft); err != nil || draft.Body == "" || s.reportRequested.Load() || strings.Contains(draft.Body, "64.137.54.87") {
		t.Fatal(draft, err)
	}
	for _, action := range []action{{Op: "report"}, {Op: "open_report"}, {Op: "open_report", Value: draft.Body + "other"}} {
		if s.apply(action) == nil {
			t.Fatal("unreviewed report accepted")
		}
	}
}

func TestPermissionNoticeAndLocalHistory(t *testing.T) {
	old := config.DisplayLanguage()
	config.SetDisplayLanguage("ru")
	defer func() { config.SetDisplayLanguage(old) }()
	c := config.Default()
	c.AppRules = map[string]config.Allow{"claude": {Countries: []string{"KZ"}}}
	event := guard.Event{ID: 1, Kind: guard.EvPermission, At: time.Now(), CheckID: 17, Edit: guard.PermissionEdit{Op: "add_country", Value: "KZ", Result: "saved", Current: true}}
	s := guard.Snapshot{Config: c, IP: "192.0.2.1", Country: "RU", IP6: "2001:db8::1", Country6: "RU", FrozenApps: map[string]int{"claude": 1},
		Groups: []guard.GroupState{{Key: "claude", Apps: []string{"Claude"}, Frozen: 1, Reason: guard.IPv6Leak}}}
	a := guard.Activity{LastEdit: event, Pending: true}
	body := func() string {
		b, err := json.Marshal(permissionNotice(s, a))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !strings.Contains(body(), "повторная проверка") || strings.Contains(body(), "IPv6") {
		t.Fatal(body())
	}
	a.Pending = false
	oldFlags := useFlags
	defer func() { useFlags = oldFlags }()
	for _, display := range []struct {
		flags   bool
		country string
	}{{false, "Россия (RU)"}, {true, "🇷🇺 Россия"}} {
		useFlags = display.flags
		got := body()
		for _, want := range []string{"Сохранено", "собственные", "Claude", "другая страна", "IPv6", display.country, "KZ"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %s in %s", want, got)
			}
		}
	}
	s.Groups[0].Issues = []guard.DomainIssue{{Endpoint: "https://service.example/cdn-cgi/trace", Reason: guard.DomainUnconfirmed, Timeout: true}}
	if !strings.Contains(body(), "service.example") {
		t.Fatal(body())
	}
	if msg := logMessage(event); !strings.Contains(msg, "check=17") || !strings.Contains(msg, "KZ") || !strings.Contains(msg, "Сохранено") {
		t.Fatal(msg)
	}
	event.Edit.Result = "failed"
	event.Error = "read only"
	if msg := logMessage(event); !strings.Contains(msg, "read only") || strings.Contains(msg, "Сохранено") {
		t.Fatal(msg)
	}
}

func TestLocalServiceHistoryHidesCredentialsAndKeepsDisagreementSeparate(t *testing.T) {
	a := guard.Activity{Checks: []guard.IPCheck{{ID: 17, Services: []string{"https://user:pass@example.org/secret", "https://other.example"}, Answers: []string{"192.0.2.1", "198.51.100.2"}, Conflict: true}}}
	raw, _ := json.Marshal(serviceChecks(a))
	text := string(raw)
	if strings.Contains(text, "pass") || strings.Contains(text, "secret") || !strings.Contains(text, "example.org") || !strings.Contains(text, "192.0.2.1") || !strings.Contains(text, "198.51.100.2") || len(exitWarnings(a)) != 0 {
		t.Fatal(text)
	}
	a.IPv4.CountryChanges = 4
	if len(exitWarnings(a)) != 1 {
		t.Fatal("warning missing")
	}
}
