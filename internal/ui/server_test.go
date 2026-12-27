package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/app"
	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
	"github.com/avazar/zaslon/internal/procs"
)

type noProcs struct{}

func (noProcs) List() ([]procs.Proc, error) { return nil, nil }
func (noProcs) Freeze(procs.Proc) error     { return nil }
func (noProcs) Resume(procs.Proc) error     { return nil }
func (noProcs) Close(procs.Proc) error      { return nil }
func (noProcs) Kill(procs.Proc) error       { return nil }

func startServer(t *testing.T) (*Server, PanelInfo, *guard.Guard) {
	t.Setenv("ZASLON_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	var probeID uint64
	g := guard.New(cfg, guard.Deps{Fingerprint: func() string { return "x" }, StartProbe: func(_ *config.Config, id uint64, _ guard.ProbePlan) func() { probeID = id; return nil },
		Procs: noProcs{}, SaveConfig: func(*config.Config) error { return nil }})
	g.Step(time.Now())
	g.HandleProbe(time.Now(), guard.ProbeResult{ID: probeID, IP: "64.137.54.87", Country: "NL", Votes: 2})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{G: g, Stats: app.LoadStats(), Version: "1.2.0"}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.WaitClosed() })
	info, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	return s, info, g
}

func TestConcurrentLanguageChangesAndReaders(t *testing.T) {
	old := config.DisplayLanguage()
	t.Cleanup(func() { config.SetDisplayLanguage(old) })
	s, _, g := startServer(t)
	var wg sync.WaitGroup
	for _, lang := range []string{"ru", "en"} {
		wg.Go(func() {
			raw, _ := json.Marshal(map[string]string{"language": lang})
			for range 25 {
				if err := s.settings(time.Now(), raw); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for range 25 {
			rec := httptest.NewRecorder()
			s.state(rec, nil)
			if !json.Valid(rec.Body.Bytes()) {
				t.Error("invalid panel state")
			}
			if T("cfg.error.t") == "" || Country("NL") == "" {
				t.Error("missing translation")
			}
			doc := config.Render(config.Default())
			if strings.Contains(doc, "# Zaslon - настройки") != strings.Contains(doc, "# Списки доменов") {
				t.Error("mixed comment languages in one document")
			}
		}
	})
	wg.Wait()
	if got, want := config.DisplayLanguage(), g.Snapshot(time.Now()).Config.Language; got != want {
		t.Fatalf("display language %s, persisted %s", got, want)
	}
}

func TestPanelThemeSetting(t *testing.T) {
	s, _, g := startServer(t)
	for _, theme := range []string{"dark", "light", "auto"} {
		raw, err := json.Marshal(map[string]string{"theme": theme})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.apply(action{Op: "settings", Settings: raw}); err != nil {
			t.Fatal(err)
		}
		if got := g.Snapshot(time.Now()).Config.Theme; got != theme {
			t.Fatalf("theme = %q, want %q", got, theme)
		}
	}
	if err := s.apply(action{Op: "settings", Settings: json.RawMessage(`{"theme":"unknown"}`)}); err == nil {
		t.Fatal("accepted unknown theme")
	}
}

func TestServerAuth(t *testing.T) {
	_, info, g := startServer(t)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// No token: refused.
	if r, _ := plain.Get(info.URL + "api/state"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	// Wrong token: refused.
	if r, _ := plain.Get(info.URL + "?t=nope"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	// DNS rebinding: a foreign Host header is refused even with the token.
	req, _ := http.NewRequest("GET", info.URL+"?t="+info.Token, nil)
	req.Host = "evil.example:80"
	if r, _ := plain.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign host: %d", r.StatusCode)
	}

	// The real flow: token in the URL -> cookie -> API works.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	r, err := c.Get(info.URL + "?t=" + info.Token)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("open panel: %v %d", err, r.StatusCode)
	}
	r, _ = c.Get(info.URL + "api/state")
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	if st["status"] != "ok" || st["ip"] != "64.137.54.87" {
		t.Fatalf("state: %v", st)
	}

	// A POST from another origin (a site the user visits) is refused even with the cookie.
	post := func(origin, body string) int {
		req, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode
	}
	if code := post("https://evil.example", `{"op":"pause","minutes":0}`); code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", code)
	}
	if g.Snapshot(time.Now()).Paused() {
		t.Fatal("cross-site post paused protection")
	}
	// From the panel itself it works.
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_country","value":"de"}`); code != 200 {
		t.Fatalf("panel post: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.Allow.Countries; len(got) != 1 || got[0] != "DE" {
		t.Fatalf("countries %v", got)
	}
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_ip","value":"not an ip"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ip accepted: %d", code)
	}
}
