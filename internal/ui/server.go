package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/avazar/zaslon/internal/app"
	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
	"github.com/avazar/zaslon/internal/procs"
)

//go:embed panel
var panelFiles embed.FS

// PanelIconICO is the approved small-icon artwork used by the web and native panel.
func PanelIconICO() []byte {
	b, _ := panelFiles.ReadFile("panel/favicon.ico")
	return b
}

// Server is the local API behind the Zaslon panel. It listens on 127.0.0.1 only,
// and every request needs the random token from panel.json (readable by the user
// only), so neither another site in a browser nor another user can reach it.
type Server struct {
	G       *guard.Guard
	Stats   *app.Stats
	Version string
	// Optional hooks the tray provides.
	UpdateAvailable   func() string
	InstallUpdate     func()
	StartPauseCapture func() error
	PauseCaptureState func() string

	token           string
	addr            string
	panelMu         sync.Mutex
	languageMu      sync.Mutex
	panel           *panelLease
	closed          chan struct{}
	routes          routeStore
	ipCacheMu       sync.Mutex
	reportRequested atomic.Bool
	reportMu        sync.Mutex
	reportDraft     string
}

const cookieName = "zaslon"

// PanelInfo is what `zaslon panel` reads to find the server.
type PanelInfo struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func panelInfoPath() string { return filepath.Join(app.Dir(), "panel.json") }

// ReadPanelInfo returns the address of the running Zaslon's panel.
func ReadPanelInfo() (PanelInfo, error) {
	var p PanelInfo
	b, err := os.ReadFile(panelInfoPath())
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

// Start listens on a random local port and serves until ctx ends.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		ln.Close()
		return err
	}
	s.token = hex.EncodeToString(b)
	s.addr = ln.Addr().String()
	info, _ := json.Marshal(PanelInfo{URL: "http://" + s.addr + "/", Token: s.token})
	infoPath := panelInfoPath() // capture this profile; test/env changes must not redirect cleanup
	if err := os.WriteFile(infoPath, info, 0o600); err != nil {
		ln.Close()
		return err
	}

	mux := http.NewServeMux()
	static, _ := fs.Sub(panelFiles, "panel")
	mux.Handle("GET /", http.FileServer(http.FS(static)))
	mux.HandleFunc("GET /api/panel-session", func(w http.ResponseWriter, r *http.Request) { s.panelSession(ctx, w, r) })
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("GET /api/countries", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, countryList()) })
	mux.HandleFunc("POST /api/do", s.do)
	mux.HandleFunc("POST /api/report/preview", s.previewReport)
	mux.HandleFunc("GET /api/routes", s.routeView)
	mux.HandleFunc("POST /api/routes/check", s.runRoutes)
	mux.HandleFunc("POST /api/routes/compare", s.compareRoutes)
	mux.HandleFunc("GET /api/routes/ip", s.cachedIP)
	mux.HandleFunc("POST /api/routes/ip", s.lookupIP)

	srv := &http.Server{Handler: s.guardRequest(mux), ReadHeaderTimeout: 5 * time.Second}
	s.closed = make(chan struct{})
	go func() {
		defer close(s.closed)
		<-ctx.Done()
		_ = os.Remove(infoPath)
		_ = srv.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// Called before releasing the profile lock during a normal shutdown.
func (s *Server) WaitClosed() {
	if s.closed != nil {
		<-s.closed
	}
}

// guardRequest checks the Host (against DNS rebinding), the token, and for
// POSTs the Origin (against cross-site requests).
func (s *Server) guardRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && s.tokenOK(t) {
			// First open: trade the token in the URL for a cookie and drop it from the address.
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !s.tokenOK(c.Value) {
			http.Error(w, "Откройте панель из меню Zaslon. Open the panel from the Zaslon menu.", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Origin") != "http://"+s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- state ----

type countryJSON struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Flag string `json:"flag"`
}

func countryOf(cc string) *countryJSON {
	if cc == "" {
		return nil
	}
	return &countryJSON{Code: cc, Name: CountryName(cc), Flag: Flag(cc)}
}

type ruleJSON struct {
	IPs       []string      `json:"ips"`
	Countries []countryJSON `json:"countries"`
}

func ruleOf(a config.Allow) ruleJSON {
	r := ruleJSON{IPs: append([]string{}, a.IPs...), Countries: []countryJSON{}}
	for _, cc := range a.Countries {
		r.Countries = append(r.Countries, *countryOf(cc))
	}
	return r
}

type appJSON struct {
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	Custom              bool                 `json:"custom"`
	Match               []string             `json:"match,omitempty"`
	Enabled             bool                 `json:"enabled"`
	Running             bool                 `json:"running"`
	Frozen              int                  `json:"frozen"`
	Status              string               `json:"status"`
	Rule                *ruleJSON            `json:"rule"`
	Domains             []string             `json:"domains"`
	DefaultDomains      []string             `json:"defaultDomains"`
	ServiceHosts        []string             `json:"serviceHosts,omitempty"`
	DomainChecksEnabled bool                 `json:"domainChecksEnabled"`
	Measurements        []guard.DomainResult `json:"measurements"`
	DomainIssue         string               `json:"domainIssue,omitempty"`
	Reason              string               `json:"reason"`
	Warnings            []string             `json:"warnings"`
}

func panelStatus(s guard.Snapshot) string {
	if len(s.Errors) != 0 {
		return "error"
	}
	if s.Paused() {
		return "paused"
	}
	if s.Status == guard.OK && len(s.Warnings) > 0 {
		return "warning"
	}
	return [...]string{"starting", "ok", "frozen", "blocked"}[s.Status]
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	snap, activity := s.G.Diagnostics(now)
	cfg := snap.Config
	running := map[string]bool{}
	for _, p := range snap.Running {
		running[p.AppID] = true
	}
	groupStatus := map[string]string{}
	groupReason := map[string]string{}
	groupIssue := map[string]string{}
	measurements := map[string][]guard.DomainResult{}
	groupWarnings := map[string][]string{}
	var warnings []map[string]any
	for _, warning := range snap.Warnings {
		warnings = append(warnings, map[string]any{"reason": reasonKey(warning.Reason), "apps": warning.Apps})
	}
	for _, gr := range snap.Groups {
		st := [...]string{"starting", "ok", "frozen", "blocked"}[gr.Status]
		if gr.Status == guard.OK && len(gr.Warnings) > 0 {
			st = "warning"
		}
		if len(snap.Errors) != 0 {
			st = "error"
		}
		for _, a := range gr.Apps {
			groupStatus[a] = st
			groupReason[a] = reasonKey(gr.Reason)
			groupIssue[a] = domainIssueList(gr.Issues)
			measurements[a] = gr.Domains
			for _, warning := range gr.Warnings {
				groupWarnings[a] = append(groupWarnings[a], reasonKey(warning))
			}
		}
	}
	var apps []appJSON
	for _, p := range procs.Presets {
		a := appJSON{ID: p.ID, Name: p.Name, Enabled: slices.Contains(cfg.Apps, p.ID), Running: running[p.ID], Frozen: snap.FrozenApps[p.ID], Status: groupStatus[p.Name]}
		a.Domains = cfg.DomainChecks[p.ID]
		a.DefaultDomains = config.DefaultDomains(p.ID)
		a.ServiceHosts = p.ServiceHosts
		a.DomainChecksEnabled = cfg.DomainCheckEnabled(p.ID)
		a.Measurements = measurements[p.Name]
		a.Reason = groupReason[p.Name]
		a.DomainIssue = groupIssue[p.Name]
		a.Warnings = groupWarnings[p.Name]
		if r, ok := cfg.AppRules[p.ID]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	for _, c := range cfg.CustomApps {
		id := strings.ToLower(c.Name)
		a := appJSON{ID: id, Name: c.Name, Custom: true, Match: c.Match, Enabled: true, Running: running[id], Frozen: snap.FrozenApps[id], Status: groupStatus[c.Name]}
		a.Domains = cfg.DomainChecks[id]
		a.DomainChecksEnabled = cfg.DomainCheckEnabled(id)
		a.Measurements = measurements[c.Name]
		a.Reason = groupReason[c.Name]
		a.DomainIssue = groupIssue[c.Name]
		a.Warnings = groupWarnings[c.Name]
		if r, ok := cfg.AppRules[id]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	var hist []map[string]any
	for i := len(snap.History) - 1; i >= 0; i-- {
		e := snap.History[i]
		details := eventDetails(e)
		if e.Repeats > 0 {
			details = append(details, e.FirstAt.Local().Format("02.01 15:04:05")+" → "+e.At.Local().Format("02.01 15:04:05"))
		}
		kind := eventKind(e.Kind)
		if e.Kind == guard.EvPermission && e.Error != "" {
			kind = "bad"
		}
		hist = append(hist, map[string]any{"id": e.ID, "time": e.At.Local().Format("15:04:05"), "date": e.At.Local().Format("02.01"),
			"text": eventMessage(e, false), "details": details, "kind": kind})
	}
	var trusted []map[string]any
	for _, n := range cfg.TrustedNetworks {
		trusted = append(trusted, map[string]any{"name": n.Name, "id": n.ID, "current": n.ID == snap.NetID})
	}
	update := ""
	if s.UpdateAvailable != nil {
		update = s.UpdateAvailable()
	}
	pausedUntil := ""
	if snap.Paused() {
		if snap.PausedUntil.Sub(now) > 24*time.Hour {
			pausedUntil = "forever"
		} else {
			pausedUntil = snap.PausedUntil.Format("15:04")
		}
	}
	pauseCapture := ""
	if s.PauseCaptureState != nil {
		pauseCapture = s.PauseCaptureState()
	}
	writeJSON(w, map[string]any{
		"permissionNotice": permissionNotice(snap, activity),
		"exitWarnings":     exitWarnings(activity),
		"serviceChecks":    serviceChecks(activity),
		"reportRequested":  s.reportRequested.Load(),
		"pauseCapture":     pauseCapture,
		"lang":             config.DisplayLanguage(), "goos": runtime.GOOS, "version": s.Version,
		"status": panelStatus(snap), "statusText": StatusLine(snap), "reason": reasonKey(snap.Reason),
		"paused": snap.Paused(), "pausedUntil": pausedUntil,
		"ip": snap.IP, "country": countryOf(snap.Country), "domainCountry": countryOf(snap.DomainCountry), "ip6": snap.IP6, "country6": countryOf(snap.Country6), "ipv6Unknown": snap.IPv6Unknown,
		"others": snap.Others, "offline": snap.Offline, "allowedNow": snap.Allowed(), "errors": snap.Errors,
		"warnings": warnings, "ipv6Conflicting": snap.IPv6Conflicting,
		"dns": snap.DNS, "dnsCountry": countryOf(snap.DNSCountry), "dnsLeak": snap.DNSLeak,
		"netId": snap.NetID, "network": snap.Network, "trusted": trusted,
		"apps": apps, "allow": ruleOf(cfg.Allow),
		"settings": map[string]any{
			"domain_check_interval": int(cfg.DomainCheckInterval.D().Seconds()), "check_interval": int(cfg.CheckInterval.D().Seconds()), "min_agree": cfg.MinAgree,
			"check_ipv6": cfg.CheckIPv6, "dns_check": cfg.DNSCheck, "notifications": cfg.Notifications,
			"ip_unavailable_action": cfg.IPUnavailableAction, "ipv6_unavailable_action": cfg.IPv6UnavailableAction,
			"menubar": cfg.MenuBar, "update_check": cfg.UpdateCheck, "language": cfg.Language, "theme": cfg.Theme,
		},
		"autostart": app.AutostartEnabled(),
		"stats":     map[string]any{"days": s.Stats.Last(14, now), "total": s.Stats.Total(), "session": snap.Counters},
		"history":   hist,
		"update":    update,
		"paths":     map[string]string{"config": app.ConfigPath(), "log": app.LogPath()},
	})
}

func reasonKey(r guard.Reason) string {
	return [...]string{"", "net", "ip", "offline", "v6", "unconf", "dns", "v6unknown", "domain_unknown", "domain_ip", "parent_policy", "v6conflict", "app_check_pending", "settings_changed", "country_unknown", "country6_unknown"}[r]
}

func eventKind(k guard.EventKind) string {
	switch k {
	case guard.EvFrozen, guard.EvHoldReason, guard.EvDNSLeak, guard.EvDomainCheck:
		return "warn"
	case guard.EvBlocked, guard.EvKilledNew, guard.EvOffline:
		return "bad"
	case guard.EvResumed, guard.EvUnblocked, guard.EvAutoAllowed, guard.EvAllowedIP, guard.EvAllowedCountry, guard.EvTrusted, guard.EvOnline:
		return "good"
	}
	return "info"
}

// ---- actions ----

type action struct {
	Current   bool            `json:"current"`
	IPv6      bool            `json:"ipv6"`
	Op        string          `json:"op"`
	Value     string          `json:"value"`
	App       string          `json:"app"`
	Minutes   int             `json:"minutes"`
	IPs       []string        `json:"ips"`
	Countries []string        `json:"countries"`
	Settings  json.RawMessage `json:"settings"`
	Domains   []string        `json:"domains"`
	Enabled   *bool           `json:"enabled"`
}

func knownApp(c *config.Config, id string) bool {
	if config.IsPresetID(id) {
		return true
	}
	for _, a := range c.CustomApps {
		if strings.ToLower(a.Name) == id {
			return true
		}
	}
	return false
}

func (s *Server) do(w http.ResponseWriter, r *http.Request) {
	var a action
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&a); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.apply(a); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) apply(a action) error {
	now := time.Now()
	g := s.G
	switch a.Op {
	case "capture_next_pause":
		if s.StartPauseCapture == nil {
			return errors.New("pause diagnostics unavailable")
		}
		return s.StartPauseCapture()
	case "allow_current_ip":
		if a.Value == "" {
			return errors.New("confirm the exact IP before allowing it")
		}
		return s.editAllow(now, action{Op: "add_ip", Value: a.Value})
	case "allow_current_country":
		if a.Value == "" {
			return errors.New("confirm the exact country before allowing it")
		}
		return s.editAllow(now, action{Op: "add_country", Value: a.Value})
	case "add_ip", "remove_ip", "add_country", "remove_country", "set_rule", "remove_rule":
		return s.editAllow(now, a)
	case "toggle_app":
		return g.ToggleApp(now, a.App)
	case "set_domains":
		a.App = strings.ToLower(strings.TrimSpace(a.App))
		current := g.Snapshot(now).Config
		if !knownApp(current, a.App) {
			return errors.New("unknown app")
		}
		if len(a.Domains) > 8 {
			return errors.New("at most 8 service domains per app")
		}
		var endpoints []string
		for _, raw := range a.Domains {
			endpoint, err := config.DomainEndpoint(raw)
			if err != nil {
				return err
			}
			if !slices.Contains(endpoints, endpoint) {
				endpoints = append(endpoints, endpoint)
			}
		}
		if current.DomainCheckEnabled(a.App) && len(endpoints) == 0 {
			return errors.New("disable domain checks before saving an empty list")
		}
		return g.Update(now, func(c *config.Config) {
			if c.DomainChecks == nil {
				c.DomainChecks = map[string][]string{}
			}
			c.DomainChecks[a.App] = endpoints
		})
	case "set_domain_checks":
		a.App = strings.ToLower(strings.TrimSpace(a.App))
		current := g.Snapshot(now).Config
		if !knownApp(current, a.App) || a.Enabled == nil {
			return errors.New("known app and enabled boolean required")
		}
		if *a.Enabled && len(current.DomainChecks[a.App]) == 0 {
			return errors.New("add at least one domain before enabling checks")
		}
		return g.Update(now, func(c *config.Config) {
			if c.DomainChecksEnabled == nil {
				c.DomainChecksEnabled = map[string]bool{}
			}
			c.DomainChecksEnabled[a.App] = *a.Enabled
		})
	case "remove_custom":
		return g.UpdateChecked(now, func(c *config.Config) error {
			index := slices.IndexFunc(c.CustomApps, func(x config.CustomApp) bool { return strings.ToLower(x.Name) == a.App })
			if index < 0 || config.IsPresetID(a.App) {
				return errors.New("unknown custom app")
			}
			c.CustomApps = slices.Delete(c.CustomApps, index, index+1)
			delete(c.AppRules, a.App)
			delete(c.DomainChecks, a.App)
			delete(c.DomainChecksEnabled, a.App)
			return nil
		})
	case "add_custom":
		name := strings.TrimSpace(a.Value)
		var match []string
		for _, m := range a.IPs { // reused field: the match patterns
			if m = strings.TrimSpace(m); m != "" {
				match = append(match, m)
			}
		}
		if name == "" || len(match) == 0 {
			return errors.New(T("panel.err.custom"))
		}
		return g.UpdateChecked(now, func(c *config.Config) error {
			c.CustomApps = append(c.CustomApps, config.CustomApp{Name: name, Match: match})
			return c.ValidateCustomApps()
		})
	case "trust_network":
		if a.App == "" {
			return errors.New(T("panel.err.trust"))
		}
		added, err := g.SaveTrustedNetwork(now, a.App, a.Value)
		if err != nil {
			return err
		}
		if !added {
			return errors.New(T("panel.err.trust"))
		}
	case "untrust_network":
		return g.EditPermission(now, guard.PermissionEdit{Op: a.Op, Value: a.Value}, func(c *config.Config) error {
			c.TrustedNetworks = slices.DeleteFunc(c.TrustedNetworks, func(n config.TrustedNetwork) bool { return n.ID == a.Value })
			return nil
		})
	case "rename_network":
		return g.Update(now, func(c *config.Config) {
			for i := range c.TrustedNetworks {
				if c.TrustedNetworks[i].ID == a.App && strings.TrimSpace(a.Value) != "" {
					c.TrustedNetworks[i].Name = strings.TrimSpace(a.Value)
				}
			}
		})
	case "pause":
		d := time.Duration(a.Minutes) * time.Minute
		if a.Minutes <= 0 {
			d = guard.Forever
		}
		g.Pause(now, d)
	case "unpause":
		g.Unpause(now)
	case "check_now":
		g.CheckNow(now)
	case "settings":
		return s.settings(now, a.Settings)
	case "autostart":
		return app.SetAutostart(a.Value == "on")
	case "open_config":
		return app.OpenFile(app.ConfigPath())
	case "open_log":
		return app.OpenFile(app.LogPath())
	case "open_report":
		s.reportMu.Lock()
		matches := a.Value != "" && a.Value == s.reportDraft
		s.reportMu.Unlock()
		if !matches {
			return errors.New(T("edit.preview_again"))
		}
		return app.OpenURL(app.ReportURL(a.Value))
	case "open_url":
		if a.Value == app.RepoURL || strings.HasPrefix(a.Value, app.RepoURL+"/") {
			return app.OpenURL(a.Value)
		}
		return errors.New("unknown link")
	case "install_update":
		if s.InstallUpdate == nil {
			return errors.New("no update")
		}
		go s.InstallUpdate()
	default:
		return errors.New("unknown op " + a.Op)
	}
	return nil
}

func (s *Server) editAllow(now time.Time, a action) error {
	v := strings.TrimSpace(a.Value)
	if a.Op == "add_country" {
		v = strings.ToUpper(v)
	}
	edit := guard.PermissionEdit{Op: a.Op, App: a.App, Value: v, Current: a.Current, IPv6: a.IPv6}
	if a.Op == "set_rule" {
		edit.Value = strings.Join(append(slices.Clone(a.IPs), a.Countries...), ", ")
	}
	return s.G.EditPermission(now, edit, func(c *config.Config) error {
		al := c.Allow
		if a.App != "" {
			if !knownApp(c, a.App) {
				return errors.New("unknown app")
			}
			al = c.AppRules[a.App]
		}
		switch a.Op {
		case "add_ip":
			if _, err := config.ParseIPOrNet(v); err != nil {
				return err
			}
			al.AddIP(v)
		case "remove_ip":
			al.RemoveIP(v)
		case "add_country":
			if len(v) != 2 {
				return errors.New(T("panel.err.country"))
			}
			al.AddCountry(v)
		case "remove_country":
			al.RemoveCountry(v)
		case "remove_rule":
			delete(c.AppRules, a.App)
			return nil
		case "set_rule":
			if a.App == "" {
				return errors.New("missing app")
			}
			// Even an empty list is the exact permission confirmed in the
			// dialog. Shared permissions may have changed in another tab.
			al = config.Allow{}
			for _, ip := range a.IPs {
				if _, err := config.ParseIPOrNet(ip); err != nil {
					return err
				}
				al.AddIP(ip)
			}
			for _, cc := range a.Countries {
				if len(cc) != 2 {
					return errors.New(T("panel.err.country"))
				}
				al.AddCountry(cc)
			}
		}
		if a.App != "" {
			c.AppRules[a.App] = al
		} else {
			c.Allow = al
		}
		return nil
	})
}

func (s *Server) settings(now time.Time, raw json.RawMessage) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	// Validate these choices before Update can save or change any protection.
	for _, key := range []string{"ip_unavailable_action", "ipv6_unavailable_action"} {
		if value, exists := m[key]; exists {
			v, ok := value.(string)
			if !ok || !config.FailureAction(v).Valid() {
				return errors.New("bad " + key)
			}
		}
	}
	allowedStrings := map[string][]string{
		"dns_check": {"warn", "block", "off"}, "menubar": {"ip", "country", "icon"}, "language": {"auto", "ru", "en"}, "theme": {"auto", "light", "dark"},
	}
	for key, allowed := range allowedStrings {
		if value, exists := m[key]; exists {
			v, ok := value.(string)
			if !ok || !slices.Contains(allowed, v) {
				return errors.New("bad " + key)
			}
		}
	}
	for _, key := range []string{"check_ipv6", "notifications", "update_check"} {
		if v, exists := m[key]; exists {
			if _, ok := v.(bool); !ok {
				return errors.New("bad " + key)
			}
		}
	}
	for _, key := range []string{"check_interval", "domain_check_interval", "min_agree"} {
		if v, exists := m[key]; exists {
			if _, ok := v.(float64); !ok {
				return errors.New("bad " + key)
			}
		}
	}
	num := func(k string, min int) (int, bool) {
		f, ok := m[k].(float64)
		if !ok {
			return 0, false
		}
		return max(int(f), min), true
	}
	if _, changed := m["language"]; changed {
		// Publish language changes in the same order as their successful saves.
		s.languageMu.Lock()
		defer s.languageMu.Unlock()
	}
	err := s.G.Update(now, func(c *config.Config) {
		if v, ok := m["ip_unavailable_action"].(string); ok {
			c.IPUnavailableAction = config.FailureAction(v)
		}
		if v, ok := m["ipv6_unavailable_action"].(string); ok {
			c.IPv6UnavailableAction = config.FailureAction(v)
		}
		if n, ok := num("check_interval", 3); ok {
			c.CheckInterval = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("domain_check_interval", 3); ok {
			c.DomainCheckInterval = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("min_agree", 1); ok {
			c.MinAgree = n
		}
		for k, dst := range map[string]*bool{
			"check_ipv6": &c.CheckIPv6, "notifications": &c.Notifications, "update_check": &c.UpdateCheck,
		} {
			if v, ok := m[k].(bool); ok {
				*dst = v
			}
		}
		for k := range allowedStrings {
			if v, ok := m[k].(string); ok {
				switch k {
				case "dns_check":
					c.DNSCheck = v
				case "menubar":
					c.MenuBar = v
				case "theme":
					c.Theme = v
				case "language":
					c.Language = v
				}
			}
		}
	})
	if v, ok := m["language"].(string); err == nil && ok {
		config.SetDisplayLanguage(app.Language(v))
	}
	return err
}
