package ui

import (
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
)

func permissionServer(cfg *config.Config) *Server {
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "stable" },
		Procs:       noProcs{},
		StartProbe:  func(*config.Config, uint64, guard.ProbePlan) func() { return nil },
	})
	g.Step(time.Now())
	return &Server{G: g}
}

func TestCustomNameCannotTakeOverPreset(t *testing.T) {
	c := config.Default()
	c.Apps = []string{"claude"}
	c.AppRules = map[string]config.Allow{"claude": {Countries: []string{"KZ"}}}
	c.DomainChecksEnabled["claude"] = true
	s := permissionServer(c)
	if err := s.apply(action{Op: "add_custom", Value: "Claude", IPs: []string{"my-special.exe"}}); err == nil {
		t.Fatal("accepted a reserved name")
	}
	if err := s.apply(action{Op: "remove_custom", App: "claude"}); err == nil {
		t.Fatal("accepted removal of a preset")
	}
	if err := s.apply(action{Op: "set_rule", App: "Claude", Countries: []string{"DE"}}); err == nil {
		t.Fatal("accepted an alias of an existing rule")
	}
	after := s.G.Snapshot(time.Now()).Config
	if after.AppRules["claude"].IsEmpty() || !after.DomainCheckEnabled("claude") {
		t.Errorf("preset still selected=%v rules=%v domains enabled=%t", after.Apps, after.AppRules, after.DomainCheckEnabled("claude"))
	}
}

func TestEmptyArgsNotAccepted(t *testing.T) {
	s := permissionServer(config.Default())
	if err := s.apply(action{Op: "add_custom", Value: "My script", IPs: []string{"args:"}}); err == nil {
		t.Fatal("accepted an empty argument rule")
	}
	if err := s.apply(action{Op: "add_custom", Value: "My script", IPs: []string{"args:script.py"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(action{Op: "add_custom", Value: " my SCRIPT ", IPs: []string{"other"}}); err == nil {
		t.Fatal("accepted duplicate custom name")
	}
}

func TestEmptyConfirmationCannotCopyLaterGrants(t *testing.T) {
	c := config.Default()
	c.Apps = []string{"claude"}
	s := permissionServer(c)
	// At the time of confirmation, the shared list is empty.
	grant := action{Op: "set_rule", App: "claude", IPs: []string{}, Countries: []string{}}
	// A parallel edit arrives before the prepared grant.
	if err := s.apply(action{Op: "add_country", Value: "DE"}); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(grant); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.G.Snapshot(time.Now()).Config.AppRules["claude"]; !ok || !r.IsEmpty() {
		t.Errorf("applied values outside the confirmation: %+v", r)
	}
}
