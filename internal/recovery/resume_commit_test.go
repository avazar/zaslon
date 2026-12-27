package recovery

import (
	"errors"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
	"github.com/avazar/zaslon/internal/procs"
)

func TestGuardRefreezesAfterResumeCommitFailure(t *testing.T) {
	c, osFake, _ := fixture(t)
	p := testProc
	p.Name, p.Path = "Claude", "/Applications/Claude.app/Contents/MacOS/Claude"
	osFake.all = []procs.Proc{p}
	cfg := config.Default()
	cfg.Apps = []string{"claude"}
	cfg.Allow.IPs = []string{"192.0.2.1"}
	var id uint64
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "stable" },
		Procs:       c,
		StartProbe: func(_ *config.Config, i uint64, _ guard.ProbePlan) func() {
			id = i
			return nil
		},
	})
	now := time.Now()
	g.Step(now)
	if osFake.count[p.PID] != 1 || id == 0 {
		t.Fatal("invalid fixture")
	}
	failed := false
	c.write = func(path string, b []byte) error {
		if !failed && osFake.resumes == 1 && len(c.entries) == 0 {
			failed = true
			return errors.New("disk full on completion")
		}
		return writeAtomic(path, b)
	}
	g.HandleProbe(now, guard.ProbeResult{ID: id, IP: "192.0.2.1", Votes: 2})
	if !failed || osFake.count[p.PID] != 0 {
		t.Fatal("missing simulated failure")
	}
	if s := g.Snapshot(now); s.Frozen != 0 || len(s.Errors) == 0 || c.Owns(p) {
		t.Fatal("journal error was hidden or a running process was counted as suspended")
	}
	now = now.Add(time.Second)
	prev := id
	g.CheckNow(now)
	g.Step(now)
	if id == prev {
		t.Fatal("missing second check")
	}
	g.HandleProbe(now, guard.ProbeResult{ID: id, IP: "192.0.2.99", Votes: 2})
	g.Step(now.Add(time.Millisecond))
	s := g.Snapshot(now.Add(time.Millisecond))
	if s.Frozen != 1 || osFake.count[p.PID] != 1 || osFake.resumes != 1 || osFake.freezes != 2 || len(s.Errors) != 0 {
		t.Errorf("after disallowed IP: shown frozen=%d, actual suspend count=%d, freeze calls=%d, entries=%v, errors=%v", s.Frozen, osFake.count[p.PID], osFake.freezes, c.Entries(), s.Errors)
	}
}
