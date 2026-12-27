package guard

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/procs"
)

func TestGeneralIPv6RequiresQuorum(t *testing.T) {
	h := newHarness(t, "192.0.2.1", "2001:db8::1")
	h.step(0)
	h.probeFull(ProbeResult{IP: "192.0.2.1", Votes: 3, IP6: "2001:db8::1", IPv6Possible: true, Votes6: 1, Answers6: []string{"2001:db8::1", "timeout", "timeout"}})
	s := h.g.Snapshot(h.now)
	if !h.p.frozen[100] || s.Allowed() || s.Reason != IPv6Unconfirmed || s.Votes6 != 1 {
		t.Errorf("IPv6 votes 1/%d required, frozen=%t, allowed=%t", s.Config.Need6(), h.p.frozen[100], s.Allowed())
	}
	// A single configured service caps the required votes at one.
	c := s.Config
	c.IPv6Services = c.IPv6Services[:1]
	h.g.SetConfig(h.now, c)
	h.probeFull(ProbeResult{IP: "192.0.2.1", Votes: 3, IP6: "2001:db8::1", Votes6: 1})
	h.want(OK)
}

type resumeHook struct {
	*fakeProcs
	afterFirst func()
	calls      int
}

func (p *resumeHook) Resume(pr procs.Proc) error {
	err := p.fakeProcs.Resume(pr)
	p.calls++
	if p.calls == 1 {
		p.afterFirst()
	}
	return err
}

func TestRouteChangeDuringResume(t *testing.T) {
	h := newHarness(t, "192.0.2.1")
	h.p.procs = []procs.Proc{{PID: 100, Name: "claude", Created: "1"}, {PID: 101, Name: "worker", PPID: 100, Created: "2"}, {PID: 102, Name: "worker", PPID: 100, Created: "3"}}
	p := &resumeHook{fakeProcs: h.p, afterFirst: func() { h.revision++ }}
	h.g.d.Procs = p
	h.step(0)
	if h.g.Snapshot(h.now).Frozen != 3 {
		t.Fatal("invalid fixture")
	}
	h.probe("192.0.2.1", "KZ")
	s := h.g.Snapshot(h.now)
	if p.calls != 1 || s.Frozen != 3 || s.Allowed() || !s.Checking {
		t.Fatalf("resume calls=%d, held=%d, allowed=%t, checking=%t", p.calls, s.Frozen, s.Allowed(), s.Checking)
	}
	h.probe("192.0.2.1", "KZ")
	if s := h.g.Snapshot(h.now); s.Frozen != 0 || !s.Allowed() {
		t.Fatal("fresh proof did not release all processes")
	}
}

func TestMonitorFailureOnLastResumeReappliesProtection(t *testing.T) {
	h := newHarness(t, "192.0.2.1")
	var monitorErr error
	h.g.d.NetworkError = func() error { return monitorErr }
	h.g.d.Procs = &resumeHook{fakeProcs: h.p, afterFirst: func() { monitorErr = errors.New("monitor failed") }}
	h.step(0)
	h.probe("192.0.2.1", "KZ")
	if s := h.g.Snapshot(h.now); s.Allowed() || !h.p.frozen[100] || len(s.Errors) == 0 {
		t.Fatal("failed monitor left a process running or hid the failure")
	}
	h.g.Pause(h.now, time.Minute)
	if h.p.frozen[100] {
		t.Fatal("explicit manual release was blocked by the network monitor")
	}
}

func TestProxyChangeWithoutAdapterEvent(t *testing.T) {
	h := newHarness(t, "192.0.2.1")
	proxy := "first"
	h.g.d.ProxyIdentity = func() string { return proxy }
	h.step(0)
	first := h.g.probeID
	proxy = "second"
	h.probeFull(ProbeResult{IP: "192.0.2.1", Votes: 2, RouteProxy: "first"})
	if !h.p.frozen[100] || h.g.probeID == first {
		t.Fatal("accepted a result after a proxy-only change")
	}
	// A worker can start on a different proxy and finish after it switches back.
	h.probeFull(ProbeResult{IP: "192.0.2.1", Votes: 2, RouteProxy: "other"})
	if !h.p.frozen[100] {
		t.Fatal("accepted a probe whose proxy differed from the current proxy")
	}
	h.probeFull(ProbeResult{IP: "192.0.2.1", Votes: 2, RouteProxy: proxy})
	h.want(OK)
	proxy = ""
	h.step(500 * time.Millisecond)
	if !h.p.frozen[100] || !h.g.probing {
		t.Fatal("switch to direct connection did not suspend and recheck")
	}
}

func TestProxyChangeDuringDomainProgress(t *testing.T) {
	h := domainHarness(t)
	proxy := "old"
	h.g.d.ProxyIdentity = func() string { return proxy }
	h.g.d.Procs = &resumeHook{fakeProcs: h.p, afterFirst: func() { proxy = "new" }}
	h.step(0)
	id := h.g.probeID
	result := domainReply(h, "203.0.113.10", "198.51.100.20")
	result.ID, result.RouteProxy, result.Part = id, proxy, DomainGroup
	h.g.HandleProbe(h.now, result)
	if proxy != "new" || !h.p.frozen[100] || !h.g.probing || h.g.probeID == id {
		t.Fatal("partial domain result crossed a proxy change")
	}
}

func TestEmptyReloadRetainsSuspension(t *testing.T) {
	h := newHarness(t, "192.0.2.1")
	h.step(0)
	h.probe("192.0.2.99", "RU")
	if !h.p.frozen[100] {
		t.Fatal("invalid fixture")
	}
	changed, err := h.g.ReloadConfig(h.now, func() (*config.Config, error) { return config.Parse(nil) })
	s := h.g.Snapshot(h.now)
	if changed || err == nil || !h.p.frozen[100] || !slices.Equal(s.Config.Apps, []string{"claude"}) {
		t.Errorf("empty file applied=%t err=%v activeApps=%v held=%d", changed, err, s.Config.Apps, s.Frozen)
	}
	changed, err = h.g.ReloadConfig(h.now, func() (*config.Config, error) { return config.Parse([]byte("apps: []")) })
	if !changed || err != nil || h.p.frozen[100] {
		t.Fatal("explicitly clearing the selection failed", err)
	}
}

type unappliedFreezer struct{ *fakeProcs }

func (*unappliedFreezer) Freeze(p procs.Proc) error { return procs.ErrNotApplied }

func TestInactiveFreezeFailureLeavesOnlyHistory(t *testing.T) {
	h := newHarness(t, "192.0.2.1")
	h.p.procs[0].Created = "1"
	h.g.d.Procs = &unappliedFreezer{h.p}
	h.step(0)
	if len(h.g.Snapshot(h.now).Errors) == 0 {
		t.Fatal("missing initial error")
	}
	h.probe("192.0.2.1", "KZ")
	if s := h.g.Snapshot(h.now); !s.Allowed() || !slices.ContainsFunc(s.History, func(e Event) bool { return e.Kind == EvProcessError }) {
		t.Fatal("permitted process should keep only the historical failure")
	}
	h.probe("192.0.2.99", "RU")
	if len(h.g.Snapshot(h.now).Errors) == 0 {
		t.Fatal("active freeze failure was cleared")
	}
	if err := h.g.SetAppEnabled(h.now, "claude", false); err != nil {
		t.Fatal(err)
	}
	h.step(time.Millisecond)
	s := h.g.Snapshot(h.now)
	if len(s.Errors) > 0 {
		t.Errorf("disabled target, errors=%v, allowed=%v", s.Errors, s.Allowed())
	}
}
