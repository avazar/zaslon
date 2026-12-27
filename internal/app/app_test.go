package app

import (
	"strings"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/guard"
)

func TestReportAliasesAndBudget(t *testing.T) {
	var r Report
	r.Line("14:05:33 %s %s %s", r.Alias("IP", "64.137.54.87"), r.Alias("IP", "2a02:2698:1:2::5"), r.Alias("IP", "2a02:2698:1:2:0:0:0:5"))
	r.Line("%s", strings.Repeat("я", 2000))
	r.Line("end")
	if got := r.Body(); got != "14:05:33 IP-1 IP-2 IP-2\nend\n...\n```\n" {
		t.Fatal(got)
	}
	var next Report
	if next.Alias("IP", "2a02:2698:1:2::5") != "IP-1" {
		t.Fatal("cross-report alias")
	}
}

func TestStats(t *testing.T) {
	t.Setenv("ZASLON_DIR", t.TempDir())
	s := LoadStats()
	day1 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.Local)
	s.Record(guard.Counters{Freezes: 2, Saves: 1, FrozenSeconds: 10}, day1)
	s.Record(guard.Counters{Freezes: 3, Saves: 2, FrozenSeconds: 15}, day1.Add(24*time.Hour))
	last := s.Last(3, day1.Add(24*time.Hour))
	if len(last) != 3 || last[1].Freezes != 2 || last[2].Freezes != 1 || last[2].FrozenSeconds != 5 {
		t.Fatalf("%+v", last)
	}
	// Survives a restart (the guard's counters start from zero again).
	s2 := LoadStats()
	s2.Record(guard.Counters{Freezes: 1}, day1.Add(24*time.Hour))
	if s2.Total().Freezes != 4 {
		t.Fatalf("total %+v", s2.Total())
	}
}
