package recovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCaptureOnePause(t *testing.T) {
	c, backend, dir := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logf := func(string, ...any) {}
	if err := c.StartPauseCapture(ctx, logf); err != nil {
		t.Fatal(err)
	}
	if err := c.StartPauseCapture(ctx, logf); err == nil {
		t.Fatal("duplicate recorder")
	}
	p := testProc
	p.App, p.Args, p.Path = "Test", "private-argument", "private-path"
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	bad := p
	bad.Created = ""
	if c.Freeze(bad) == nil || c.PauseCaptureState() != "armed" {
		t.Fatal("unsuccessful freeze started capture")
	}
	if err := c.Freeze(p); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	if c.PauseCaptureState() != "recording" || backend.count[p.PID] != 1 {
		t.Fatal("missing confirmed freeze")
	}
	if err := c.Resume(p); err != nil {
		t.Fatal(err)
	}
	// A second complete pause can happen before the report writer wakes up.
	if err := c.Freeze(p); err != nil {
		t.Fatal(err)
	}
	if err := c.Resume(p); err != nil {
		t.Fatal(err)
	}
	cancel()
	c.WaitPauseCapture()
	files, _ := filepath.Glob(filepath.Join(dir, "pause-diagnostic-*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("unexpected reports %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil || strings.Contains(string(data), "private-") {
		t.Fatal("missing report or private process data")
	}
	var row pauseRecord
	var count int
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		row = pauseRecord{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		for _, frozen := range row.Frozen {
			count++
			if frozen.PID != p.PID || frozen.Name != p.Name || frozen.App != p.App {
				t.Fatalf("wrong freeze: %+v", frozen)
			}
		}
	}
	if row.Phase != "complete" || count != 1 || row.TriggerScan.Processes != 1 || row.Scans.Count != 1 || row.Journal.Count != 4 || backend.count[p.PID] != 0 {
		t.Fatalf("incorrect final record: %+v, freezes %d", row, count)
	}
}

func TestPauseLoad(t *testing.T) {
	now := time.Now()
	a := cpuSample{now, 100, 20, 8}
	b := cpuSample{now.Add(time.Second), 200, 95, 11}
	load := loadBetween(a, b)
	if load == nil || load.System != 25 || load.Worker != 3 || load.WindowMS != 1000 {
		t.Fatalf("incorrect load: %+v", load)
	}
	if loadBetween(cpuSample{}, b) != nil || loadBetween(a, a) != nil {
		t.Fatal("unavailable measurement reported as zero load")
	}
}
