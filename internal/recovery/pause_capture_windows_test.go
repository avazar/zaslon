package recovery

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/avazar/zaslon/internal/procs"
)

// Only the neutral child created by this test is ever suspended.
func TestCaptureWindowsCountersAndProcess(t *testing.T) {
	if os.Getenv("ZASLON_TEST_PAUSE_CAPTURE_CHILD") == "1" {
		time.Sleep(20 * time.Second)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCaptureWindowsCountersAndProcess$")
	child.Env = append(os.Environ(), "ZASLON_TEST_PAUSE_CAPTURE_CHILD=1")
	if err := child.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() { cancel(); _ = child.Wait() }()

	dir := t.TempDir()
	c, err := Open(dir, procs.New())
	if err != nil {
		t.Fatal(err)
	}
	recCtx, stop := context.WithCancel(context.Background())
	defer func() { stop(); c.WaitPauseCapture() }()
	if err := c.StartPauseCapture(recCtx, t.Logf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	all, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(p procs.Proc) bool { return p.PID == child.Process.Pid })
	if i < 0 {
		t.Fatal("missing test child in process snapshot")
	}
	if err := c.Freeze(all[i]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if err := c.Resume(all[i]); err != nil {
		t.Fatal(err)
	}
	stop()
	c.WaitPauseCapture()
	files, _ := filepath.Glob(filepath.Join(dir, "pause-diagnostic-*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("unexpected reports %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	var last pauseRecord
	if err := json.Unmarshal([]byte(rows[len(rows)-1]), &last); err != nil {
		t.Fatal(err)
	}
	if last.Phase != "complete" || last.Before == nil || last.During == nil || last.Journal.Count != 4 || last.Journal.Total <= 0 || last.TriggerScan.Time <= 0 {
		t.Fatalf("missing Windows measurements: %+v", last)
	}
}
