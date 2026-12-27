package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type timing struct {
	Count int   `json:"count"`
	Total int64 `json:"total_us"`
	Max   int64 `json:"max_us"`
}

func (t *timing) add(d time.Duration) {
	us := d.Microseconds()
	t.Count++
	t.Total += us
	t.Max = max(t.Max, us)
}

type scanSample struct {
	Processes int   `json:"process_count"`
	Time      int64 `json:"elapsed_us"`
}

type frozenProcess struct {
	At   time.Time `json:"confirmed_at"`
	PID  int       `json:"pid"`
	PPID int       `json:"parent_pid"`
	Name string    `json:"name"`
	App  string    `json:"app"`
}

type cpuSample struct {
	at                  time.Time
	total, idle, worker uint64
}

type cpuLoad struct {
	WindowMS int64   `json:"window_ms"`
	System   float64 `json:"system_percent"`
	Worker   float64 `json:"zaslon_worker_percent"`
}

func loadBetween(a, b cpuSample) *cpuLoad {
	if a.at.IsZero() || !b.at.After(a.at) || b.total <= a.total || b.idle < a.idle || b.worker < a.worker {
		return nil
	}
	total := b.total - a.total
	if b.idle-a.idle > total {
		return nil
	}
	return &cpuLoad{b.at.Sub(a.at).Milliseconds(), 100 * float64(total-(b.idle-a.idle)) / float64(total), 100 * float64(b.worker-a.worker) / float64(total)}
}

type pauseCapture struct {
	done                          chan struct{}
	cpu                           func() cpuSample
	baseline                      []cpuSample // last five one-second readings before the first successful freeze
	startCPU, endCPU, previousCPU cpuSample
	started, ended                time.Time
	lastScan, triggerScan         scanSample
	scans, writes                 timing
	newFrozen                     []frozenProcess
	samples                       int
}

func (d *pauseCapture) rememberCPU(s cpuSample) {
	if len(d.baseline) == 5 {
		d.baseline = d.baseline[1:]
	}
	d.baseline = append(d.baseline, s)
}

type pauseRecord struct {
	Phase       string          `json:"phase"`
	At          time.Time       `json:"at"`
	Started     time.Time       `json:"started"`
	Frozen      []frozenProcess `json:"newly_frozen,omitempty"`
	TriggerScan scanSample      `json:"scan_before_freeze"`
	Scans       timing          `json:"scans_during_pause"`
	Journal     timing          `json:"recovery_journal_writes"`
	Before      *cpuLoad        `json:"cpu_before"`
	During      *cpuLoad        `json:"cpu_during"`
	Interval    *cpuLoad        `json:"cpu_last_interval"`
}

func (d *pauseCapture) sample(stopping bool) *pauseRecord {
	if d.started.IsZero() {
		if stopping {
			return &pauseRecord{Phase: "stopped_before_pause", At: time.Now()}
		}
		d.rememberCPU(d.cpu())
		return nil
	}
	phase, at := "recording", time.Now()
	current := d.endCPU
	if !d.ended.IsZero() {
		phase, at = "complete", d.ended
	} else {
		if stopping {
			phase = "interrupted"
		} else if d.samples >= 120 && len(d.newFrozen) == 0 {
			return nil
		}
		current = d.cpu()
	}
	if d.samples == 0 {
		d.previousCPU = d.startCPU
	}
	row := &pauseRecord{
		Phase: phase, At: at, Started: d.started, Frozen: d.newFrozen,
		TriggerScan: d.triggerScan, Scans: d.scans, Journal: d.writes,
		Before: loadBetween(d.baseline[0], d.startCPU), During: loadBetween(d.startCPU, current),
		Interval: loadBetween(d.previousCPU, current),
	}
	d.previousCPU, d.newFrozen = current, nil
	d.samples++
	return row
}

func (c *Controller) PauseCaptureState() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.capture == nil {
		return "idle"
	}
	if c.capture.started.IsZero() {
		return "armed"
	}
	return "recording"
}

// WaitPauseCapture is called after cancelling the worker on normal shutdown.
func (c *Controller) WaitPauseCapture() {
	c.mu.Lock()
	d := c.capture
	c.mu.Unlock()
	if d != nil {
		<-d.done
	}
}

// StartPauseCapture observes one episode. File I/O never runs under the
// recovery lock, and diagnostic failures cannot alter a suspension decision.
func (c *Controller) StartPauseCapture(ctx context.Context, logf func(string, ...any)) error {
	f, err := os.CreateTemp(filepath.Dir(c.path), "pause-diagnostic-*.jsonl")
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(f)
	err = encoder.Encode(map[string]any{"phase": "armed", "at": time.Now(), "schema": 1})
	c.mu.Lock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && (c.capture != nil || len(c.entries) != 0) {
		err = errors.New("pause capture requires an idle recorder and no existing suspensions")
	}
	if err != nil {
		c.mu.Unlock()
		f.Close()
		os.Remove(f.Name())
		return err
	}
	d := &pauseCapture{cpu: readPauseCPU, done: make(chan struct{})}
	d.rememberCPU(d.cpu())
	c.capture = d
	c.mu.Unlock()
	logf("Pause diagnostic armed: %s", filepath.Base(f.Name()))
	go func() {
		defer func() {
			if err := f.Close(); err != nil {
				logf("Pause diagnostic close failed: %v", err)
			}
			c.mu.Lock()
			c.capture = nil
			close(d.done)
			c.mu.Unlock()
		}()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
			case <-t.C:
			}
			c.mu.Lock()
			row := d.sample(ctx.Err() != nil)
			c.mu.Unlock()
			if row == nil {
				continue
			}
			if err := encoder.Encode(row); err != nil {
				logf("Pause diagnostic write failed: %v", err)
				return
			}
			if row.Phase != "recording" {
				logf("Pause diagnostic %s: %s", row.Phase, filepath.Base(f.Name()))
				return
			}
		}
	}()
	return nil
}
