package contract

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func Execute(ctx context.Context, req Request, session Session) Result {
	result := Result{
		SchemaVersion: SchemaVersion, Runner: "go", ScenarioID: req.ScenarioID,
		Protocol: req.Protocol, Status: "completed",
		Steps: make([]Observation, 0, len(req.Steps)),
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	audit := &result.Audit
	audit.FDBefore = countFDs()
	for _, step := range req.Steps {
		result.Steps = append(result.Steps, observe(ctx, req.Target.Timeout(), session, step))
	}
	closeCtx, cancel := context.WithTimeout(ctx, req.Target.Timeout())
	_ = session.Close(closeCtx)
	cancel()

	audit.FDAfter = countFDs()
	audit.Supported = audit.FDBefore >= 0 && audit.FDAfter >= 0
	if audit.Supported {
		audit.FDDelta = audit.FDAfter - audit.FDBefore
	} else {
		audit.FDBefore = max(audit.FDBefore, 0)
		audit.FDAfter = max(audit.FDAfter, 0)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	audit.LiveAllocDelta = int64(after.Alloc) - int64(before.Alloc)
	audit.RSSKBAfter = rssKB()
	return result
}

func observe(ctx context.Context, timeout time.Duration, session Session, step Step) Observation {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var value Value
	var pushes []Value
	var err error
	switch {
	case step.Op == "connect":
		err = session.Connect(ctx)
	case step.Op == "close":
		err = session.Close(ctx)
	case !session.Alive():
		err = ErrClosed
	default:
		value, pushes, err = session.Execute(ctx, step)
	}
	if value == nil {
		value = Void()
	}
	if pushes == nil {
		pushes = []Value{}
	}
	obs := Observation{
		ID: step.ID, Op: step.Op, Outcome: "ok", ErrorCategory: None,
		TxStatus: session.TxStatus(), ConnAliveAfter: session.Alive(), Value: value,
		Pushes: pushes, ElapsedMS: float64(time.Since(start)) / float64(time.Millisecond),
	}
	if err != nil {
		obs.Outcome = "err"
		obs.ErrorCategory, obs.ProtocolCode = session.Classify(err)
		obs.ErrorMessage = err.Error()
	}
	return obs
}

func countFDs() int {
	path := "/dev/fd"
	if runtime.GOOS == "linux" {
		path = "/proc/self/fd"
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return -1
	}
	// The directory descriptor is visible during enumeration.
	return len(entries) - 1
}

func rssKB() int64 {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/self/statm")
		fields := strings.Fields(string(data))
		if err == nil && len(fields) >= 2 {
			pages, _ := strconv.ParseInt(fields[1], 10, 64)
			return pages * int64(os.Getpagesize()) / 1024
		}
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	rss, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return rss
}
