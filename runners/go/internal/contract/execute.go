package contract

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func Execute(ctx context.Context, req Request, session Session) (Result, error) {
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
	runErr := executeSteps(ctx, req, session, &result)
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
	return result, runErr
}

func executeSteps(ctx context.Context, req Request, session Session, result *Result) error {
	for _, step := range req.Steps {
		if req.Protocol == "sqlite" && step.WaitFor != "" {
			waitCtx, cancel := context.WithTimeout(ctx, req.Target.Timeout())
			err := waitForSignal(waitCtx, req.Target.SQLiteSyncDir, step.WaitFor)
			cancel()
			if err != nil {
				return fmt.Errorf("SQLite step %s waiting for %q: %w", step.ID, step.WaitFor, err)
			}
		}
		result.Steps = append(result.Steps, observe(ctx, req.Target.Timeout(), session, step))
		if req.Protocol == "sqlite" && step.Signal != "" {
			if err := publishSignal(req.Target.SQLiteSyncDir, step.Signal); err != nil {
				return fmt.Errorf("SQLite step %s signaling %q: %w", step.ID, step.Signal, err)
			}
		}
	}
	return nil
}

func observe(ctx context.Context, timeout time.Duration, session Session, step Step) Observation {
	start := time.Now()
	deadline := start.Add(timeout)
	cause := error(context.DeadlineExceeded)
	if step.CancelAfterMS > 0 && int64(step.CancelAfterMS) <= int64(timeout/time.Millisecond) {
		deadline = start.Add(time.Duration(step.CancelAfterMS) * time.Millisecond)
		cause = context.Canceled
	}
	ctx, cancel := context.WithDeadlineCause(ctx, deadline, cause)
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
		var setup poolSetupError
		var acquireTimeout preservedAcquireTimeoutError
		setupFailed := errors.As(err, &setup)
		acquireTimedOut := errors.As(err, &acquireTimeout)
		waiterCancelled := errors.Is(err, errWaiterCancelled)
		switch {
		case setupFailed:
			obs.ErrorCategory, obs.ProtocolCode = session.Classify(setup.cause)
			if obs.ErrorCategory == Timeout || obs.ErrorCategory == Cancelled {
				obs.ErrorCategory, obs.ProtocolCode = TransportError, ""
			}
		case acquireTimedOut:
			obs.ErrorCategory = Timeout
		case waiterCancelled:
			obs.ErrorCategory = Cancelled
		default:
			obs.ErrorCategory, obs.ProtocolCode = session.Classify(err)
		}
		// Drivers can report a socket timeout or close in response to the deadline.
		// Preserve setup failures and the outcome of completed pool waits.
		if !setupFailed && !acquireTimedOut && !waiterCancelled {
			switch obs.ErrorCategory {
			case Cancelled, Timeout, Closed, TransportError:
				if errors.Is(context.Cause(ctx), context.Canceled) ||
					(obs.ErrorCategory == Timeout && cause == context.Canceled &&
						!time.Now().Before(deadline) && ctx.Err() == nil) {
					obs.ErrorCategory, obs.ProtocolCode = Cancelled, ""
				} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					obs.ErrorCategory, obs.ProtocolCode = Timeout, ""
				}
			}
		}
		obs.ErrorMessage = err.Error()
	}
	return obs
}

// Go initializes its process-wide poller on the first pollable descriptor.
// Do that before the baseline so its wakeup descriptors belong to both samples.
var initFDAudit = sync.OnceValue(func() bool {
	reader, writer, err := os.Pipe()
	return err == nil && errors.Join(reader.Close(), writer.Close()) == nil
})

func countFDs() int {
	if !initFDAudit() {
		return -1
	}
	path := "/dev/fd"
	if runtime.GOOS == "linux" {
		path = "/proc/self/fd"
	}
	directory, err := os.Open(path)
	if err != nil {
		return -1
	}
	names, err := directory.Readdirnames(-1)
	if errors.Join(err, directory.Close()) != nil {
		return -1
	}
	// Verify entries after closing the directory, including the duplicate
	// descriptor that Darwin uses for enumeration.
	count := 0
	for _, name := range names {
		open, err := descriptorOpen(path, name)
		if err != nil {
			return -1
		}
		if open {
			count++
		}
	}
	return count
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
