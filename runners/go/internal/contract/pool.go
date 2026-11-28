package contract

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"
)

func SingleConnectionPool(db *sql.DB) *sql.DB {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db
}

type poolSetupError struct{ cause error }

func (e poolSetupError) Error() string {
	return "pool contention setup failed to acquire initial lease: " + e.cause.Error()
}

func (e poolSetupError) Unwrap() error { return e.cause }

func PoolWait(ctx context.Context, db *sql.DB, step Step) error {
	held, err := db.Conn(ctx)
	if err != nil {
		return poolSetupError{cause: err}
	}
	defer held.Close()

	return waitForPoolLease(ctx, db, step)
}

var errAcquireTimeout = errors.New("pool acquisition timed out")
var errWaiterCancelled = preservedWaiterCancelledError{}

type preservedAcquireTimeoutError struct{}

func (preservedAcquireTimeoutError) Error() string { return context.DeadlineExceeded.Error() }
func (preservedAcquireTimeoutError) Unwrap() error { return context.DeadlineExceeded }

type preservedWaiterCancelledError struct{}

func (preservedWaiterCancelledError) Error() string { return context.Canceled.Error() }
func (preservedWaiterCancelledError) Unwrap() error { return context.Canceled }

type poolLeaseResult struct {
	conn    *sql.Conn
	err     error
	elapsed time.Duration
	cause   error
	queued  bool
}

func (res poolLeaseResult) failure(step Step) error {
	switch {
	case res.err == nil:
		_ = res.conn.Close()
		return Failure(ProtocolViolation, "full pool granted an additional connection")
	case step.CancelWaiter && errors.Is(res.err, context.Canceled) && !errors.Is(res.cause, errWaiterCancelled):
		return Failure(ProtocolViolation, "pool waiter cancelled before parent issued cancel")
	case errors.Is(res.cause, errAcquireTimeout):
		if !res.queued {
			return Failure(ProtocolViolation, "pool waiter did not queue")
		}
		if res.elapsed < minimumPoolWait(step.AcquireTimeoutMS) {
			return Failure(ProtocolViolation, fmt.Sprintf(
				"full pool timed out after %dms, before the configured %dms wait deadline",
				res.elapsed/time.Millisecond, step.AcquireTimeoutMS,
			))
		}
		return preservedAcquireTimeoutError{}
	case errors.Is(res.cause, errWaiterCancelled):
		return errWaiterCancelled
	case errors.Is(res.cause, context.Canceled):
		return context.Canceled
	default:
		return res.err
	}
}

func waitForPoolLease(ctx context.Context, db *sql.DB, step Step) error {
	beforeWaitCount := db.Stats().WaitCount
	result := make(chan poolLeaseResult, 1)
	waitParent, cancelWaiter := context.WithCancelCause(ctx)
	defer cancelWaiter(nil)
	go func() {
		started := time.Now()
		timeout := time.Duration(step.AcquireTimeoutMS) * time.Millisecond
		deadline := started.Add(timeout)
		waitCtx, cancel := context.WithDeadlineCause(waitParent, deadline, errAcquireTimeout)
		defer cancel()
		conn, err := db.Conn(waitCtx)
		result <- poolLeaseResult{
			conn: conn, err: err, elapsed: time.Since(started), cause: context.Cause(waitCtx),
			queued: db.Stats().WaitCount > beforeWaitCount,
		}
	}()
	if step.CancelWaiter {
		timer := time.NewTicker(time.Millisecond)
		defer timer.Stop()
		for db.Stats().WaitCount == beforeWaitCount {
			select {
			case <-timer.C:
			case res := <-result:
				return res.failure(step)
			}
		}
		cancelWaiter(errWaiterCancelled)
	}
	return (<-result).failure(step)
}

func minimumPoolWait(timeoutMS int) time.Duration {
	if timeoutMS <= 0 {
		return time.Millisecond
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	tolerance := timeout / 4
	if tolerance < 5*time.Millisecond {
		tolerance = 5 * time.Millisecond
	}
	minimum := timeout - tolerance
	if minimum < time.Millisecond {
		minimum = time.Millisecond
	}
	return minimum
}

func DiscardPoolConn(conn *sql.Conn) error {
	err := conn.Raw(func(any) error { return driver.ErrBadConn })
	if errors.Is(err, driver.ErrBadConn) {
		return nil
	}
	return err
}

func PoolLeaseCycle(ctx context.Context, db *sql.DB, identitySQL string, seedSQL string) error {
	first, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer first.Close()
	if seedSQL != "" {
		if _, err := first.ExecContext(ctx, seedSQL); err != nil {
			return err
		}
	}
	var initialID int64
	if err := first.QueryRowContext(ctx, identitySQL).Scan(&initialID); err != nil {
		return err
	}
	if err := first.Close(); err != nil {
		return err
	}
	second, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer second.Close()
	if !errors.Is(first.Close(), sql.ErrConnDone) || !errors.Is(DiscardPoolConn(first), sql.ErrConnDone) {
		return Failure(ProtocolViolation, "stale lease affected the current borrower")
	}
	var reusedID int64
	if err := second.QueryRowContext(ctx, identitySQL).Scan(&reusedID); err != nil {
		return err
	}
	if reusedID != initialID {
		return Failure(ProtocolViolation, "release did not reuse the connection")
	}
	if err := DiscardPoolConn(second); err != nil {
		return err
	}
	third, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer third.Close()
	var replacementID int64
	if err := third.QueryRowContext(ctx, identitySQL).Scan(&replacementID); err != nil {
		return err
	}
	if replacementID == initialID {
		return Failure(ProtocolViolation, "discard reused the evicted connection")
	}
	return nil
}

// PoolRecycle uses eviction as the oracle's reset policy. Each probe borrows
// through the same bounded pool after the dirty physical connection closes.
func PoolRecycle(ctx context.Context, db *sql.DB, commands []string, probe func(*sql.Conn) (Value, error)) (Value, error) {
	dirty, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer dirty.Close()
	for _, command := range commands {
		if _, err := dirty.ExecContext(ctx, command); err != nil {
			return nil, err
		}
	}
	if err := DiscardPoolConn(dirty); err != nil {
		return nil, err
	}
	clean, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer clean.Close()
	return probe(clean)
}
