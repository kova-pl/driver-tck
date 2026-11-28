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

func waitForPoolLease(ctx context.Context, db *sql.DB, step Step) error {
	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(step.AcquireTimeoutMS)*time.Millisecond)
	defer cancel()
	started := time.Now()
	startWaitCount := db.Stats().WaitCount
	result := make(chan error, 1)
	go func() {
		conn, err := db.Conn(waitCtx)
		if err == nil {
			_ = conn.Close()
			err = Failure(ProtocolViolation, "full pool granted an additional connection")
		}
		result <- err
	}()
	if step.CancelWaiter {
		timer := time.NewTicker(time.Millisecond)
		defer timer.Stop()
		for db.Stats().WaitCount == startWaitCount {
			select {
			case <-timer.C:
			case err := <-result:
				return err
			}
		}
		cancel()
	}
	err := <-result
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		if errors.Is(context.Cause(ctx), context.Canceled) {
			return context.Canceled
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if !step.CancelWaiter && errors.Is(err, context.DeadlineExceeded) {
		elapsed := time.Since(started)
		minimum := minimumPoolWait(step.AcquireTimeoutMS)
		if elapsed < minimum {
			return Failure(ProtocolViolation, fmt.Sprintf(
				"full pool timed out after %dms, before the configured %dms wait deadline",
				elapsed/time.Millisecond, step.AcquireTimeoutMS,
			))
		}
	}
	return err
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
