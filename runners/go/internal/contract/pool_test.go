package contract

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

type failingPoolConnector struct{ err error }

func (c failingPoolConnector) Connect(context.Context) (driver.Conn, error) { return nil, c.err }
func (c failingPoolConnector) Driver() driver.Driver                        { return nil }

type deadlinePoolConnector struct{ err error }

func (c deadlinePoolConnector) Connect(ctx context.Context) (driver.Conn, error) {
	<-ctx.Done()
	if c.err != nil {
		return nil, c.err
	}
	return nil, ctx.Err()
}
func (deadlinePoolConnector) Driver() driver.Driver { return nil }

type poolDBError struct{ category, code string }

func (e *poolDBError) Error() string { return "database rejected the connection: " + e.code }

type idlePoolConnector struct{}

func (idlePoolConnector) Connect(context.Context) (driver.Conn, error) { return idlePoolConn{}, nil }
func (idlePoolConnector) Driver() driver.Driver                        { return idlePoolDriver{} }

type idlePoolDriver struct{}

func (idlePoolDriver) Open(string) (driver.Conn, error) { return idlePoolConn{}, nil }

type idlePoolConn struct{}

func (idlePoolConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (idlePoolConn) Close() error                        { return nil }
func (idlePoolConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

type poolWaitSession struct{ db *sql.DB }

func (*poolWaitSession) Connect(context.Context) error { return nil }
func (*poolWaitSession) Close(context.Context) error   { return nil }
func (*poolWaitSession) Alive() bool                   { return true }
func (*poolWaitSession) TxStatus() string              { return "none" }
func (*poolWaitSession) Classify(err error) (string, string) {
	var dbErr *poolDBError
	if errors.As(err, &dbErr) {
		return dbErr.category, dbErr.code
	}
	return CommonError(err)
}
func (s *poolWaitSession) Execute(ctx context.Context, step Step) (Value, []Value, error) {
	return nil, nil, PoolWait(ctx, s.db, step)
}

func TestPoolWaitReportsInitialLeaseFailure(t *testing.T) {
	for _, cause := range []error{
		context.DeadlineExceeded,
		context.Canceled,
		fmt.Errorf("socket read: %w", os.ErrDeadlineExceeded),
	} {
		t.Run(cause.Error(), func(t *testing.T) {
			db := SingleConnectionPool(sql.OpenDB(failingPoolConnector{err: cause}))
			defer db.Close()

			step := Step{Op: "pg.pool_wait", AcquireTimeoutMS: 60}
			if err := PoolWait(context.Background(), db, step); !errors.Is(err, cause) {
				t.Fatalf("initial lease failure = %v, want wrapped %v", err, cause)
			}
			obs := observe(context.Background(), time.Second, &poolWaitSession{db: db}, step)
			if obs.ErrorCategory != TransportError || obs.ProtocolCode != "" {
				t.Fatalf("initial lease failure = %+v, want transport_error without a protocol code", obs)
			}
			if got, want := obs.ErrorMessage, "pool contention setup failed to acquire initial lease: "+cause.Error(); got != want {
				t.Errorf("error = %q, want %q", got, want)
			}
		})
	}
}

func TestExecutePreservesInitialLeaseFailureAtStepDeadline(t *testing.T) {
	db := SingleConnectionPool(sql.OpenDB(deadlinePoolConnector{}))
	defer db.Close()
	req := Request{
		Target: Target{TimeoutMS: 20},
		Steps:  []Step{{ID: "timeout", Op: "pg.pool_wait", AcquireTimeoutMS: 60}},
	}
	result := Result{}
	if err := executeSteps(context.Background(), req, &poolWaitSession{db: db}, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Steps) != 1 {
		t.Fatalf("steps = %d, want 1", len(result.Steps))
	}
	observation := result.Steps[0]
	if observation.ErrorCategory != TransportError {
		t.Fatalf("error category = %q, want %q; observation = %+v",
			observation.ErrorCategory, TransportError, observation)
	}
	if observation.ElapsedMS < float64(req.Target.TimeoutMS)-1 {
		t.Fatalf("setup failure was emitted before the outer deadline: %+v", observation)
	}
	wantPrefix := "pool contention setup failed to acquire initial lease:"
	if len(observation.ErrorMessage) < len(wantPrefix) || observation.ErrorMessage[:len(wantPrefix)] != wantPrefix {
		t.Fatalf("error message = %q, want prefix %q", observation.ErrorMessage, wantPrefix)
	}
}

func TestObservePreservesTypedPoolSetupFailureAfterStepDeadline(t *testing.T) {
	for _, cause := range []*poolDBError{
		{category: ServerRejected, code: "53300"},
		{category: TransportError, code: "08006"},
	} {
		t.Run(cause.code, func(t *testing.T) {
			db := SingleConnectionPool(sql.OpenDB(deadlinePoolConnector{err: cause}))
			defer db.Close()

			step := Step{ID: "wait", Op: "pg.pool_wait", AcquireTimeoutMS: 60}
			obs := observe(context.Background(), 20*time.Millisecond, &poolWaitSession{db: db}, step)
			if obs.ErrorCategory != cause.category || obs.ProtocolCode != cause.code {
				t.Fatalf("observation = %+v, want %s with code %s", obs, cause.category, cause.code)
			}
		})
	}
}

func TestExecutePoolWaitDeadlineOrdering(t *testing.T) {
	tests := []struct {
		name                                  string
		timeoutMS, acquireTimeoutMS, cancelMS int
		want                                  string
	}{
		{"step cancellation first", 2000, 1000, 100, Cancelled},
		{"acquisition timeout first", 2000, 60, 1000, Timeout},
		{"step timeout first", 100, 1000, 0, Timeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := SingleConnectionPool(sql.OpenDB(idlePoolConnector{}))
			defer db.Close()
			req := Request{
				Target: Target{TimeoutMS: tt.timeoutMS},
				Steps: []Step{{
					ID: "wait", Op: "pg.pool_wait", AcquireTimeoutMS: tt.acquireTimeoutMS,
					CancelAfterMS: tt.cancelMS, CancelWaiter: false,
				}},
			}
			result := Result{}
			if err := executeSteps(context.Background(), req, &poolWaitSession{db: db}, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Steps) != 1 || result.Steps[0].ErrorCategory != tt.want {
				t.Fatalf("observations = %+v, want one %q observation", result.Steps, tt.want)
			}
			if stats := db.Stats(); stats.WaitCount != 1 || stats.InUse != 0 {
				t.Fatalf("expected one queued acquisition and no remaining leases: %+v", stats)
			}
		})
	}
}

func TestPoolWaitRejectsTimeoutWithoutQueuing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// With capacity available, acquisition times out in Connect without queuing.
		db := SingleConnectionPool(sql.OpenDB(deadlinePoolConnector{}))
		defer db.Close()

		step := Step{Op: "pg.pool_wait", AcquireTimeoutMS: 20}
		err := waitForPoolLease(context.Background(), db, step)
		if category, _ := CommonError(err); category != ProtocolViolation || err.Error() != "pool waiter did not queue" {
			t.Fatalf("pool wait error = %v (%s), want protocol_violation for missing queue entry", err, category)
		}
		if stats := db.Stats(); stats.WaitCount != 0 || stats.InUse != 0 {
			t.Fatalf("expected no queued acquisitions or remaining leases: %+v", stats)
		}
	})
}

func TestPoolWaitRejectsUnsolicitedCancellation(t *testing.T) {
	db := SingleConnectionPool(sql.OpenDB(failingPoolConnector{err: context.Canceled}))
	defer db.Close()

	step := Step{Op: "pg.pool_wait", AcquireTimeoutMS: 1000, CancelWaiter: true}
	err := waitForPoolLease(t.Context(), db, step)
	if category, _ := CommonError(err); category != ProtocolViolation || err.Error() != "pool waiter cancelled before parent issued cancel" {
		t.Fatalf("pool wait error = %v (%s), want protocol_violation for unsolicited cancellation", err, category)
	}
}

type delayedPoolWaitSession struct{ *poolWaitSession }

func (s delayedPoolWaitSession) Execute(ctx context.Context, step Step) (Value, []Value, error) {
	value, pushes, err := s.poolWaitSession.Execute(ctx, step)
	<-ctx.Done()
	return value, pushes, err
}

func TestObservePreservesAcquisitionTimeoutAfterStepCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := SingleConnectionPool(sql.OpenDB(idlePoolConnector{}))
		defer db.Close()
		session := delayedPoolWaitSession{&poolWaitSession{db: db}}
		step := Step{ID: "wait", Op: "pg.pool_wait", AcquireTimeoutMS: 20, CancelAfterMS: 100}

		obs := observe(context.Background(), time.Second, session, step)
		if obs.ErrorCategory != Timeout || obs.ProtocolCode != "" || obs.ElapsedMS < float64(step.CancelAfterMS) {
			t.Fatalf("observation = %+v, want acquisition timeout reported after step cancellation", obs)
		}
		if stats := db.Stats(); stats.WaitCount != 1 || stats.InUse != 0 {
			t.Fatalf("expected one queued acquisition and no remaining leases: %+v", stats)
		}
	})
}

func TestObservePreservesExplicitWaiterCancellationAfterStepDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := SingleConnectionPool(sql.OpenDB(idlePoolConnector{}))
		defer db.Close()
		session := delayedPoolWaitSession{&poolWaitSession{db: db}}
		step := Step{ID: "wait", Op: "pg.pool_wait", AcquireTimeoutMS: 1000, CancelWaiter: true}
		timeout := 100 * time.Millisecond

		obs := observe(context.Background(), timeout, session, step)
		if obs.Outcome != "err" || obs.ErrorCategory != Cancelled || obs.ProtocolCode != "" || obs.ElapsedMS < float64(timeout/time.Millisecond) {
			t.Fatalf("observation = %+v, want explicit waiter cancellation reported after the step deadline", obs)
		}
		if stats := db.Stats(); stats.WaitCount != 1 || stats.InUse != 0 {
			t.Fatalf("expected one queued acquisition and no remaining leases: %+v", stats)
		}
	})
}
