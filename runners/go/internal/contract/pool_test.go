package contract

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
)

type failingPoolConnector struct{ err error }

func (c failingPoolConnector) Connect(context.Context) (driver.Conn, error) { return nil, c.err }
func (c failingPoolConnector) Driver() driver.Driver                        { return nil }

type deadlinePoolConnector struct{}

func (deadlinePoolConnector) Connect(ctx context.Context) (driver.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (deadlinePoolConnector) Driver() driver.Driver { return nil }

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
	return CommonError(err)
}
func (s *poolWaitSession) Execute(ctx context.Context, step Step) (Value, []Value, error) {
	return nil, nil, PoolWait(ctx, s.db, step)
}

func TestPoolWaitReportsInitialLeaseFailure(t *testing.T) {
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			db := SingleConnectionPool(sql.OpenDB(failingPoolConnector{err: cause}))
			defer db.Close()

			err := PoolWait(context.Background(), db, Step{AcquireTimeoutMS: 60})
			if category, _ := CommonError(err); category != TransportError {
				t.Fatalf("initial lease failure classified as %q: %v", category, err)
			}
			if got, want := err.Error(), "pool contention setup failed to acquire initial lease: "+cause.Error(); got != want {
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
