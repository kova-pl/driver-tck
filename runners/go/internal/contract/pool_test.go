package contract

import (
	"context"
	"database/sql"
	"database/sql/driver"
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

type deadlinePoolSession struct{}

func (*deadlinePoolSession) Connect(context.Context) error { return nil }
func (*deadlinePoolSession) Close(context.Context) error   { return nil }
func (*deadlinePoolSession) Alive() bool                   { return true }
func (*deadlinePoolSession) TxStatus() string              { return "none" }
func (*deadlinePoolSession) Classify(err error) (string, string) {
	return CommonError(err)
}
func (*deadlinePoolSession) Execute(ctx context.Context, step Step) (Value, []Value, error) {
	db := SingleConnectionPool(sql.OpenDB(deadlinePoolConnector{}))
	defer db.Close()
	return nil, nil, PoolWait(ctx, db, step)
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
	req := Request{
		Target: Target{TimeoutMS: 20},
		Steps:  []Step{{ID: "timeout", Op: "pg.pool_wait", AcquireTimeoutMS: 60}},
	}
	result := Result{}
	if err := executeSteps(context.Background(), req, &deadlinePoolSession{}, &result); err != nil {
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
