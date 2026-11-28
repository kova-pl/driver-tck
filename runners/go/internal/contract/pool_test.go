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
