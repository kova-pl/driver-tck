package sqlite_oracle

import (
	"reflect"
	"testing"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

func TestMemoryPoolRecycle(t *testing.T) {
	ctx := t.Context()
	session := New(contract.Target{Database: ":memory:"})
	if err := session.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	value, _, err := session.Execute(ctx, contract.Step{
		Op:       "sqlite.pool_recycle",
		DirtySQL: []string{"PRAGMA foreign_keys = OFF"},
		SQL:      "PRAGMA foreign_keys",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := contract.Rows("", 0, []string{"foreign_keys"}, [][]contract.Value{{contract.Scalar("int", int64(1))}})
	if !reflect.DeepEqual(value, want) {
		t.Errorf("recycled borrower = %+v, want %+v", value, want)
	}
}

func TestTransactionStatusAfterImplicitRollbackAndOutermostSavepoint(t *testing.T) {
	req := contract.Request{
		Protocol: "sqlite", Target: contract.Target{Database: ":memory:"},
		Steps: []contract.Step{
			{Op: "connect"},
			{Op: "sqlite.exec", SQL: "CREATE TABLE t (id INTEGER PRIMARY KEY)"},
			{Op: "sqlite.exec", SQL: "INSERT INTO t VALUES (1)"},
			{Op: "sqlite.exec", SQL: "CREATE TABLE other (id INTEGER)"},
			{Op: "sqlite.exec", SQL: "BEGIN"},
			{Op: "sqlite.exec", SQL: "INSERT OR ROLLBACK INTO t VALUES (1)"},
			{Op: "sqlite.savepoint", Name: "quoted \" name"},
			{Op: "sqlite.release_savepoint", Name: "quoted \" name"},
			{Op: "close"},
		},
	}
	result, err := contract.Execute(t.Context(), req, New(req.Target))
	if err != nil {
		t.Fatal(err)
	}
	wantTx := []string{"idle", "idle", "idle", "idle", "in_tx", "idle", "in_tx", "idle", "none"}
	for i, step := range result.Steps {
		if step.TxStatus != wantTx[i] {
			t.Errorf("step %d (%s): wanted transaction status %q, got %+v", i, step.Op, wantTx[i], step)
		}
		if i == 5 {
			if step.ErrorCategory != contract.ServerRejected || step.ProtocolCode != "1555" || !step.ConnAliveAfter {
				t.Errorf("implicit rollback: %+v", step)
			}
		} else if step.Outcome != "ok" {
			t.Errorf("step %d: %+v", i, step)
		}
	}
	if got := result.Steps[3].Value; !reflect.DeepEqual(got, contract.Rows("", 0, nil, nil)) {
		t.Errorf("DDL following insert reported %+v", got)
	}
	if result.Audit.FDDelta != 0 {
		t.Errorf("descriptor leak: %+v", result.Audit)
	}
}
