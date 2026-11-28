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

func TestIncrementalBlobSkipsUpdateTriggerAndRollsBackOnRangeError(t *testing.T) {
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
	_, _, err := session.Execute(ctx, contract.Step{Op: "sqlite.exec", SQL: `
		CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);
		CREATE TABLE updates (blob_id INTEGER);
		CREATE TRIGGER log_update AFTER UPDATE ON blobs
		BEGIN INSERT INTO updates VALUES (NEW.id); END;
		INSERT INTO blobs VALUES (1, zeroblob(4));
	`})
	if err != nil {
		t.Fatal(err)
	}
	step := contract.Step{
		Op: "sqlite.blob_io", Table: "blobs", Column: "data", RowID: 1,
		Writes: []contract.BlobWrite{{Offset: 1, ValueB64: "QUI="}},
		Reads:  []contract.BlobRead{{Offset: 1, Length: 2}},
	}
	value, _, err := session.Execute(ctx, step)
	if err != nil {
		t.Fatal(err)
	}
	want := contract.Value{"kind": "array", "items": []contract.Value{
		contract.Scalar("int", int64(4)), contract.Bytes([]byte("AB")),
	}}
	if !reflect.DeepEqual(value, want) {
		t.Errorf("incremental BLOB result = %+v, want %+v", value, want)
	}

	step.Writes = []contract.BlobWrite{{Offset: 0, ValueB64: "WA=="}}
	step.Reads = []contract.BlobRead{{Offset: 3, Length: 2}}
	_, _, err = session.Execute(ctx, step)
	if category, code := session.Classify(err); category != contract.ProtocolViolation || code != "25" {
		t.Fatalf("out-of-range read reported %q (%s), error %v", category, code, err)
	}

	var data []byte
	var updates int
	err = session.conn.QueryRowContext(ctx, "SELECT data, (SELECT count(*) FROM updates) FROM blobs WHERE id = 1").Scan(&data, &updates)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "\x00AB\x00" || updates != 0 {
		t.Errorf("stored BLOB = %x, AFTER UPDATE count = %d, want 00414200 and 0", data, updates)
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
