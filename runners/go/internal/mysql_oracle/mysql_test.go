package mysql_oracle

import (
	"database/sql"
	"reflect"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

func TestCanonicalValues(t *testing.T) {
	for _, tc := range []struct {
		value any
		db    string
		want  contract.Value
	}{
		{nil, "VARCHAR", contract.Null()},
		{"", "VARCHAR", contract.Text("")},
		{int64(123), "BIGINT", contract.Text("123")},
		{[]byte("1970-01-01"), "DATE", contract.Text("1970-01-01")},
		{[]byte{'a', 0, 255}, "BLOB", contract.Scalar("bytes_b64", "YQD/")},
		{[]byte{'a', 0, 'b'}, "VARCHAR", contract.Scalar("bytes_b64", "YQBi")},
	} {
		if got := encodeCell(tc.value, tc.db); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("encodeCell(%v, %s) = %v, want %v", tc.value, tc.db, got, tc.want)
		}
	}
	params, err := decodeParams([]contract.Input{
		{Kind: "text", Val: "text"}, {Kind: "null"}, {Kind: "int", Val: "-19"}, {Kind: "bytes_b64", Val: "AA=="},
	})
	want := []any{"text", nil, int64(-19), []byte{0}}
	if err != nil || !reflect.DeepEqual(params, want) {
		t.Fatalf("decoded params = %v, %v, want %v", params, err, want)
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err      error
		category string
		code     string
	}{
		{&mysql.MySQLError{Number: 1045}, "auth_failed", "1045"},
		{&mysql.MySQLError{Number: 1064}, "server_rejected", "1064"},
		{&mysql.MySQLError{Number: 1037}, "oom", "1037"},
		{mysql.ErrPktTooLarge, "frame_too_large", ""},
		{mysql.ErrMalformPkt, "protocol_violation", ""},
		{mysql.ErrNoTLS, "tls_error", ""},
		{sql.ErrConnDone, "closed", ""},
	} {
		if category, code := New(contract.Target{}).Classify(tc.err); category != tc.category || code != tc.code {
			t.Errorf("Classify(%v) = %q, %q, want %q, %q", tc.err, category, code, tc.category, tc.code)
		}
	}
}
