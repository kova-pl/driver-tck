package pg_oracle

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

func TestCanonicalValues(t *testing.T) {
	for _, tc := range []struct {
		input []byte
		want  contract.Value
	}{
		{nil, contract.Null()},
		{[]byte{}, contract.Text("")},
		{[]byte("42"), contract.Text("42")},
		{[]byte{255}, contract.Scalar("bytes_b64", "/w==")},
	} {
		if got := encodeCell(tc.input); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("encodeCell(%v) = %v, want %v", tc.input, got, tc.want)
		}
	}
	if got := affectedRows(pgconn.NewCommandTag("SELECT 3")); got != 0 {
		t.Errorf("SELECT affected rows: %d", got)
	}
	if got := affectedRows(pgconn.NewCommandTag("INSERT 0 3")); got != 3 {
		t.Errorf("INSERT affected rows: %d", got)
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err      error
		category string
		code     string
	}{
		{&pgconn.PgError{Code: "23505"}, "server_rejected", "23505"},
		{&pgconn.PgError{Code: "28P01"}, "auth_failed", "28P01"},
		{&pgproto3.ExceededMaxBodyLenErr{}, "frame_too_large", ""},
		{errors.New("failed SASL auth"), "auth_failed", ""},
		{fmt.Errorf("failed SASL auth: %w", io.ErrUnexpectedEOF), "transport_error", ""},
		{errors.New("server refused TLS connection"), "tls_error", ""},
		{errors.New("unknown message type"), "protocol_violation", ""},
	} {
		if category, code := New(contract.Target{}).Classify(tc.err); category != tc.category || code != tc.code {
			t.Errorf("Classify(%v) = %q, %q, want %q, %q", tc.err, category, code, tc.category, tc.code)
		}
	}
}
