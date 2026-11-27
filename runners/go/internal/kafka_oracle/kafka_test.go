package kafka_oracle

import (
	"encoding/json"
	"testing"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

func TestRecordEncoding(t *testing.T) {
	key, value := "AAE=", "bnVsbA=="
	record, err := decodeRecord("tck-topic", contract.Record{
		KeyB64: &key, ValB64: &value, Headers: []contract.RecordHeader{{Key: "h", Value: "/w=="}},
	})
	if err != nil || record.Topic != "tck-topic" {
		t.Fatalf("decode record: %v, %v", record, err)
	}
	record.Partition, record.Offset = 1, 15
	got, err := json.Marshal(encodeRecords([]*kgo.Record{
		{Partition: 1, Offset: 17}, record, {Partition: 0, Offset: 3},
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"kafka_records","records":[{"partition":0,"offset_rel":0,"key_b64":"","val_b64":"","headers":[]},{"partition":1,"offset_rel":0,"key_b64":"AAE=","val_b64":"bnVsbA==","headers":[{"k":"h","v_b64":"/w=="}]},{"partition":1,"offset_rel":2,"key_b64":"","val_b64":"","headers":[]}]}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err      error
		category string
		code     string
	}{
		{kerr.UnknownTopicOrPartition, "server_rejected", "3"},
		{kerr.SaslAuthenticationFailed, "auth_failed", "58"},
		{kerr.InvalidRequest, "protocol_violation", "42"},
		{kerr.MessageTooLarge, "frame_too_large", "10"},
		{kerr.NetworkException, "transport_error", "13"},
		{kerr.RequestTimedOut, "timeout", "7"},
		{kgo.ErrClientClosed, "closed", ""},
	} {
		if category, code := New(contract.Request{}).Classify(tc.err); category != tc.category || code != tc.code {
			t.Errorf("Classify(%v) = %q, %q, want %q, %q", tc.err, category, code, tc.category, tc.code)
		}
	}
}
