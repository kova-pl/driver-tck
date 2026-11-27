package kafka_oracle

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

func TestBrokerDataFailureIsTerminalWhileMetadataSocketIsOpen(t *testing.T) {
	for _, key := range []kmsg.Key{kmsg.Produce, kmsg.Fetch} {
		t.Run(kmsg.NameForKey(int16(key)), func(t *testing.T) {
			sockets := new(socketHooks)
			s := Session{client: new(kgo.Client), sockets: sockets}
			broker := kgo.BrokerMetadata{}
			sockets.OnBrokerConnect(broker, 0, nil, nil)
			sockets.OnBrokerConnect(broker, 0, nil, nil)
			sockets.OnBrokerE2E(broker, int16(kmsg.Metadata), kgo.BrokerE2E{ReadErr: io.EOF})
			sockets.OnBrokerE2E(broker, int16(key), kgo.BrokerE2E{ReadErr: context.Canceled})
			_, _, pollErr := s.dataResult(nil, context.DeadlineExceeded)
			if !s.Alive() || !errors.Is(pollErr, context.DeadlineExceeded) {
				t.Fatal("cancellation or empty poll invalidated a healthy data path")
			}
			sockets.OnBrokerE2E(broker, int16(key), kgo.BrokerE2E{ReadErr: io.ErrUnexpectedEOF})
			sockets.OnBrokerDisconnect(broker, nil)
			_, _, err := s.dataResult(nil, context.DeadlineExceeded)
			if s.Alive() || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("Alive = %v, data error = %v, want a terminal socket failure", s.Alive(), err)
			}
		})
	}
}

func TestBrokerReportedNetworkFailureIsTerminal(t *testing.T) {
	sockets := new(socketHooks)
	s := Session{client: new(kgo.Client), sockets: sockets}
	sockets.OnBrokerConnect(kgo.BrokerMetadata{}, 0, nil, nil)
	_, _, err := s.dataResult(nil, kerr.NetworkException)
	if s.Alive() || !errors.Is(err, kerr.NetworkException) {
		t.Fatalf("Alive = %v, data error = %v, want terminal broker failure", s.Alive(), err)
	}
}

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
		{Partition: 1, Offset: 17, Value: []byte{}}, record, {Partition: 0, Offset: 3, Value: []byte{}},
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

func TestTombstoneIsDistinctFromEmptyValue(t *testing.T) {
	empty := ""
	for _, input := range []*string{nil, &empty} {
		record, err := decodeRecord("topic", contract.Record{ValB64: input})
		if err != nil || (record.Value == nil) != (input == nil) {
			t.Fatalf("decodeRecord: value=%#v, error=%v", record.Value, err)
		}
		encoded := encodeRecords([]*kgo.Record{record})["records"].([]recordObservation)[0]
		if (encoded.ValueB64 == nil) != (input == nil) || encoded.ValueB64 != nil && *encoded.ValueB64 != "" {
			t.Fatalf("encoded value: %#v", encoded.ValueB64)
		}
	}
}

func TestExclusiveAssignment(t *testing.T) {
	all := []int32{0, 1}
	first := groupAssignment{Member: "member-a", Generation: 3, Partitions: []int32{0}}
	for _, tc := range []struct {
		name   string
		second groupAssignment
		want   bool
	}{
		{"complete", groupAssignment{"member-b", 3, []int32{1}}, true},
		{"overlap", groupAssignment{"member-b", 3, []int32{0, 1}}, false},
		{"omitted", groupAssignment{"member-b", 3, nil}, false},
		{"different generation", groupAssignment{"member-b", 4, []int32{1}}, false},
		{"same member", groupAssignment{"member-a", 3, []int32{1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exclusiveAssignment(all, first, tc.second); got != tc.want {
				t.Fatalf("exclusive assignment = %t, want %t", got, tc.want)
			}
		})
	}
}
