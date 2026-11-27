package kafka_oracle

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl/plain"
)

type Session struct {
	contract.NoTransaction
	target           contract.Target
	client           *kgo.Client
	group            string
	idempotent       bool
	retryProduce     bool
	setupErr         error
	compressions     map[string]bool
	compressor       *batchCompressor
	rebalanceEnabled bool
	assignments      *assignmentTracker

	sockets     *socketHooks
	buffered    map[string][]*kgo.Record
	uncommitted map[string]map[int32]*kgo.Record
}

func New(req contract.Request) *Session {
	s := &Session{target: req.Target, compressions: make(map[string]bool)}
	var groupSet, idempotenceSet bool
	for _, step := range req.Steps {
		switch step.Op {
		case "kafka.produce":
			s.compressions[step.Compression] = true
			if idempotenceSet && (s.idempotent != step.Idempotent || s.retryProduce != step.RetryOnce) {
				s.setupErr = contract.Failure(contract.NotImplemented, "Kafka steps require different producer recovery settings")
			}
			s.idempotent, s.retryProduce, idempotenceSet = step.Idempotent, step.RetryOnce, true
		case "kafka.consume", "kafka.commit", "kafka.rebalance_sync":
			s.rebalanceEnabled = s.rebalanceEnabled || step.Op == "kafka.rebalance_sync"
			group := s.groupFor(step)
			if groupSet && s.group != group {
				s.setupErr = contract.Failure(contract.NotImplemented, "Kafka steps require different consumer groups")
			}
			s.group, groupSet = group, true
		}
	}
	if s.retryProduce && !s.idempotent {
		s.setupErr = contract.Failure(contract.ProtocolViolation, "Kafka produce recovery requires idempotence")
	}
	return s
}

type brokerFailure struct{ err error }

type socketHooks struct {
	live         atomic.Int64
	terminal     atomic.Pointer[brokerFailure]
	produceRetry atomic.Bool
}

func (h *socketHooks) OnBrokerConnect(_ kgo.BrokerMetadata, _ time.Duration, _ net.Conn, err error) {
	if err == nil {
		h.live.Add(1)
	}
}

func (h *socketHooks) OnBrokerDisconnect(_ kgo.BrokerMetadata, _ net.Conn) {
	h.live.Add(-1)
}

func (h *socketHooks) OnBrokerE2E(_ kgo.BrokerMetadata, key int16, exchange kgo.BrokerE2E) {
	if kmsg.Key(key) != kmsg.Produce && kmsg.Key(key) != kmsg.Fetch {
		return
	}
	// Fetch I/O can fail in the background and surface to the caller only
	// as an expired poll. Retain the socket failure across cluster reconnects.
	err := exchange.Err()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		if kmsg.Key(key) == kmsg.Produce && h.produceRetry.CompareAndSwap(true, false) {
			return
		}
		h.terminal.CompareAndSwap(nil, &brokerFailure{err})
	}
}

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	if s.setupErr != nil {
		return s.setupErr
	}
	_ = s.Close(ctx)
	tlsConfig, err := s.target.TLSConfig()
	if err != nil {
		return err
	}
	timeout := s.target.Timeout()
	sockets := new(socketHooks)
	opts := []kgo.Opt{
		kgo.SeedBrokers(s.target.Address()), kgo.ClientID("keel-tck-go"),
		kgo.DialTimeout(timeout), kgo.RequestTimeoutOverhead(timeout),
		kgo.RequestRetries(0), kgo.RecordRetries(0), kgo.UnknownTopicRetries(0),
		kgo.RecordDeliveryTimeout(timeout),
		kgo.AllowIdempotentProduceCancellation(),
		kgo.FetchMaxWait(250 * time.Millisecond), kgo.KeepRetryableFetchErrors(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.WithHooks(sockets),
	}
	if s.retryProduce {
		opts = append(opts, kgo.RecordRetries(1), kgo.ProducerLinger(10*time.Millisecond), kgo.MetadataMinAge(100*time.Millisecond),
			kgo.RecordPartitioner(kgo.StickyKeyPartitioner(nil)))
	}
	compression, err := s.compressionOption()
	if err != nil {
		return err
	}
	if compression != nil {
		opts = append(opts, compression)
	}
	if !s.idempotent {
		opts = append(opts, kgo.DisableIdempotentWrite())
	}
	if s.group != "" {
		opts = append(opts, kgo.ConsumerGroup(s.group), kgo.DisableAutoCommit())
	}
	if s.rebalanceEnabled && s.group != "" {
		s.assignments = new(assignmentTracker)
		opts = append(opts, kgo.Balancers(kgo.CooperativeStickyBalancer()),
			kgo.OnPartitionsAssigned(s.assignments.assigned),
			kgo.OnPartitionsRevoked(s.assignments.revoked),
			kgo.OnPartitionsLost(s.assignments.revoked))
	}
	if tlsConfig != nil {
		opts = append(opts, kgo.DialTLSConfig(tlsConfig))
	}
	if s.target.User != "" || s.target.Password != "" {
		opts = append(opts, kgo.SASL(plain.Auth{User: s.target.User, Pass: s.target.Password}.AsMechanism()))
	}
	client, err := kgo.NewClient(opts...)
	if err != nil {
		return contract.Failure(contract.ProtocolViolation, err.Error())
	}
	s.client, s.sockets = client, sockets
	if err := s.probe(ctx, ""); err != nil {
		_ = s.Close(ctx)
		return err
	}
	s.buffered = make(map[string][]*kgo.Record)
	s.uncommitted = make(map[string]map[int32]*kgo.Record)
	return nil
}

func (s *Session) Close(ctx context.Context) error {
	if s.client == nil {
		return nil
	}
	var err error
	if s.group != "" {
		err = s.client.LeaveGroupContext(ctx)
	}
	s.client.Close()
	s.client, s.sockets, s.buffered, s.uncommitted = nil, nil, nil, nil
	s.compressor, s.assignments = nil, nil
	return err
}

func (s *Session) Alive() bool {
	return s.client != nil && s.sockets.terminal.Load() == nil && s.sockets.live.Load() > 0
}

func (s *Session) topicFor(step contract.Step) string {
	if step.Topic != "" {
		return step.Topic
	}
	return s.target.Topic
}

func (s *Session) groupFor(step contract.Step) string {
	if step.GroupID != "" {
		return step.GroupID
	}
	return s.target.GroupID
}

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	topic := s.topicFor(step)
	switch step.Op {
	case "kafka.produce", "kafka.consume", "kafka.commit", "kafka.sentinel", "kafka.rebalance_sync":
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}
	if topic == "" && step.Op != "kafka.sentinel" {
		return nil, nil, contract.Failure(contract.ProtocolViolation, "Kafka topic is required")
	}
	switch step.Op {
	case "kafka.produce":
		s.sockets.produceRetry.Store(step.RetryOnce)
		value, err := s.produce(ctx, topic, step.Records, step.Compression)
		s.sockets.produceRetry.Store(false)
		return s.dataResult(value, err)
	case "kafka.consume":
		if step.TimeoutMS > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(step.TimeoutMS)*time.Millisecond)
			defer cancel()
		}
		value, err := s.consume(ctx, topic, step.MaxRecords)
		return s.dataResult(value, err)
	case "kafka.commit":
		return nil, nil, s.commit(ctx, topic, step.RecoverGeneration)
	case "kafka.rebalance_sync":
		value, err := s.rebalance(ctx, topic, step)
		return value, nil, err
	default:
		return nil, nil, s.probe(ctx, topic)
	}
}

func (s *Session) dataResult(value contract.Value, err error) (contract.Value, []contract.Value, error) {
	category, _ := s.Classify(err)
	switch category {
	case contract.TransportError, contract.TLSError, contract.Closed:
		s.sockets.terminal.CompareAndSwap(nil, &brokerFailure{err})
	}
	if terminal := s.sockets.terminal.Load(); terminal != nil {
		return nil, nil, terminal.err
	}
	return value, nil, err
}

func (s *Session) probe(ctx context.Context, topic string) error {
	_, err := s.topicPartitions(ctx, topic)
	return err
}

func (s *Session) topicPartitions(ctx context.Context, topic string) ([]int32, error) {
	req := kmsg.NewPtrMetadataRequest()
	req.Topics = []kmsg.MetadataRequestTopic{}
	if topic != "" {
		req.Topics = append(req.Topics, kmsg.MetadataRequestTopic{Topic: &topic})
	}
	response, err := s.client.SeedBrokers()[0].Request(ctx, req)
	if err != nil {
		return nil, err
	}
	metadata := response.(*kmsg.MetadataResponse)
	if topic == "" {
		return nil, nil
	}
	for _, t := range metadata.Topics {
		if t.Topic == nil || *t.Topic != topic {
			continue
		}
		if err := kerr.ErrorForCode(t.ErrorCode); err != nil {
			return nil, err
		}
		partitions := make([]int32, 0, len(t.Partitions))
		for _, partition := range t.Partitions {
			if err := kerr.ErrorForCode(partition.ErrorCode); err != nil {
				return nil, err
			}
			partitions = append(partitions, partition.Partition)
		}
		slices.Sort(partitions)
		return partitions, nil
	}
	return nil, contract.Failure(contract.ProtocolViolation, "Kafka metadata omitted the requested topic")
}

func (s *Session) produce(ctx context.Context, topic string, input []contract.Record, compression string) (contract.Value, error) {
	records := make([]*kgo.Record, 0, len(input))
	for _, record := range input {
		decoded, err := decodeRecord(topic, record)
		if err != nil {
			return nil, err
		}
		records = append(records, decoded)
	}
	if s.compressor != nil {
		s.compressor.current.Store(&compression)
	}
	if err := s.client.ProduceSync(ctx, records...).FirstErr(); err != nil {
		return nil, err
	}
	return encodeRecords(records), nil
}

func (s *Session) consume(ctx context.Context, topic string, limit int) (contract.Value, error) {
	if limit < 0 {
		return nil, contract.Failure(contract.ProtocolViolation, "Kafka max_records must be nonnegative")
	}
	if limit == 0 {
		limit = 1
	}
	s.client.AddConsumeTopics(topic)
	for len(s.buffered[topic]) < limit {
		fetches := s.client.PollRecords(ctx, limit-len(s.buffered[topic]))
		var fetchErr error
		for _, failure := range fetches.Errors() {
			if (failure.Topic == topic || failure.Topic == "") && fetchErr == nil {
				fetchErr = failure.Err
			}
		}
		fetches.EachRecord(func(record *kgo.Record) {
			s.buffered[record.Topic] = append(s.buffered[record.Topic], record)
		})
		if fetchErr != nil {
			if errors.Is(fetchErr, context.DeadlineExceeded) && !errors.Is(context.Cause(ctx), context.Canceled) && len(s.buffered[topic]) > 0 {
				break
			}
			return nil, fetchErr
		}
	}
	buffer := s.buffered[topic]
	size := min(limit, len(buffer))
	records := slices.Clone(buffer[:size])
	clear(buffer[:size])
	if size == len(buffer) {
		delete(s.buffered, topic)
	} else {
		s.buffered[topic] = buffer[size:]
	}
	if s.group != "" {
		for _, record := range records {
			offsets := s.uncommitted[topic]
			if offsets == nil {
				offsets = make(map[int32]*kgo.Record)
				s.uncommitted[topic] = offsets
			}
			if prev := offsets[record.Partition]; prev == nil || record.Offset > prev.Offset {
				offsets[record.Partition] = record
			}
		}
	}
	return encodeRecords(records), nil
}

func (s *Session) commit(ctx context.Context, topic string, recoverGeneration bool) error {
	if s.group == "" {
		return contract.Failure(contract.ProtocolViolation, "Kafka commit requires a consumer group")
	}
	var records []*kgo.Record
	for _, record := range s.uncommitted[topic] {
		records = append(records, record)
	}
	if len(records) == 0 {
		return nil
	}
	_, generation := s.client.GroupMetadata()
	err := s.client.CommitRecords(ctx, records...)
	if recoverGeneration && errors.Is(err, kerr.IllegalGeneration) {
		err = waitForRebalance(ctx, "consumer generation renewal", func() (bool, error) {
			_, current := s.client.GroupMetadata()
			return current > generation, nil
		})
		if err == nil {
			err = s.client.CommitRecords(ctx, records...)
		}
	}
	if err != nil {
		return err
	}
	delete(s.uncommitted, topic)
	return nil
}

func decodeRecord(topic string, input contract.Record) (*kgo.Record, error) {
	record := &kgo.Record{Topic: topic}
	var err error
	if input.KeyB64 != nil {
		record.Key, err = decodeBytes(*input.KeyB64)
		if err != nil {
			return nil, err
		}
	}
	if input.ValB64 != nil {
		record.Value, err = decodeBytes(*input.ValB64)
		if err != nil {
			return nil, err
		}
	}
	for _, input := range input.Headers {
		data, err := decodeBytes(input.Value)
		if err != nil {
			return nil, err
		}
		record.Headers = append(record.Headers, kgo.RecordHeader{Key: input.Key, Value: data})
	}
	return record, nil
}

func decodeBytes(input string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return nil, contract.Failure(contract.ProtocolViolation, err.Error())
	}
	return data, nil
}

type recordObservation struct {
	Partition int32                   `json:"partition"`
	OffsetRel int64                   `json:"offset_rel"`
	KeyB64    string                  `json:"key_b64"`
	ValueB64  *string                 `json:"val_b64"`
	Headers   []contract.RecordHeader `json:"headers"`
}

func encodeRecords(records []*kgo.Record) contract.Value {
	// Kafka guarantees ordering within each partition. A broker's absolute
	// log offsets may differ across oracle targets.
	records = slices.Clone(records)
	slices.SortStableFunc(records, func(a, b *kgo.Record) int {
		if a.Partition != b.Partition {
			return cmp.Compare(a.Partition, b.Partition)
		}
		return cmp.Compare(a.Offset, b.Offset)
	})
	result := make([]recordObservation, 0, len(records))
	base := make(map[int32]int64)
	for _, record := range records {
		start, ok := base[record.Partition]
		if !ok {
			start = record.Offset
			base[record.Partition] = start
		}
		headers := make([]contract.RecordHeader, 0, len(record.Headers))
		for _, h := range record.Headers {
			headers = append(headers, contract.RecordHeader{Key: h.Key, Value: base64.StdEncoding.EncodeToString(h.Value)})
		}
		var valueB64 *string
		if record.Value != nil {
			value := base64.StdEncoding.EncodeToString(record.Value)
			valueB64 = &value
		}
		result = append(result, recordObservation{
			Partition: record.Partition, OffsetRel: record.Offset - start, Headers: headers,
			KeyB64: base64.StdEncoding.EncodeToString(record.Key), ValueB64: valueB64,
		})
	}
	return contract.Value{"kind": "kafka_records", "records": result}
}

func (s *Session) Classify(err error) (string, string) {
	var server *kerr.Error
	switch {
	case errors.As(err, &server):
		code := strconv.Itoa(int(server.Code))
		switch server.Code {
		case kerr.SaslAuthenticationFailed.Code, kerr.UnsupportedSaslMechanism.Code, kerr.IllegalSaslState.Code:
			return contract.AuthFailed, code
		case kerr.MessageTooLarge.Code, kerr.RecordListTooLarge.Code:
			return contract.FrameTooLarge, code
		case kerr.CorruptMessage.Code, kerr.InvalidRequest.Code, kerr.UnsupportedVersion.Code:
			return contract.ProtocolViolation, code
		case kerr.RequestTimedOut.Code:
			return contract.Timeout, code
		case kerr.NetworkException.Code:
			return contract.TransportError, code
		default:
			return contract.ServerRejected, code
		}
	case errors.Is(err, kgo.ErrClientClosed):
		return contract.Closed, ""
	case errors.Is(err, kgo.ErrRecordTimeout):
		return contract.Timeout, ""
	case err != nil:
		message := err.Error()
		switch {
		case strings.Contains(message, "larger than BrokerMaxReadBytes"), strings.Contains(message, "maximum message size"):
			return contract.FrameTooLarge, ""
		case strings.Contains(message, "correlation ID"), strings.Contains(message, "invalid negative"),
			strings.Contains(message, "invalidly contained"), strings.Contains(message, "response is too short"):
			return contract.ProtocolViolation, ""
		}
	}
	return contract.CommonError(err)
}
