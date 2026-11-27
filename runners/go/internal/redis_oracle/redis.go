package redis_oracle

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
	"github.com/redis/go-redis/v9/push"
)

type Session struct {
	contract.NoTransaction
	target     contract.Target
	client     *redis.Client
	conn       *redis.Conn
	socket     *contract.Socket
	inMulti    bool
	protocol   int
	subscribed bool

	pushMu sync.Mutex
	pushes []contract.Value
}

func New(target contract.Target) *Session { return &Session{target: target} }

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	_ = s.Close(ctx)
	protocol := s.target.ProtocolVersion
	if protocol == 0 {
		protocol = 2
	}
	if protocol != 2 && protocol != 3 {
		return contract.Failure(contract.ProtocolViolation, "Redis target protocol must be 2 or 3")
	}
	database := 0
	if s.target.Database != "" {
		var err error
		database, err = strconv.Atoi(s.target.Database)
		if err != nil || database < 0 {
			return contract.Failure(contract.ProtocolViolation, "Redis database must be a nonnegative index")
		}
	}
	tlsConfig, err := s.target.TLSConfig()
	if err != nil {
		return err
	}
	socket := new(contract.Socket)
	conn, err := socket.Dial(ctx, "tcp", s.target.Address())
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			socket.Close()
			return err
		}
		conn = tlsConn
	}

	processor := push.NewProcessor()
	for _, name := range []string{"invalidate", "notice"} {
		if err := processor.RegisterHandler(name, s, false); err != nil {
			socket.Close()
			return err
		}
	}
	// Hand the sticky connection the socket opened above, even when
	// initialization is deferred until the first scenario command.
	var claimed atomic.Bool
	timeout := s.target.Timeout()
	client := redis.NewClient(&redis.Options{
		Addr: s.target.Address(), Username: s.target.User, Password: s.target.Password, DB: database,
		Protocol: protocol, PoolSize: 1, MaxActiveConns: 1, MaxRetries: -1, DialerRetries: 1,
		DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, PoolTimeout: timeout,
		ContextTimeoutEnabled: true, DisableIdentity: true,
		MaintNotificationsConfig:  &maintnotifications.Config{Mode: maintnotifications.ModeDisabled},
		PushNotificationProcessor: newSubscriptionProcessor(processor, (*push.Processor).ProcessPendingNotifications, s),
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			if claimed.Swap(true) {
				return nil, contract.ErrClosed
			}
			return conn, nil
		},
	})
	s.client, s.conn, s.socket = client, client.EphemeralConn(), socket
	s.protocol = protocol
	if s.target.Password != "" || s.target.Database != "" {
		// go-redis completes HELLO/AUTH and SELECT before the first command.
		if err := s.conn.Ping(ctx).Err(); err != nil {
			_ = s.Close(ctx)
			return err
		}
	}
	return nil
}

func (s *Session) Close(context.Context) error {
	if s.conn == nil {
		return nil
	}
	err := errors.Join(s.conn.Close(), s.client.Close())
	s.socket.Close()
	s.client, s.conn, s.socket = nil, nil, nil
	s.inMulti, s.subscribed = false, false
	s.pushMu.Lock()
	s.pushes = nil
	s.pushMu.Unlock()
	if errors.Is(err, redis.ErrClosed) {
		return nil
	}
	return err
}

func (s *Session) Alive() bool { return s.socket != nil && s.socket.Alive() }

func (s *Session) HandlePushNotification(_ context.Context, _ push.NotificationHandlerContext, notification []any) error {
	value := encodeValue(notification)
	s.pushMu.Lock()
	s.pushes = append(s.pushes, value)
	s.pushMu.Unlock()
	return nil
}

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	var args []any
	switch step.Op {
	case "redis.ping":
		args = []any{"PING"}
	case "redis.auth":
		args = []any{"AUTH"}
		if step.User != "" {
			args = append(args, step.User)
		}
		args = append(args, step.Password)
	case "redis.hello":
		if step.Version != 2 && step.Version != 3 {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "HELLO version must be 2 or 3")
		}
		args = []any{"HELLO", step.Version}
	case "redis.set":
		var value any = step.Value
		if step.ValueB64 != nil {
			bytes, err := decodeBytes(*step.ValueB64)
			if err != nil {
				return nil, nil, err
			}
			value = bytes
		}
		args = []any{"SET", step.Key, value}
	case "redis.get", "redis.get_bytes":
		args = []any{"GET", step.Key}
	case "redis.del":
		args = []any{"DEL", step.Key}
	case "redis.incr":
		args = []any{"INCR", step.Key}
	case "redis.hset":
		args = []any{"HSET", step.Key, step.Field, step.Value}
	case "redis.hget":
		args = []any{"HGET", step.Key, step.Field}
	case "redis.command":
		var err error
		args, err = decodeArgs(step.Args)
		if err != nil {
			return nil, nil, err
		}
	case "redis.multi":
		args = []any{"MULTI"}
	case "redis.exec":
		args = []any{"EXEC"}
	case "redis.discard":
		args = []any{"DISCARD"}
	case "redis.watch", "redis.blpop":
		if len(step.Keys) == 0 || step.Op == "redis.blpop" && step.TimeoutSec < 0 {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis WATCH and BLPOP require keys and BLPOP requires a nonnegative timeout")
		}
		args = []any{"WATCH"}
		if step.Op == "redis.blpop" {
			args[0] = "BLPOP"
		}
		for _, key := range step.Keys {
			args = append(args, key)
		}
		if step.Op == "redis.blpop" {
			args = append(args, step.TimeoutSec)
		}
	case "redis.eval":
		args = []any{"EVAL", step.Script, len(step.Keys)}
		for _, key := range step.Keys {
			args = append(args, key)
		}
		if len(step.Args) > 0 {
			evalArgs, err := decodeArgs(step.Args)
			if err != nil {
				return nil, nil, err
			}
			args = append(args, evalArgs...)
		}
	case "redis.subscribe":
		if step.Channel == "" {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis SUBSCRIBE requires a channel")
		}
		args = []any{"SUBSCRIBE", step.Channel}
	case "redis.pipeline":
		value, err := s.pipeline(ctx, step.Commands)
		return value, nil, err
	case "redis.take_pushes":
		if s.subscribed && s.protocol == 3 {
			// Fence asynchronous Pub/Sub messages with a regular RESP3 reply.
			if _, _, err := s.Execute(ctx, contract.Step{Op: "redis.ping"}); err != nil {
				return nil, nil, err
			}
		}
		s.pushMu.Lock()
		pushes := s.pushes
		s.pushes = nil
		s.pushMu.Unlock()
		return nil, pushes, nil
	case "redis.sentinel":
		args = []any{"PING"}
		if token := step.SentinelToken(); token != "" {
			args = append(args, token)
		}
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}

	cmd := redis.NewCmd(ctx, args...)
	stop := context.AfterFunc(ctx, s.socket.Close)
	_ = s.conn.Process(ctx, cmd)
	stop()
	value, err := cmd.Result()
	if step.Op == "redis.exec" && (redisReply(err) || errors.Is(err, redis.Nil)) {
		s.inMulti = false
	}
	if errors.Is(err, redis.Nil) {
		return contract.Null(), nil, nil
	}
	if err != nil {
		var server redis.Error
		if !errors.As(err, &server) {
			s.socket.Close()
		} else if step.Op == "redis.auth" {
			err = contract.Failure(contract.AuthFailed, err.Error())
		}
		return nil, nil, err
	}
	if s.inMulti && value == "QUEUED" {
		return contract.Text("QUEUED"), nil, nil
	}
	switch step.Op {
	case "redis.multi":
		s.inMulti = value == "OK"
	case "redis.discard":
		if value == "OK" {
			s.inMulti = false
		}
	case "redis.subscribe":
		if items, ok := value.([]any); !ok || len(items) != 3 || items[0] != "subscribe" || items[1] != step.Channel {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "invalid Redis subscription acknowledgement")
		}
		s.subscribed = true
	case "redis.auth", "redis.set":
		if value != "OK" {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis status reply must be OK")
		}
		return nil, nil, nil
	case "redis.get_bytes", "redis.get", "redis.hget", "redis.ping":
		reply, ok := value.(string)
		if !ok {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis reply must be a string")
		}
		if step.Op == "redis.get_bytes" {
			return contract.Bytes([]byte(reply)), nil, nil
		}
		if !textReply(reply) {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis reply is not NUL-free UTF-8")
		}
	case "redis.hello":
		s.protocol = step.Version
		if fields, ok := value.(map[any]any); ok {
			return encodeHello(fields), nil, nil
		}
	case "redis.del", "redis.incr", "redis.hset":
		if _, ok := value.(int64); !ok {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "Redis reply must be an integer")
		}
	}
	return encodeValue(value), nil, nil
}

func (s *Session) pipeline(ctx context.Context, commands [][]contract.Input) (contract.Value, error) {
	pipe := s.conn.Pipeline()
	for _, inputs := range commands {
		args, err := decodeArgs(inputs)
		if err != nil {
			return nil, err
		}
		pipe.Do(ctx, args...)
	}
	stop := context.AfterFunc(ctx, s.socket.Close)
	replies, err := pipe.Exec(ctx)
	stop()
	if !redisReply(err) {
		s.socket.Close()
		return nil, err
	}
	items := make([]contract.PipelineItem, 0, len(replies))
	for _, reply := range replies {
		cmd := reply.(*redis.Cmd)
		value, err := cmd.Result()
		switch {
		case err == nil:
			items = append(items, contract.PipelineItem{Outcome: "ok", ErrorCategory: contract.None, Value: encodeValue(value)})
		case errors.Is(err, redis.Nil):
			items = append(items, contract.PipelineItem{Outcome: "ok", ErrorCategory: contract.None, Value: contract.Null()})
		case redisReply(err):
			items = append(items, contract.PipelineItem{Outcome: "err", ErrorCategory: contract.ServerRejected, Value: contract.Scalar("error", err.Error())})
		default:
			s.socket.Close()
			return nil, err
		}
	}
	return contract.Value{"kind": "pipeline", "items": items}, nil
}

func redisReply(err error) bool {
	var server redis.Error
	return err == nil || errors.As(err, &server)
}

func decodeArgs(inputs []contract.Input) ([]any, error) {
	if len(inputs) == 0 {
		return nil, contract.Failure(contract.ProtocolViolation, "Redis command has no arguments")
	}
	args := make([]any, 0, len(inputs))
	for _, input := range inputs {
		switch input.Kind {
		case "text":
			args = append(args, input.Val)
		case "bytes_b64":
			data, err := decodeBytes(input.Val)
			if err != nil {
				return nil, err
			}
			args = append(args, data)
		default:
			return nil, contract.Failure(contract.ProtocolViolation, "invalid Redis argument kind")
		}
	}
	return args, nil
}

func decodeBytes(input string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return nil, contract.Failure(contract.ProtocolViolation, err.Error())
	}
	return data, nil
}

func textReply(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

func array(items []contract.Value) contract.Value {
	return contract.Value{"kind": "array", "items": items}
}

func encodeHello(fields map[any]any) contract.Value {
	// Redis emits HELLO metadata in this order. Preserve it when the driver
	// exposes the RESP3 reply as a Go map.
	items := make([]contract.Value, 0, len(fields)*2)
	remaining := make(map[any]any, len(fields))
	for key, value := range fields {
		remaining[key] = value
	}
	for _, key := range []string{"server", "version", "proto", "id", "mode", "role", "modules"} {
		if value, ok := remaining[key]; ok {
			items = append(items, contract.Text(key), encodeValue(value))
			delete(remaining, key)
		}
	}
	return array(append(items, encodeMapItems(remaining)...))
}

func encodeMapItems(fields map[any]any) []contract.Value {
	type pair struct {
		sortKey    string
		key, value contract.Value
	}
	pairs := make([]pair, 0, len(fields))
	for key, value := range fields {
		k, v := encodeValue(key), encodeValue(value)
		data, _ := json.Marshal([]contract.Value{k, v})
		pairs = append(pairs, pair{string(data), k, v})
	}
	slices.SortFunc(pairs, func(a, b pair) int { return strings.Compare(a.sortKey, b.sortKey) })
	items := make([]contract.Value, 0, len(pairs)*2)
	for _, pair := range pairs {
		items = append(items, pair.key, pair.value)
	}
	return items
}

func encodeValue(value any) contract.Value {
	switch value := value.(type) {
	case nil:
		return contract.Null()
	case string:
		if textReply(value) {
			return contract.Text(value)
		}
		return contract.Bytes([]byte(value))
	case []byte:
		return contract.Bytes(value)
	case int64:
		return contract.Scalar("int", value)
	case bool:
		return contract.Scalar("bool", value)
	case float64:
		var text string
		switch {
		case math.IsNaN(value):
			text = "nan"
		case math.IsInf(value, 1):
			text = "inf"
		default:
			text = strings.ToLower(strconv.FormatFloat(value, 'g', -1, 64))
		}
		return contract.Scalar("double", text)
	case *big.Int:
		return contract.Scalar("bignum", value.String())
	case []any:
		items := make([]contract.Value, 0, len(value))
		for _, item := range value {
			items = append(items, encodeValue(item))
		}
		return array(items)
	case map[any]any:
		return array(encodeMapItems(value))
	case redis.Error:
		return contract.Scalar("error", value.Error())
	default:
		return contract.Scalar("error", fmt.Sprintf("unrecognized Redis reply type %T", value))
	}
}

func (s *Session) Classify(err error) (string, string) {
	var server redis.Error
	switch {
	case err == nil, errors.Is(err, redis.Nil):
		return contract.None, ""
	case errors.Is(err, redis.ErrClosed):
		return contract.Closed, ""
	case errors.As(err, &server):
		prefix, _, _ := strings.Cut(server.Error(), " ")
		switch prefix {
		case "NOAUTH", "WRONGPASS":
			return contract.AuthFailed, ""
		default:
			return contract.ServerRejected, ""
		}
	default:
		var numberError *strconv.NumError
		switch {
		case strings.Contains(err.Error(), "too large"), errors.Is(err, strconv.ErrRange):
			return contract.FrameTooLarge, ""
		case strings.Contains(err.Error(), "redis: invalid"), strings.Contains(err.Error(), "redis: can't parse"),
			strings.Contains(err.Error(), "redis: unexpected"), errors.As(err, &numberError):
			return contract.ProtocolViolation, ""
		}
	}
	return contract.CommonError(err)
}
