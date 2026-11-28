package contract

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"
)

const SchemaVersion = "1.0"

type Request struct {
	SchemaVersion string `json:"schema_version"`
	ScenarioID    string `json:"scenario_id"`
	Protocol      string `json:"protocol"`
	Tier          string `json:"tier"`
	Target        Target `json:"target"`
	Steps         []Step `json:"steps"`
}

type Target struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	User            string `json:"user"`
	Password        string `json:"password"`
	Database        string `json:"database"`
	WAL             bool   `json:"wal"`
	BusyTimeoutMS   int    `json:"busy_timeout_ms"`
	ReadOnly        bool   `json:"read_only"`
	SQLiteSyncDir   string `json:"sqlite_sync_dir"`
	TLS             bool   `json:"tls"`
	SSLMode         string `json:"sslmode"`
	CAFile          string `json:"ca_file"`
	Hostname        string `json:"hostname"`
	TimeoutMS       int    `json:"timeout_ms"`
	ProtocolVersion int    `json:"protocol_version"`
	Topic           string `json:"topic"`
	GroupID         string `json:"group_id"`
	Namespace       string `json:"namespace"`
}

func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

func (t Target) Timeout() time.Duration {
	if t.TimeoutMS > 0 {
		return time.Duration(t.TimeoutMS) * time.Millisecond
	}
	return 5 * time.Second
}

type Step struct {
	ID                 string      `json:"id"`
	Op                 string      `json:"op"`
	Method             string      `json:"method"`
	Path               string      `json:"path"`
	ContentType        string      `json:"content_type"`
	Body               string      `json:"body"`
	Headers            []Header    `json:"headers"`
	Chunks             []string    `json:"chunks"`
	KeepAlive          *bool       `json:"keep_alive"`
	SQL                string      `json:"sql"`
	Params             []Input     `json:"params"`
	Token              *string     `json:"token"`
	User               string      `json:"user"`
	Password           string      `json:"password"`
	Version            int         `json:"version"`
	Key                string      `json:"key"`
	Field              string      `json:"field"`
	Value              string      `json:"value"`
	ValueB64           *string     `json:"value_b64"`
	Args               []Input     `json:"args"`
	Commands           [][]Input   `json:"commands"`
	Topic              string      `json:"topic"`
	GroupID            string      `json:"group_id"`
	Idempotent         bool        `json:"idempotent"`
	RetryOnce          bool        `json:"retry_once"`
	RecoverGeneration  bool        `json:"recover_generation"`
	Records            []Record    `json:"records"`
	MaxRecords         int         `json:"max_records"`
	TimeoutMS          int         `json:"timeout_ms"`
	Checks             []string    `json:"checks"`
	Sidecar            string      `json:"sidecar"`
	Table              string      `json:"table"`
	Column             string      `json:"column"`
	RowID              int64       `json:"rowid"`
	Writes             []BlobWrite `json:"writes"`
	Reads              []BlobRead  `json:"reads"`
	RowLimit           int         `json:"row_limit"`
	ResetAfterRows     int         `json:"reset_after_rows"`
	DirtySQL           []string    `json:"dirty_sql"`
	AcquireTimeoutMS   int         `json:"acquire_timeout_ms"`
	CancelWaiter       bool        `json:"cancel_waiter"`
	CancelAfterMS      int         `json:"cancel_after_ms"`
	HeadersWanted      []string    `json:"headers_wanted"`
	Compression        string      `json:"compression"`
	Messages           []WSMessage `json:"messages"`
	ExpectPing         bool        `json:"expect_ping"`
	CloseCode          int         `json:"close_code"`
	MaxEvents          int         `json:"max_events"`
	Name               string      `json:"name"`
	Channel            string      `json:"channel"`
	Payload            string      `json:"payload"`
	Queries            []Query     `json:"queries"`
	Keys               []string    `json:"keys"`
	Script             string      `json:"script"`
	TimeoutSec         int         `json:"timeout_sec"`
	Iterations         int         `json:"iterations"`
	ReuseStatement     bool        `json:"reuse_statement"`
	Role               string      `json:"role"`
	BarrierFile        string      `json:"barrier_file"`
	ExpectedMinRecords int         `json:"expected_min_records"`
	WaitFor            string      `json:"wait_for"`
	Signal             string      `json:"signal"`
}

func (s Step) SentinelToken() string {
	if s.Token != nil {
		return *s.Token
	}
	return "keel_sync_ok"
}

type BlobWrite struct {
	Offset   int64  `json:"offset"`
	ValueB64 string `json:"value_b64"`
}

type BlobRead struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Input struct {
	Kind string `json:"kind"`
	Val  string `json:"val"`
}

type Query struct {
	SQL    string  `json:"sql"`
	Params []Input `json:"params"`
}

type WSMessage struct {
	Kind      string   `json:"kind"`
	Val       string   `json:"val"`
	Fragments []string `json:"fragments,omitempty"`
}

type SSEEvent struct {
	Event string `json:"event"`
	ID    string `json:"id"`
	Data  string `json:"data"`
	Retry int64  `json:"retry"`
}

type Record struct {
	KeyB64  *string        `json:"key_b64"`
	ValB64  *string        `json:"val_b64"`
	Headers []RecordHeader `json:"headers"`
}

type RecordHeader struct {
	Key   string `json:"k"`
	Value string `json:"v_b64"`
}

type Result struct {
	SchemaVersion string        `json:"schema_version"`
	Runner        string        `json:"runner"`
	ScenarioID    string        `json:"scenario_id"`
	Protocol      string        `json:"protocol"`
	Status        string        `json:"status"`
	Steps         []Observation `json:"steps"`
	Audit         Audit         `json:"audit"`
}

type Observation struct {
	ID             string  `json:"id"`
	Op             string  `json:"op"`
	Outcome        string  `json:"outcome"`
	ErrorCategory  string  `json:"error_category"`
	ProtocolCode   string  `json:"protocol_code"`
	ErrorMessage   string  `json:"error_message"`
	TxStatus       string  `json:"tx_status"`
	ConnAliveAfter bool    `json:"conn_alive_after"`
	Value          Value   `json:"value"`
	Pushes         []Value `json:"pushes"`
	ElapsedMS      float64 `json:"elapsed_ms"`
}

type Audit struct {
	Supported      bool  `json:"supported"`
	FDBefore       int   `json:"fd_before"`
	FDAfter        int   `json:"fd_after"`
	FDDelta        int   `json:"fd_delta"`
	LiveAllocDelta int64 `json:"live_alloc_delta"`
	RSSKBAfter     int64 `json:"rss_kb_after"`
}

type Value map[string]any

func Void() Value { return Value{"kind": "void"} }
func Null() Value { return Value{"kind": "null"} }

func Scalar(kind string, val any) Value { return Value{"kind": kind, "val": val} }
func Text(s string) Value               { return Scalar("text", s) }

func Bytes(b []byte) Value {
	return Scalar("bytes_b64", base64.StdEncoding.EncodeToString(b))
}

func TextOrBytes(b []byte) Value {
	if utf8.Valid(b) && !bytes.ContainsRune(b, 0) {
		return Text(string(b))
	}
	return Bytes(b)
}

func Rows(tag string, affected int64, columns []string, rows [][]Value) Value {
	if columns == nil {
		columns = []string{}
	}
	if rows == nil {
		rows = [][]Value{}
	}
	return Value{
		"kind": "rows", "command_tag": tag, "affected_rows": affected,
		"columns": columns, "rows": rows,
	}
}

type PipelineItem struct {
	Outcome       string `json:"outcome"`
	ErrorCategory string `json:"error_category"`
	Value         Value  `json:"value"`
}

func WSMessages(messages []WSMessage, pongs, closeCode int) Value {
	if messages == nil {
		messages = []WSMessage{}
	}
	return Value{"kind": "ws_messages", "messages": messages, "pongs": pongs, "close_code": closeCode}
}

func SSEEvents(events []SSEEvent) Value {
	if events == nil {
		events = []SSEEvent{}
	}
	return Value{"kind": "sse_events", "events": events}
}

func ResultSets(sets []Value) Value {
	if sets == nil {
		sets = []Value{}
	}
	return Value{"kind": "result_sets", "sets": sets}
}

func HTTPResponse(status int, contentType string, body []byte, headers []Header) Value {
	text := ""
	if utf8.Valid(body) && !bytes.ContainsRune(body, 0) {
		text = string(body)
	}
	value := Value{"kind": "http_response", "status": status, "content_type": contentType,
		"body": text, "body_b64": base64.StdEncoding.EncodeToString(body)}
	if headers != nil {
		value["headers"] = headers
	}
	return value
}

type Session interface {
	Connect(context.Context) error
	Close(context.Context) error
	Execute(context.Context, Step) (Value, []Value, error)
	Alive() bool
	TxStatus() string
	Classify(error) (category, code string)
}

// NoTransaction supplies the transaction state for non-SQL protocols.
type NoTransaction struct{}

func (NoTransaction) TxStatus() string { return "none" }

func ReadRequest(path string) (Request, error) {
	var req Request
	data, err := os.ReadFile(path)
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(data, &req); err != nil {
		return req, err
	}
	if req.SchemaVersion != SchemaVersion || req.ScenarioID == "" || req.Steps == nil {
		return req, errors.New("request requires schema_version 1.0, scenario_id and steps")
	}
	if req.Protocol == "sqlite" {
		if req.Target.Database == "" || req.Target.BusyTimeoutMS < 0 || req.Target.BusyTimeoutMS > 2147483647 {
			return req, errors.New("SQLite request requires target database and busy_timeout_ms in range 0–2147483647")
		}
	} else if req.Target.Host == "" || req.Target.Port < 1 || req.Target.Port > 65535 {
		return req, errors.New("request requires target host and port in range 1–65535")
	}
	for _, step := range req.Steps {
		if step.ID == "" || step.Op == "" {
			return req, errors.New("each step requires id and op")
		}
	}
	return req, nil
}

func WriteJSON(path string, value any) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(value)
	if err := errors.Join(encodeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func UnknownOperation(op string) error {
	return Failure(NotImplemented, fmt.Sprintf("unsupported operation %q", op))
}
