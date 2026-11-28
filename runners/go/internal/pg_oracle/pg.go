package pg_oracle

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Session struct {
	target contract.Target
	conn   *pgx.Conn
	socket *contract.Socket
	pushMu sync.Mutex
	pushes []contract.Value
}

func New(target contract.Target) *Session { return &Session{target: target} }

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	_ = s.Close(ctx)
	target := s.target
	switch target.SSLMode {
	case "":
	case "require", "verify-full":
		target.TLS = true
	default:
		return contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL sslmode")
	}
	tlsConfig, err := target.TLSConfig()
	if err != nil {
		return err
	}
	if target.SSLMode == "require" && target.CAFile == "" && target.Hostname == "" {
		// PostgreSQL require mode encrypts without authenticating the peer
		// unless verification settings were supplied.
		tlsConfig.InsecureSkipVerify = true
	}
	dsn := url.URL{
		Scheme: "postgres", Host: s.target.Address(), Path: "/" + s.target.Database,
		User:     url.UserPassword(s.target.User, s.target.Password),
		RawQuery: "sslmode=disable&sslnegotiation=postgres&target_session_attrs=any",
	}
	cfg, err := pgx.ParseConfig(dsn.String())
	if err != nil {
		return contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL target")
	}
	cfg.Password = s.target.Password
	cfg.TLSConfig, cfg.Fallbacks = tlsConfig, nil
	cfg.RuntimeParams = nil
	// Batch uses the configured mode. Individual queries explicitly
	// select their original simple or extended mode.
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.OnNotification = func(_ *pgconn.PgConn, notice *pgconn.Notification) {
		s.pushMu.Lock()
		defer s.pushMu.Unlock()
		s.pushes = append(s.pushes, contract.Value{"kind": "array", "items": []contract.Value{
			contract.Text(notice.Channel), contract.Text(notice.Payload),
		}})
	}
	cfg.StatementCacheCapacity, cfg.DescriptionCacheCapacity = 0, 0
	socket := new(contract.Socket)
	cfg.DialFunc = socket.Dial
	cfg.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		return []string{host}, nil
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		socket.Close()
		return err
	}
	s.conn, s.socket = conn, socket
	return nil
}

func (s *Session) Close(ctx context.Context) error {
	if s.conn == nil {
		return nil
	}
	conn, socket := s.conn, s.socket
	s.conn, s.socket = nil, nil
	err := conn.Close(ctx)
	socket.Close()
	s.takePushes()
	return err
}

func (s *Session) Alive() bool { return s.conn != nil && !s.conn.IsClosed() && s.socket.Alive() }

func (s *Session) TxStatus() string {
	if !s.Alive() {
		return "none"
	}
	switch s.conn.PgConn().TxStatus() {
	case 'T':
		return "in_tx"
	case 'E':
		return "failed_tx"
	case 'I':
		return "idle"
	default:
		return "none"
	}
}

func (s *Session) takePushes() []contract.Value {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	pushes := s.pushes
	s.pushes = nil
	return pushes
}

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	value, err := s.execute(ctx, step)
	return value, s.takePushes(), err
}

func (s *Session) execute(ctx context.Context, step contract.Step) (contract.Value, error) {
	mode := pgx.QueryExecModeSimpleProtocol
	sql := step.SQL
	switch step.Op {
	case "pg.pool_wait", "pg.pool_lease_cycle", "pg.pool_recycle":
		config := s.conn.Config()
		config.DialFunc = (&net.Dialer{}).DialContext
		db := contract.SingleConnectionPool(stdlib.OpenDB(*config))
		defer db.Close()
		if step.Op == "pg.pool_wait" {
			return nil, contract.PoolWait(ctx, db, step)
		}
		if step.Op == "pg.pool_recycle" {
			return s.poolRecycle(ctx, db, step)
		}
		return nil, contract.PoolLeaseCycle(ctx, db, "SELECT pg_backend_pid()", "")

	case "pg.copy_from":
		chunks := make([]io.Reader, len(step.Chunks))
		for i, chunk := range step.Chunks {
			chunks[i] = strings.NewReader(chunk)
		}
		tag, err := s.conn.PgConn().CopyFrom(ctx, io.MultiReader(chunks...), sql)
		if err != nil {
			return nil, err
		}
		return contract.Rows(tag.String(), affectedRows(tag), nil, nil), nil
	case "pg.copy_to":
		var output bytes.Buffer
		if _, err := s.conn.PgConn().CopyTo(ctx, &output, sql); err != nil {
			return nil, err
		}
		return contract.Bytes(output.Bytes()), nil
	case "pg.query", "pg.exec":
	case "pg.query_params", "pg.exec_params":
		mode = pgx.QueryExecModeExec
	case "pg.begin", "pg.commit", "pg.rollback":
		_, err := s.conn.Exec(ctx, strings.ToUpper(strings.TrimPrefix(step.Op, "pg.")), mode)
		return nil, err
	case "pg.savepoint":
		return nil, s.namedCommand(ctx, "SAVEPOINT ", step.Name, "")
	case "pg.rollback_to":
		return nil, s.namedCommand(ctx, "ROLLBACK TO SAVEPOINT ", step.Name, "")
	case "pg.release_savepoint":
		return nil, s.namedCommand(ctx, "RELEASE SAVEPOINT ", step.Name, "")
	case "pg.listen":
		return nil, s.namedCommand(ctx, "LISTEN ", step.Channel, "")
	case "pg.notify":
		if strings.ContainsRune(step.Payload, 0) {
			return nil, contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL notification payload")
		}
		payload := strings.NewReplacer(`\`, `\\`, "'", "''").Replace(step.Payload)
		return nil, s.namedCommand(ctx, "NOTIFY ", step.Channel, ", E'"+payload+"'")
	case "pg.pipeline":
		return s.pipeline(ctx, step.Queries)
	case "pg.sentinel":
		token := step.SentinelToken()
		if s.conn.PgConn().ParameterStatus("standard_conforming_strings") == "off" {
			token = strings.ReplaceAll(token, `\`, `\\`)
		}
		sql = "SELECT '" + strings.ReplaceAll(token, "'", "''") + "' AS sentinel"
	default:
		return nil, contract.UnknownOperation(step.Op)
	}

	args := []any{mode}
	if mode == pgx.QueryExecModeExec {
		params, err := decodeParams(step.Params)
		if err != nil {
			return nil, err
		}
		args = append(args, params...)
	}
	if step.Op == "pg.exec" || step.Op == "pg.exec_params" && len(step.Params) > 0 {
		tag, err := s.conn.Exec(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		return contract.Rows(tag.String(), affectedRows(tag), nil, nil), nil
	}
	// pgx.Exec forces simple protocol for zero arguments. Query preserves the
	// requested extended mode even when a parameterized exec has no parameters.
	rows, err := s.conn.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if step.Op == "pg.exec_params" {
		rows.Close()
		tag := rows.CommandTag()
		return contract.Rows(tag.String(), affectedRows(tag), nil, nil), rows.Err()
	}
	value := encodeRows(rows)
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return value, nil
}

func (s *Session) namedCommand(ctx context.Context, prefix, name, suffix string) error {
	if name == "" || strings.ContainsRune(name, 0) {
		return contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL identifier")
	}
	_, err := s.conn.Exec(ctx, prefix+pgx.Identifier{name}.Sanitize()+suffix, pgx.QueryExecModeSimpleProtocol)
	return err
}

func decodeParams(inputs []contract.Input) ([]any, error) {
	params := make([]any, 0, len(inputs))
	for _, input := range inputs {
		switch input.Kind {
		case "text":
			params = append(params, input.Val)
		case "null":
			params = append(params, nil)
		default:
			return nil, contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL parameter kind")
		}
	}
	return params, nil
}

func (s *Session) pipeline(ctx context.Context, queries []contract.Query) (contract.Value, error) {
	batch := new(pgx.Batch)
	for _, query := range queries {
		params, err := decodeParams(query.Params)
		if err != nil {
			return nil, err
		}
		batch.Queue(query.SQL, params...)
	}
	results := s.conn.SendBatch(ctx, batch)
	items := make([]contract.PipelineItem, 0, len(queries))
	var queryFailure error
	for range queries {
		if queryFailure != nil {
			items = append(items, contract.PipelineItem{
				Outcome: "err", ErrorCategory: contract.ServerRejected,
				Value: contract.Scalar("error", "pipeline query skipped after previous error"),
			})
			continue
		}
		rows, err := results.Query()
		var value contract.Value
		if err == nil {
			value = encodeRows(rows)
			rows.Close()
			err = rows.Err()
		}
		if err == nil {
			items = append(items, contract.PipelineItem{Outcome: "ok", ErrorCategory: contract.None, Value: value})
			continue
		}
		var server *pgconn.PgError
		if !errors.As(err, &server) {
			_ = results.Close()
			return nil, err
		}
		queryFailure = err
		category, _ := s.Classify(err)
		items = append(items, contract.PipelineItem{
			Outcome: "err", ErrorCategory: category, Value: contract.Scalar("error", server.Message),
		})
	}
	if err := results.Close(); err != nil && !errors.Is(err, queryFailure) {
		return nil, err
	}
	return contract.Value{"kind": "pipeline", "items": items}, nil
}

func affectedRows(tag pgconn.CommandTag) int64 {
	command, _, _ := strings.Cut(tag.String(), " ")
	switch command {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "COPY", "MOVE", "FETCH":
		return tag.RowsAffected()
	default:
		return 0
	}
}

func encodeRows(rows pgx.Rows) contract.Value {
	var columns []string
	for _, field := range rows.FieldDescriptions() {
		columns = append(columns, field.Name)
	}
	var result [][]contract.Value
	for rows.Next() {
		row := make([]contract.Value, 0, len(columns))
		for _, cell := range rows.RawValues() {
			row = append(row, encodeCell(cell))
		}
		result = append(result, row)
	}
	tag := rows.CommandTag()
	return contract.Rows(tag.String(), affectedRows(tag), columns, result)
}

func encodeCell(cell []byte) contract.Value {
	if cell == nil {
		return contract.Null()
	}
	return contract.TextOrBytes(cell)
}

func (s *Session) Classify(err error) (string, string) {
	var server *pgconn.PgError
	var size *pgproto3.ExceededMaxBodyLenErr
	switch {
	case errors.As(err, &server):
		var category string
		switch {
		case strings.HasPrefix(server.Code, "28"):
			category = contract.AuthFailed
		case server.Code == "08P01":
			category = contract.ProtocolViolation
		case server.Code == "53200":
			category = contract.OOM
		case server.Code == "08003", server.Code == "57P01":
			category = contract.Closed
		case strings.HasPrefix(server.Code, "08"):
			category = contract.TransportError
		default:
			category = contract.ServerRejected
		}
		return category, server.Code
	case errors.As(err, &size):
		return contract.FrameTooLarge, ""
	case errors.Is(err, context.Canceled):
		return contract.Cancelled, ""
	case pgconn.Timeout(err):
		return contract.Timeout, ""
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// pgx wraps a truncated authentication response as a SASL error.
		return contract.TransportError, ""
	case err != nil:
		message := err.Error()
		switch {
		case strings.Contains(message, "server refused TLS"):
			return contract.TLSError, ""
		case strings.Contains(message, "unexpected message"), strings.Contains(message, "unknown message type"),
			strings.Contains(message, "invalid message length"), strings.Contains(message, "bad message length"),
			strings.Contains(message, "invalid length"):
			return contract.ProtocolViolation, ""
		case strings.Contains(message, "failed SASL auth"), strings.Contains(message, "auth method is not supported"):
			return contract.AuthFailed, ""
		}
	}
	return contract.CommonError(err)
}

func (s *Session) poolRecycle(ctx context.Context, db *sql.DB, step contract.Step) (contract.Value, error) {
	return contract.PoolRecycle(ctx, db, step.DirtySQL, func(borrowed *sql.Conn) (contract.Value, error) {
		if step.Channel != "" {
			if _, err := s.execute(ctx, contract.Step{Op: "pg.notify", Channel: step.Channel, Payload: step.Payload}); err != nil {
				return nil, err
			}
		}
		var value contract.Value
		err := borrowed.Raw(func(driverConn any) error {
			conn := driverConn.(*stdlib.Conn).Conn()
			if conn.PgConn().TxStatus() != 'I' {
				return contract.Failure(contract.ProtocolViolation, "PostgreSQL borrower retained an open transaction")
			}
			rows, err := conn.Query(ctx, step.SQL, pgx.QueryExecModeSimpleProtocol)
			if err != nil {
				return err
			}
			defer rows.Close()
			value = encodeRows(rows)
			return rows.Err()
		})
		return value, err
	})
}
