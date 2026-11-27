package pg_oracle

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Session struct {
	target contract.Target
	conn   *pgx.Conn
	socket *contract.Socket
}

func New(target contract.Target) *Session { return &Session{target: target} }

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	_ = s.Close(ctx)
	tlsConfig, err := s.target.TLSConfig()
	if err != nil {
		return err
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
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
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

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	mode := pgx.QueryExecModeSimpleProtocol
	sql := step.SQL
	switch step.Op {
	case "pg.query", "pg.exec":
	case "pg.query_params", "pg.exec_params":
		mode = pgx.QueryExecModeExec
	case "pg.begin", "pg.commit", "pg.rollback":
		_, err := s.conn.Exec(ctx, strings.ToUpper(strings.TrimPrefix(step.Op, "pg.")), mode)
		return nil, nil, err
	case "pg.sentinel":
		token := step.SentinelToken()
		if s.conn.PgConn().ParameterStatus("standard_conforming_strings") == "off" {
			token = strings.ReplaceAll(token, `\`, `\\`)
		}
		sql = "SELECT '" + strings.ReplaceAll(token, "'", "''") + "' AS sentinel"
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}

	args := []any{mode}
	if mode == pgx.QueryExecModeExec {
		for _, param := range step.Params {
			switch param.Kind {
			case "text":
				args = append(args, param.Val)
			case "null":
				args = append(args, nil)
			default:
				return nil, nil, contract.Failure(contract.ProtocolViolation, "invalid PostgreSQL parameter kind")
			}
		}
	}
	if step.Op == "pg.exec" || step.Op == "pg.exec_params" && len(step.Params) > 0 {
		tag, err := s.conn.Exec(ctx, sql, args...)
		if err != nil {
			return nil, nil, err
		}
		return contract.Rows(tag.String(), affectedRows(tag), nil, nil), nil, nil
	}
	// pgx.Exec forces simple protocol for zero arguments. Query preserves the
	// requested extended mode even when a parameterized exec has no parameters.
	rows, err := s.conn.Query(ctx, sql, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	if step.Op == "pg.exec_params" {
		rows.Close()
		tag := rows.CommandTag()
		return contract.Rows(tag.String(), affectedRows(tag), nil, nil), nil, rows.Err()
	}
	value := encodeRows(rows)
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return value, nil, nil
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
	case pgconn.Timeout(err):
		return contract.Timeout, ""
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
