package mysql_oracle

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/go-sql-driver/mysql"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Session struct {
	target          contract.Target
	db              *sql.DB
	conn            *sql.Conn
	socket          *contract.Socket
	inTx            bool
	multiStatements bool
	statement       *sql.Stmt
	statementSQL    string
}

var tlsConfigID atomic.Uint64

func New(target contract.Target, steps ...contract.Step) *Session {
	s := &Session{target: target}
	for _, step := range steps {
		s.multiStatements = s.multiStatements || step.Op == "mysql.multi_query"
	}
	return s
}

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	_ = s.Close(ctx)
	socket := new(contract.Socket)
	connector, err := s.connector(socket)
	if err != nil {
		return err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		socket.Close()
		return err
	}
	s.db, s.conn, s.socket = db, conn, socket
	return nil
}

func (s *Session) connector(socket *contract.Socket) (driver.Connector, error) {
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr = "tcp", s.target.Address()
	cfg.User, cfg.Passwd, cfg.DBName = s.target.User, s.target.Password, s.target.Database
	cfg.InterpolateParams, cfg.ParseTime, cfg.CheckConnLiveness = false, false, false
	cfg.AllowNativePasswords = true
	cfg.MultiStatements = s.multiStatements
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = s.target.Timeout(), s.target.Timeout(), s.target.Timeout()
	cfg.Logger = &mysql.NopLogger{}
	tlsConfig, err := s.target.TLSConfig()
	if err != nil {
		return nil, err
	}
	if tlsConfig != nil {
		name := fmt.Sprintf("keel-tck-go-%d", tlsConfigID.Add(1))
		if err := mysql.RegisterTLSConfig(name, tlsConfig); err != nil {
			return nil, contract.Failure(contract.TLSError, err.Error())
		}
		defer mysql.DeregisterTLSConfig(name)
		cfg.TLSConfig = name
	}
	if socket != nil {
		cfg.DialFunc = socket.Dial
	}
	return mysql.NewConnector(cfg)
}

func (s *Session) Close(context.Context) error {
	if s.conn == nil {
		return nil
	}
	statementErr := s.closeStatement()
	err := s.conn.Close()
	if errors.Is(err, sql.ErrConnDone) {
		err = nil
	}
	err = errors.Join(err, s.db.Close())
	s.socket.Close()
	s.db, s.conn, s.socket, s.inTx = nil, nil, nil, false
	return errors.Join(statementErr, err)
}

func (s *Session) closeStatement() error {
	if s.statement == nil {
		return nil
	}
	err := s.statement.Close()
	s.statement, s.statementSQL = nil, ""
	return err
}

func (s *Session) Alive() bool { return s.conn != nil && s.socket.Alive() }

func (s *Session) TxStatus() string {
	if !s.Alive() {
		return "none"
	}
	if s.inTx {
		return "in_tx"
	}
	return "idle"
}

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	query := step.Op == "mysql.query" || step.Op == "mysql.prepare_query" || step.Op == "mysql.sentinel"
	prepared := step.Op == "mysql.prepare_query" || step.Op == "mysql.prepare_exec"
	statement := step.SQL
	reuse := step.Op == "mysql.prepare_query" && step.ReuseStatement
	if !reuse || s.statementSQL != statement {
		if err := s.closeStatement(); err != nil {
			s.trackFailure(err)
			return nil, nil, err
		}
	}
	switch step.Op {
	case "mysql.pool_wait", "mysql.pool_lease_cycle", "mysql.pool_recycle":
		connector, err := s.connector(nil)
		if err != nil {
			return nil, nil, err
		}
		db := contract.SingleConnectionPool(sql.OpenDB(connector))
		defer db.Close()
		if step.Op == "mysql.pool_wait" {
			return nil, nil, contract.PoolWait(ctx, db, step)
		}
		if step.Op == "mysql.pool_recycle" {
			value, err := contract.PoolRecycle(ctx, db, step.DirtySQL, func(conn *sql.Conn) (contract.Value, error) {
				rows, err := conn.QueryContext(ctx, step.SQL)
				if err != nil {
					return nil, err
				}
				return encodeRows(rows)
			})
			return value, nil, err
		}
		return nil, nil, contract.PoolLeaseCycle(ctx, db, "SELECT CONNECTION_ID()", "")
	case "mysql.stream_query":
		value, err := s.streamQuery(ctx, step)
		s.trackFailure(err)
		return value, nil, err
	case "mysql.query", "mysql.exec", "mysql.prepare_query", "mysql.prepare_exec":
	case "mysql.multi_query":
		value, err := s.multiQuery(ctx, statement)
		s.trackFailure(err)
		return value, nil, err
	case "mysql.prepare_loop":
		value, err := s.prepareLoop(ctx, step)
		s.trackFailure(err)
		return value, nil, err
	case "mysql.begin":
		statement = "START TRANSACTION"
	case "mysql.commit":
		statement = "COMMIT"
	case "mysql.rollback":
		statement = "ROLLBACK"
	case "mysql.sentinel":
		token := step.SentinelToken()
		literal := "'" + strings.ReplaceAll(token, "'", "''") + "'"
		if strings.ContainsAny(token, "\\\x00\x1a") {
			literal = "CONVERT(X'" + hex.EncodeToString([]byte(token)) + "' USING utf8mb4)"
		}
		statement = "SELECT " + literal + " AS sentinel"
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}

	var runExec func() (sql.Result, error)
	var runQuery func() (*sql.Rows, error)
	if prepared {
		params, err := decodeParams(step.Params)
		if err != nil {
			return nil, nil, err
		}
		stmt := s.statement
		if stmt == nil {
			stmt, err = s.conn.PrepareContext(ctx, statement)
			if err != nil {
				s.trackFailure(err)
				return nil, nil, err
			}
			if reuse {
				s.statement, s.statementSQL = stmt, statement
			} else {
				defer stmt.Close()
			}
		}
		runExec = func() (sql.Result, error) { return stmt.ExecContext(ctx, params...) }
		runQuery = func() (*sql.Rows, error) { return stmt.QueryContext(ctx, params...) }
	} else {
		runExec = func() (sql.Result, error) { return s.conn.ExecContext(ctx, statement) }
		runQuery = func() (*sql.Rows, error) { return s.conn.QueryContext(ctx, statement) }
	}

	if query {
		rows, err := runQuery()
		if err == nil {
			var value contract.Value
			value, err = encodeRows(rows)
			if err == nil {
				return value, nil, nil
			}
		}
		s.trackFailure(err)
		return nil, nil, err
	}
	result, err := runExec()
	if err != nil {
		s.trackFailure(err)
		return nil, nil, err
	}
	s.trackTransaction(statement)
	if step.Op == "mysql.begin" || step.Op == "mysql.commit" || step.Op == "mysql.rollback" {
		return nil, nil, nil
	}
	value, err := affectedRows(result)
	return value, nil, err
}

func (s *Session) trackTransaction(statement string) {
	tag := command(statement)
	switch tag {
	case "START", "BEGIN":
		s.inTx = tag == "BEGIN" || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "START TRANSACTION")
	case "COMMIT", "ROLLBACK":
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "ROLLBACK TO ") {
			s.inTx = false
		}
	}
}

func affectedRows(result sql.Result) (contract.Value, error) {
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	return contract.Rows("", affected, nil, nil), nil
}

func (s *Session) multiQuery(ctx context.Context, statement string) (contract.Value, error) {
	rows, err := s.conn.QueryContext(ctx, statement)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sets := make([]contract.Value, 0)
	for {
		value, err := encodeResultSet(rows)
		if err != nil {
			return nil, err
		}
		sets = append(sets, value)
		if !rows.NextResultSet() {
			return contract.ResultSets(sets), rows.Err()
		}
	}
}

func (s *Session) prepareLoop(ctx context.Context, step contract.Step) (contract.Value, error) {
	iterations := step.Iterations
	if iterations < 1 {
		return nil, contract.Failure(contract.ProtocolViolation, "MySQL prepare_loop requires positive iterations")
	}
	params, err := decodeParams(step.Params)
	if err != nil {
		return nil, err
	}
	query := false
	switch command(step.SQL) {
	case "SELECT", "SHOW", "EXPLAIN", "DESCRIBE", "DESC", "TABLE", "VALUES", "WITH", "CALL":
		query = true
	}
	var value contract.Value
	for range iterations {
		value, err = s.prepareOnce(ctx, step.SQL, params, query)
		if err != nil {
			return nil, err
		}
	}
	return value, nil
}

func (s *Session) prepareOnce(ctx context.Context, statement string, params []any, query bool) (_ contract.Value, err error) {
	stmt, err := s.conn.PrepareContext(ctx, statement)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, stmt.Close()) }()
	if query {
		rows, err := stmt.QueryContext(ctx, params...)
		if err != nil {
			return nil, err
		}
		return encodeRows(rows)
	}
	result, err := stmt.ExecContext(ctx, params...)
	if err != nil {
		return nil, err
	}
	s.trackTransaction(statement)
	return affectedRows(result)
}

func (s *Session) trackFailure(err error) {
	var server *mysql.MySQLError
	if errors.As(err, &server) && server.Number == 1213 {
		s.inTx = false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, mysql.ErrInvalidConn) {
		s.socket.Close()
	}
}

func command(statement string) string {
	statement = strings.TrimSpace(statement)
	for strings.HasPrefix(statement, "/*") || strings.HasPrefix(statement, "-- ") || strings.HasPrefix(statement, "#") {
		delimiter := "\n"
		if strings.HasPrefix(statement, "/*") {
			delimiter = "*/"
		}
		_, rest, found := strings.Cut(statement, delimiter)
		if !found {
			return ""
		}
		statement = strings.TrimSpace(rest)
	}
	fields := strings.Fields(statement)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToUpper(strings.TrimRight(fields[0], ";"))
}

func encodeRows(rows *sql.Rows) (contract.Value, error) {
	value, err := encodeResultSet(rows)
	return value, errors.Join(err, rows.Close())
}

func encodeResultSet(rows *sql.Rows) (contract.Value, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	types, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	values := make([]any, len(columns))
	dest := make([]any, len(columns))
	for i := range values {
		dest[i] = &values[i]
	}
	var data [][]contract.Value
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := make([]contract.Value, len(values))
		for i, value := range values {
			row[i] = encodeCell(value, types[i].DatabaseTypeName())
		}
		data = append(data, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return contract.Rows("", 0, columns, data), nil
}

func encodeCell(value any, databaseType string) contract.Value {
	var data []byte
	switch value := value.(type) {
	case nil:
		return contract.Null()
	case []byte:
		data = value
	case string:
		data = []byte(value)
	default:
		return contract.Text(fmt.Sprint(value))
	}
	switch databaseType {
	case "BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB", "BIT", "GEOMETRY":
		return contract.Bytes(data)
	default:
		return contract.TextOrBytes(data)
	}
}

func decodeParams(inputs []contract.Input) ([]any, error) {
	params := make([]any, 0, len(inputs))
	for _, input := range inputs {
		switch input.Kind {
		case "null":
			params = append(params, nil)
		case "text":
			params = append(params, input.Val)
		case "int":
			value, err := strconv.ParseInt(input.Val, 10, 64)
			if err == nil {
				params = append(params, value)
				continue
			}
			unsigned, unsignedErr := strconv.ParseUint(input.Val, 10, 64)
			if unsignedErr != nil {
				return nil, contract.Failure(contract.ProtocolViolation, err.Error())
			}
			params = append(params, unsigned)
		case "bytes_b64":
			value, err := base64.StdEncoding.DecodeString(input.Val)
			if err != nil {
				return nil, contract.Failure(contract.ProtocolViolation, err.Error())
			}
			params = append(params, value)
		default:
			return nil, contract.Failure(contract.ProtocolViolation, "invalid MySQL parameter kind")
		}
	}
	return params, nil
}

func (s *Session) Classify(err error) (string, string) {
	var server *mysql.MySQLError
	switch {
	case errors.As(err, &server):
		code := strconv.Itoa(int(server.Number))
		switch server.Number {
		case 1044, 1045, 1251, 1698, 2059:
			return contract.AuthFailed, code
		case 1041, 1037, 1038:
			return contract.OOM, code
		case 1153, 2020:
			return contract.FrameTooLarge, code
		case 1156, 1835:
			return contract.ProtocolViolation, code
		case 2026, 3159:
			return contract.TLSError, code
		default:
			return contract.ServerRejected, code
		}
	case errors.Is(err, mysql.ErrPktTooLarge):
		return contract.FrameTooLarge, ""
	case errors.Is(err, mysql.ErrNoTLS):
		return contract.TLSError, ""
	case errors.Is(err, mysql.ErrMalformPkt), errors.Is(err, mysql.ErrPktSync),
		errors.Is(err, mysql.ErrPktSyncMul), errors.Is(err, mysql.ErrOldProtocol):
		return contract.ProtocolViolation, ""
	case errors.Is(err, mysql.ErrCleartextPassword), errors.Is(err, mysql.ErrNativePassword),
		errors.Is(err, mysql.ErrOldPassword), errors.Is(err, mysql.ErrUnknownPlugin):
		return contract.AuthFailed, ""
	case errors.Is(err, sql.ErrConnDone):
		return contract.Closed, ""
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, mysql.ErrInvalidConn):
		return contract.TransportError, ""
	}
	return contract.CommonError(err)
}

func (s *Session) streamQuery(ctx context.Context, step contract.Step) (_ contract.Value, err error) {
	rows, err := s.conn.QueryContext(ctx, step.SQL)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	cells := make([]sql.RawBytes, len(columns))
	dest := make([]any, len(cells))
	for col := range cells {
		dest[col] = &cells[col]
	}
	var data [][]contract.Value
	for (step.RowLimit == 0 || len(data) < step.RowLimit) && rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := make([]contract.Value, len(cells))
		for col, cell := range cells {
			if cell == nil {
				row[col] = contract.Null()
			} else {
				row[col] = contract.TextOrBytes(cell)
			}
		}
		data = append(data, row)
	}
	return contract.Rows("", 0, columns, data), rows.Err()
}
