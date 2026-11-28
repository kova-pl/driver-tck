package sqlite_oracle

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type Session struct {
	target      contract.Target
	db          *sql.DB
	conn        *sql.Conn
	statement   *sql.Stmt
	preparedSQL string
	inTx        bool
}

func New(target contract.Target) *Session {
	return &Session{target: target}
}

func (s *Session) dsn() (string, error) {
	if s.target.Database == ":memory:" {
		if s.target.ReadOnly {
			// Keep the database private and enforce read-only access even with query_only disabled.
			return "file::memory:?mode=ro&cache=private", nil
		}
		return ":memory:", nil
	}
	path, err := filepath.Abs(s.target.Database)
	if err != nil {
		return "", err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	if s.target.ReadOnly {
		uri.RawQuery = "mode=ro"
	}
	return uri.String(), nil
}

func (s *Session) poolDSN(recycle bool) (string, error) {
	dsn, err := s.dsn()
	if err != nil {
		return "", err
	}
	if dsn == ":memory:" {
		dsn = "file::memory:"
	}
	uri, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	options := uri.Query()
	if s.target.BusyTimeoutMS > 0 {
		options.Add("_pragma", "busy_timeout("+strconv.Itoa(s.target.BusyTimeoutMS)+")")
	}
	if recycle {
		options.Add("_pragma", "foreign_keys(1)")
	}
	if s.target.ReadOnly && s.target.Database == ":memory:" {
		options.Add("_pragma", "query_only(1)")
	}
	uri.RawQuery = options.Encode()
	return uri.String(), nil
}

func (s *Session) Connect(ctx context.Context) (err error) {
	dsn, err := s.dsn()
	if err != nil {
		return err
	}
	s.db, err = sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close(ctx))
		}
	}()
	s.db.SetMaxOpenConns(1)
	s.conn, err = s.db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := s.conn.ExecContext(ctx, "PRAGMA busy_timeout = "+strconv.Itoa(s.target.BusyTimeoutMS)); err != nil {
		return err
	}
	if s.target.ReadOnly && s.target.Database == ":memory:" {
		if _, err := s.conn.ExecContext(ctx, "PRAGMA query_only = ON"); err != nil {
			return err
		}
	}
	if s.target.WAL {
		return s.enableWAL(ctx)
	}
	return nil
}

func (s *Session) enableWAL(ctx context.Context) error {
	var mode string
	if err := s.conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return err
	}
	// A WAL fixture is initialized before its workers start. Avoid changing
	// journal mode when another worker already has a transaction.
	if mode != "wal" && !s.target.ReadOnly {
		if err := s.conn.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
			return err
		}
	}
	if mode != "wal" {
		return contract.Failure(contract.ServerRejected, "SQLite fixture did not enter WAL mode")
	}
	return nil
}

func (s *Session) closeStatement() error {
	if s.statement == nil {
		return nil
	}
	stmt := s.statement
	s.statement, s.preparedSQL = nil, ""
	return stmt.Close()
}

func (s *Session) Close(context.Context) error {
	err := s.closeStatement()
	if s.conn != nil {
		err = errors.Join(err, s.conn.Close())
		s.conn = nil
	}
	if s.db != nil {
		// Close the physical connection held by database/sql, which also
		// rolls back any transaction left open when the session ended.
		err = errors.Join(err, s.db.Close())
		s.db = nil
	}
	s.inTx = false
	return err
}

func (s *Session) Alive() bool { return s.conn != nil }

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
	value, err := s.execute(ctx, step)
	category, _ := s.Classify(err)
	if category == contract.Closed || category == contract.OOM {
		return nil, nil, errors.Join(err, s.Close(ctx))
	}
	// The driver does not expose sqlite3_get_autocommit. A deferred BEGIN
	// acquires no database lock. Its outcome also detects transactions
	// opened by raw SQL and automatic rollbacks caused by SQL errors.
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.target.Timeout())
	defer cancel()
	if probeErr := s.refreshTxStatus(probeCtx); probeErr != nil {
		return nil, nil, errors.Join(probeErr, err, s.Close(probeCtx))
	}
	return value, nil, err
}

func (s *Session) refreshTxStatus(ctx context.Context) error {
	_, err := s.conn.ExecContext(ctx, "BEGIN DEFERRED")
	if err == nil {
		_, err = s.conn.ExecContext(ctx, "ROLLBACK")
		s.inTx = false
		return err
	}
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlite3.SQLITE_ERROR &&
		strings.Contains(sqliteErr.Error(), "cannot start a transaction within a transaction") {
		s.inTx = true
		return nil
	}
	return fmt.Errorf("observe SQLite transaction state: %w", err)
}

func (s *Session) execute(ctx context.Context, step contract.Step) (contract.Value, error) {
	prepared := step.Op == "sqlite.exec_params" || step.Op == "sqlite.query_params"
	if (!prepared || step.SQL != s.preparedSQL) && s.statement != nil {
		if err := s.closeStatement(); err != nil {
			return nil, err
		}
	}
	switch step.Op {
	case "sqlite.backup_to", "sqlite.backup_sidecar_guard":
		return s.backup(ctx, step)
	case "sqlite.blob_io":
		return s.blobIO(ctx, step)
	case "sqlite.stmt_stream":
		return s.streamStatement(ctx, step)
	case "sqlite.pool_wait", "sqlite.pool_lease_cycle", "sqlite.pool_recycle":
		dsn, err := s.poolDSN(step.Op == "sqlite.pool_recycle")
		if err != nil {
			return nil, err
		}
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		defer db.Close()
		contract.SingleConnectionPool(db)
		if step.Op == "sqlite.pool_wait" {
			return nil, contract.PoolWait(ctx, db, step)
		}
		if step.Op == "sqlite.pool_recycle" {
			return contract.PoolRecycle(ctx, db, step.DirtySQL, func(conn *sql.Conn) (contract.Value, error) {
				return encodeRows(conn.QueryContext(ctx, step.SQL))
			})
		}
		// This connection-local flag also works when query_only forbids TEMP DDL.
		return nil, contract.PoolLeaseCycle(ctx, db, "PRAGMA reverse_unordered_selects",
			"PRAGMA reverse_unordered_selects = ON")

	case "sqlite.exec":
		return s.affectedRows(ctx, func() (sql.Result, error) {
			return s.conn.ExecContext(ctx, step.SQL)
		})
	case "sqlite.query":
		return encodeRows(s.conn.QueryContext(ctx, step.SQL))
	case "sqlite.exec_params", "sqlite.query_params", "sqlite.prepare_loop":
		return s.runPrepared(ctx, step)
	case "sqlite.sentinel":
		return encodeRows(s.conn.QueryContext(ctx, "SELECT ? AS sentinel", step.SentinelToken()))
	}
	var statement string
	switch step.Op {
	case "sqlite.begin":
		statement = "BEGIN"
	case "sqlite.begin_immediate":
		statement = "BEGIN IMMEDIATE"
	case "sqlite.commit":
		statement = "COMMIT"
	case "sqlite.rollback":
		statement = "ROLLBACK"
	case "sqlite.savepoint", "sqlite.rollback_to", "sqlite.release_savepoint":
		if step.Name == "" || strings.ContainsRune(step.Name, 0) {
			return nil, contract.Failure(contract.ProtocolViolation, "invalid SQLite savepoint name")
		}
		name := `"` + strings.ReplaceAll(step.Name, `"`, `""`) + `"`
		switch step.Op {
		case "sqlite.savepoint":
			statement = "SAVEPOINT " + name
		case "sqlite.rollback_to":
			statement = "ROLLBACK TO " + name
		case "sqlite.release_savepoint":
			statement = "RELEASE " + name
		}
	default:
		return nil, contract.UnknownOperation(step.Op)
	}
	_, err := s.conn.ExecContext(ctx, statement)
	return nil, err
}

func (s *Session) totalChanges(ctx context.Context) (int64, error) {
	var changes int64
	err := s.conn.QueryRowContext(ctx, "SELECT total_changes()").Scan(&changes)
	return changes, err
}

func (s *Session) affectedRows(ctx context.Context, exec func() (sql.Result, error)) (contract.Value, error) {
	before, err := s.totalChanges(ctx)
	if err != nil {
		return nil, err
	}
	result, err := exec()
	if err != nil {
		return nil, err
	}
	after, err := s.totalChanges(ctx)
	if err != nil {
		return nil, err
	}
	var affected int64
	if after != before {
		// SQLite's changes() retains its previous value across DDL, so
		// only use it when this operation actually changed data.
		affected, err = result.RowsAffected()
	}
	return contract.Rows("", affected, nil, nil), err
}

func encodeRows(rows *sql.Rows, err error) (contract.Value, error) {
	if err != nil {
		return nil, err
	}
	value, _, err := encodeRowsLimit(rows, 0)
	return value, err
}

func encodeRowsLimit(rows *sql.Rows, limit int64) (_ contract.Value, stoppedEarly bool, err error) {
	defer func() { err = errors.Join(err, rows.Close()) }()
	columns, err := rows.Columns()
	if err != nil {
		return nil, false, err
	}
	cells := make([]any, len(columns))
	dest := make([]any, len(cells))
	for i := range cells {
		dest[i] = &cells[i]
	}
	var data [][]contract.Value
	for (limit == 0 || int64(len(data)) < limit) && rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, false, err
		}
		row := make([]contract.Value, len(cells))
		for i, cell := range cells {
			switch v := cell.(type) {
			case nil:
				row[i] = contract.Null()
			case int64:
				row[i] = contract.Scalar("int", v)
			case float64:
				row[i] = contract.Scalar("double", strconv.FormatFloat(v, 'g', -1, 64))
			case string:
				row[i] = contract.Text(v)
			case []byte:
				row[i] = contract.Bytes(v)
			case time.Time:
				row[i] = contract.Text(v.Format(time.RFC3339Nano))
			default:
				return nil, false, contract.Failure(contract.ProtocolViolation, fmt.Sprintf("unexpected SQLite cell type %T", v))
			}
		}
		data = append(data, row)
	}
	return contract.Rows("", 0, columns, data), limit > 0 && int64(len(data)) == limit, rows.Err()
}

func (s *Session) Classify(err error) (string, string) {
	var failure interface {
		error
		Code() int
	}
	switch {
	case errors.Is(err, errBackupRecovery):
		return contract.ServerRejected, strconv.Itoa(sqlite3.SQLITE_BUSY)
	case errors.Is(err, errBlobRange):
		return contract.ProtocolViolation, strconv.Itoa(sqlite3.SQLITE_RANGE)
	case errors.As(err, &failure):
		code := strconv.Itoa(failure.Code())
		switch failure.Code() & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return contract.Timeout, code
		case sqlite3.SQLITE_MISUSE, sqlite3.SQLITE_RANGE, sqlite3.SQLITE_MISMATCH:
			return contract.ProtocolViolation, code
		case sqlite3.SQLITE_TOOBIG:
			return contract.FrameTooLarge, code
		case sqlite3.SQLITE_NOMEM:
			return contract.OOM, code
		case sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN:
			return contract.TransportError, code
		default:
			return contract.ServerRejected, code
		}
	case errors.Is(err, sql.ErrConnDone), errors.Is(err, driver.ErrBadConn):
		return contract.Closed, ""
	case err != nil && strings.HasPrefix(err.Error(), "sql: expected "):
		return contract.ProtocolViolation, ""
	default:
		return contract.CommonError(err)
	}
}

func decodeParams(inputs []contract.Input) ([]any, error) {
	params := make([]any, len(inputs))
	for i, input := range inputs {
		var err error
		switch input.Kind {
		case "null":
			params[i] = nil
		case "int":
			params[i], err = strconv.ParseInt(input.Val, 10, 64)
		case "float":
			params[i], err = strconv.ParseFloat(input.Val, 64)
		case "text":
			params[i] = input.Val
		case "bytes_b64":
			params[i], err = base64.StdEncoding.DecodeString(input.Val)
		default:
			err = fmt.Errorf("unknown parameter kind %q", input.Kind)
		}
		if err != nil {
			return nil, contract.Failure(contract.ProtocolViolation, fmt.Sprintf("SQLite parameter %d: %v", i+1, err))
		}
	}
	return params, nil
}

func (s *Session) runPrepared(ctx context.Context, step contract.Step) (contract.Value, error) {
	params, err := decodeParams(step.Params)
	if err != nil {
		return nil, err
	}
	if step.Op == "sqlite.prepare_loop" {
		return s.prepareLoop(ctx, step, params)
	}
	if s.statement == nil {
		s.statement, err = s.conn.PrepareContext(ctx, step.SQL)
		if err != nil {
			return nil, err
		}
		s.preparedSQL = step.SQL
	}
	if step.Op == "sqlite.query_params" {
		return encodeRows(s.statement.QueryContext(ctx, params...))
	}
	return s.affectedRows(ctx, func() (sql.Result, error) {
		return s.statement.ExecContext(ctx, params...)
	})
}

func (s *Session) prepareLoop(ctx context.Context, step contract.Step, params []any) (contract.Value, error) {
	if step.Iterations < 1 {
		return nil, contract.Failure(contract.ProtocolViolation, "SQLite prepare_loop requires positive iterations")
	}
	var query bool
	err := s.conn.Raw(func(conn any) error {
		info, err := conn.(interface {
			ColumnInfo(string) ([]sqlite.ColumnInfo, error)
		}).ColumnInfo(step.SQL)
		query = len(info) > 0
		return err
	})
	if err != nil {
		return nil, err
	}
	var value contract.Value
	for range step.Iterations {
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
		return encodeRows(stmt.QueryContext(ctx, params...))
	}
	return s.affectedRows(ctx, func() (sql.Result, error) {
		return stmt.ExecContext(ctx, params...)
	})
}

func (s *Session) streamStatement(ctx context.Context, step contract.Step) (_ contract.Value, err error) {
	stmt, err := s.conn.PrepareContext(ctx, step.SQL)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, stmt.Close()) }()
	rows, err := stmt.QueryContext(ctx)
	if err != nil {
		return nil, err
	}
	first, stoppedEarly, err := encodeRowsLimit(rows, step.ResetAfterRows)
	if err != nil || !stoppedEarly {
		return first, err
	}
	replay, err := encodeRows(stmt.QueryContext(ctx))
	if err != nil {
		return nil, err
	}
	return contract.Value{"kind": "array", "items": []contract.Value{first, replay}}, nil
}
