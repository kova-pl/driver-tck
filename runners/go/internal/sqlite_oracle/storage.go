package sqlite_oracle

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"modernc.org/sqlite"
)

var errBackupRecovery = errors.New("SQLite backup destination has recovery sidecar files")
var errBlobRange = errors.New("SQLite BLOB slice is out of range")

func (s *Session) backup(ctx context.Context, step contract.Step) (_ contract.Value, err error) {
	if s.target.Database == ":memory:" {
		return nil, contract.Failure(contract.ProtocolViolation, "SQLite backup requires a file fixture")
	}
	scratch, err := os.MkdirTemp(filepath.Dir(s.target.Database), "backup-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()
	path := filepath.Join(scratch, "backup.db")

	if step.Op == "sqlite.backup_sidecar_guard" {
		if step.Sidecar != "wal" && step.Sidecar != "journal" {
			return nil, contract.Failure(contract.ProtocolViolation, "invalid SQLite backup sidecar")
		}
		if err := os.WriteFile(path, []byte("existing destination"), 0600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path+"-"+step.Sidecar, []byte("existing recovery sidecar"), 0600); err != nil {
			return nil, err
		}
	}

	// Refuse to open a destination with pending recovery state.
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return nil, errBackupRecovery
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	uri := url.URL{Scheme: "file", Path: path}
	if err := s.conn.Raw(func(driverConn any) (err error) {
		source := driverConn.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		backup, err := source.NewBackup(uri.String())
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, backup.Finish()) }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := backup.Step(64)
			if err != nil || !more {
				return err
			}
		}
	}); err != nil {
		return nil, err
	}
	uri.RawQuery = "mode=ro"
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	var checks []contract.Value
	for _, query := range step.Checks {
		value, err := encodeRows(db.QueryContext(ctx, query))
		if err != nil {
			return nil, err
		}
		checks = append(checks, value)
	}
	return contract.Value{"kind": "array", "items": checks}, nil
}

func (s *Session) blobIO(ctx context.Context, step contract.Step) (_ contract.Value, err error) {
	if step.Table == "" || step.Column == "" || strings.ContainsRune(step.Table+step.Column, 0) {
		return nil, contract.Failure(contract.ProtocolViolation, "invalid SQLite BLOB coordinates")
	}
	quote := func(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }
	table, col := "main."+quote(step.Table), quote(step.Column)
	if _, err := s.conn.ExecContext(ctx, "SAVEPOINT tck_blob_io"); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.target.Timeout())
			defer cancel()
			_, rollbackErr := s.conn.ExecContext(cleanup, "ROLLBACK TO tck_blob_io; RELEASE tck_blob_io")
			err = errors.Join(err, rollbackErr)
		}
	}()

	// modernc exposes SQL BLOB values through database/sql. Apply the same
	// fixed-length slice semantics and persist the updated value through SQL.
	var data []byte
	var storageType string
	query := "SELECT " + col + ", typeof(" + col + ") FROM " + table + " WHERE rowid = ?"
	if err := s.conn.QueryRowContext(ctx, query, step.RowID).Scan(&data, &storageType); err != nil {
		return nil, err
	}
	if storageType != "blob" && storageType != "text" {
		return nil, contract.Failure(contract.ServerRejected, "value cannot be opened as a SQLite BLOB")
	}
	length := int64(len(data))
	for _, write := range step.Writes {
		patch, err := base64.StdEncoding.DecodeString(write.ValueB64)
		if err != nil {
			return nil, contract.Failure(contract.ProtocolViolation, "invalid SQLite BLOB data")
		}
		if !blobBounds(write.Offset, int64(len(patch)), length) {
			return nil, errBlobRange
		}
		copy(data[write.Offset:], patch)
	}
	items := []contract.Value{contract.Scalar("int", length)}
	for _, read := range step.Reads {
		if !blobBounds(read.Offset, read.Length, length) {
			return nil, errBlobRange
		}
		items = append(items, contract.Bytes(data[read.Offset:read.Offset+read.Length]))
	}
	if len(step.Writes) != 0 {
		stmt := "UPDATE " + table + " SET " + col + " = CAST(? AS " + storageType + ") WHERE rowid = ?"
		if _, err := s.conn.ExecContext(ctx, stmt, data, step.RowID); err != nil {
			return nil, err
		}
	}
	if _, err := s.conn.ExecContext(ctx, "RELEASE tck_blob_io"); err != nil {
		return nil, err
	}
	committed = true
	return contract.Value{"kind": "array", "items": items}, nil
}

func blobBounds(offset, size, length int64) bool {
	return offset >= 0 && offset <= length && size >= 0 && size <= length-offset
}
