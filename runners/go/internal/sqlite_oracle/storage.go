package sqlite_oracle

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unsafe"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"modernc.org/libc"
	"modernc.org/libc/sys/types"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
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

	var items []contract.Value
	if err := s.conn.Raw(func(driverConn any) error {
		db, tls, err := sqliteBlobConnection(driverConn)
		if err != nil {
			return err
		}
		items, err = sqliteBlobIO(ctx, db, tls, step)
		return err
	}); err != nil {
		return nil, err
	}
	if _, err := s.conn.ExecContext(ctx, "RELEASE tck_blob_io"); err != nil {
		return nil, err
	}
	committed = true
	return contract.Value{"kind": "array", "items": items}, nil
}

// The pinned modernc driver exposes SQLite's BLOB API through lib, but keeps
// its connection handle and TLS private. Check the fields before using them.
// Both are valid only inside the sql.Conn.Raw callback.
func sqliteBlobConnection(driverConn any) (uintptr, *libc.TLS, error) {
	conn := reflect.ValueOf(driverConn)
	if conn.Kind() == reflect.Pointer && !conn.IsNil() && conn.Elem().Kind() == reflect.Struct {
		conn = conn.Elem()
		db, tls := conn.FieldByName("db"), conn.FieldByName("tls")
		if db.Kind() == reflect.Uintptr && db.Uint() != 0 && tls.IsValid() &&
			tls.Type() == reflect.TypeFor[*libc.TLS]() && !tls.IsNil() {
			return uintptr(db.Uint()), (*libc.TLS)(tls.UnsafePointer()), nil
		}
	}
	return 0, nil, errors.New("cannot access native handles from modernc SQLite connection")
}

type sqliteBlobError struct {
	code    int
	message string
}

func (e sqliteBlobError) Code() int     { return e.code }
func (e sqliteBlobError) Error() string { return e.message }

func sqliteBlobIO(ctx context.Context, db uintptr, tls *libc.TLS, step contract.Step) (_ []contract.Value, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nativeError := func(rc int32) error {
		return sqliteBlobError{code: int(rc), message: libc.GoString(sqlite3.Xsqlite3_errmsg(tls, db))}
	}
	var names [3]uintptr
	for i, name := range [...]string{"main", step.Table, step.Column} {
		ptr, err := libc.CString(name)
		if err != nil {
			return nil, sqliteBlobError{code: sqlite3.SQLITE_NOMEM, message: err.Error()}
		}
		defer libc.Xfree(tls, ptr)
		names[i] = ptr
	}
	const handleSize = int(unsafe.Sizeof(uintptr(0)))
	handle := tls.Alloc(handleSize)
	defer tls.Free(handleSize)
	var writable int32
	if len(step.Writes) != 0 {
		writable = 1
	}
	if rc := sqlite3.Xsqlite3_blob_open(tls, db, names[0], names[1], names[2], step.RowID, writable, handle); rc != sqlite3.SQLITE_OK {
		return nil, nativeError(rc)
	}
	blob := *(*uintptr)(unsafe.Pointer(unsafe.SliceData(libc.GoBytes(handle, handleSize))))
	defer func() {
		if rc := sqlite3.Xsqlite3_blob_close(tls, blob); rc != sqlite3.SQLITE_OK {
			err = errors.Join(err, nativeError(rc))
		}
	}()
	length := int64(sqlite3.Xsqlite3_blob_bytes(tls, blob))
	var buffer uintptr
	var capacity int
	defer func() { libc.Xfree(tls, buffer) }()
	resizeBuffer := func(size int) error {
		if size > capacity {
			ptr := libc.Xrealloc(tls, buffer, types.Size_t(size))
			if ptr == 0 {
				return sqliteBlobError{code: sqlite3.SQLITE_NOMEM, message: "cannot allocate SQLite BLOB buffer"}
			}
			buffer, capacity = ptr, size
		}
		return nil
	}
	for _, write := range step.Writes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		patch, err := base64.StdEncoding.DecodeString(write.ValueB64)
		if err != nil {
			return nil, contract.Failure(contract.ProtocolViolation, "invalid SQLite BLOB data")
		}
		if !blobBounds(write.Offset, int64(len(patch)), length) {
			return nil, errBlobRange
		}
		if len(patch) == 0 {
			continue
		}
		if err := resizeBuffer(len(patch)); err != nil {
			return nil, err
		}
		copy(libc.GoBytes(buffer, len(patch)), patch)
		if rc := sqlite3.Xsqlite3_blob_write(tls, blob, buffer, int32(len(patch)), int32(write.Offset)); rc != sqlite3.SQLITE_OK {
			return nil, nativeError(rc)
		}
	}
	items := []contract.Value{contract.Scalar("int", length)}
	for _, read := range step.Reads {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !blobBounds(read.Offset, read.Length, length) {
			return nil, errBlobRange
		}
		if read.Length == 0 {
			items = append(items, contract.Bytes(nil))
			continue
		}
		if err := resizeBuffer(int(read.Length)); err != nil {
			return nil, err
		}
		if rc := sqlite3.Xsqlite3_blob_read(tls, blob, buffer, int32(read.Length), int32(read.Offset)); rc != sqlite3.SQLITE_OK {
			return nil, nativeError(rc)
		}
		items = append(items, contract.Bytes(libc.GoBytes(buffer, int(read.Length))))
	}
	return items, nil
}

func blobBounds(offset, size, length int64) bool {
	return offset >= 0 && offset <= length && size >= 0 && size <= length-offset
}
