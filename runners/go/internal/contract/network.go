package contract

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	None              = "none"
	ServerRejected    = "server_rejected"
	AuthFailed        = "auth_failed"
	ProtocolViolation = "protocol_violation"
	FrameTooLarge     = "frame_too_large"
	TransportError    = "transport_error"
	TLSError          = "tls_error"
	Timeout           = "timeout"
	Cancelled         = "cancelled"
	Closed            = "closed"
	OOM               = "oom"
	NotImplemented    = "not_implemented"
)

type observationError struct {
	category         string
	message          string
	preserveCategory bool
}

func (e observationError) Error() string { return e.message }

func Failure(category, message string) error {
	return observationError{category: category, message: message}
}

// SetupFailure marks a step setup failure whose category is authoritative even
// when the step deadline expires while the failure is being reported.
func SetupFailure(category, message string) error {
	return observationError{category: category, message: message, preserveCategory: true}
}

func PreservesCategory(err error) bool {
	var observation observationError
	return errors.As(err, &observation) && observation.preserveCategory
}

var ErrClosed = Failure(Closed, "connection is closed")

// CommonError classifies local failures independently of the driver wrapping them.
func CommonError(err error) (string, string) {
	if err == nil {
		return None, ""
	}
	var observation observationError
	if errors.As(err, &observation) {
		return observation.category, ""
	}
	var cert *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return Cancelled, ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return Timeout, ""
	case errors.As(err, &cert), errors.As(err, &authority), errors.As(err, &hostname),
		errors.As(err, &record), errors.As(err, &alert):
		return TLSError, ""
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return Closed, ""
	case strings.Contains(err.Error(), "tls:"), strings.Contains(err.Error(), "x509:"):
		return TLSError, ""
	default:
		return TransportError, ""
	}
}

func (t Target) TLSConfig() (*tls.Config, error) {
	if !t.TLS {
		return nil, nil
	}
	name := t.Hostname
	if name == "" {
		name = t.Host
	}
	cfg := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	if t.CAFile != "" {
		ca, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, Failure(TLSError, err.Error())
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(ca) {
			return nil, Failure(TLSError, "CA file contains no PEM certificates")
		}
	}
	return cfg, nil
}

// Socket tracks the connection owned by a session. A driver may ask to dial
// again after losing it, but only an explicit connect step can start a new one.
type Socket struct {
	mu      sync.Mutex
	started bool
	conn    *trackedConn
}

func (s *Socket) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, ErrClosed
	}
	s.started = true
	dialer := net.Dialer{FallbackDelay: -1}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	s.conn = &trackedConn{Conn: conn}
	return s.conn, nil
}

func (s *Socket) Alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil && !s.conn.closed.Load()
}

func (s *Socket) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = true
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

type trackedConn struct {
	net.Conn
	closed    atomic.Bool
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	// A driver may close from a background reader. Wait for it to release
	// the descriptor before session teardown samples the process FDs.
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		err = c.Conn.Close()
	})
	return err
}
