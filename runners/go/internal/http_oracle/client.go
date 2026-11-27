package http_oracle

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Session struct {
	contract.NoTransaction
	target    contract.Target
	socket    *contract.Socket
	transport *http.Transport
	client    *http.Client
}

func New(target contract.Target) *Session { return &Session{target: target} }

func (s *Session) Connect(ctx context.Context) error {
	if s.Alive() {
		return contract.Failure(contract.ProtocolViolation, "connection is already open")
	}
	_ = s.Close(ctx)
	cfg, err := s.target.TLSConfig()
	if err != nil {
		return err
	}
	socket := new(contract.Socket)
	conn, err := socket.Dial(ctx, "tcp", s.target.Address())
	if err != nil {
		return err
	}
	if cfg != nil {
		cfg.NextProtos = []string{"http/1.1"}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			socket.Close()
			return err
		}
		conn = tlsConn
	}

	// Transport claims the already-open socket once. Any replay path in
	// net/http fails before another request can reach the wire.
	var claimed atomic.Bool
	claim := func(context.Context, string, string) (net.Conn, error) {
		if claimed.Swap(true) {
			return nil, contract.ErrClosed
		}
		return conn, nil
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		DialContext: claim, DialTLSContext: claim, Protocols: protocols,
		MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, DisableCompression: true,
	}
	s.socket, s.transport = socket, transport
	s.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return nil
}

func (s *Session) Close(context.Context) error {
	if s.transport != nil {
		s.transport.CloseIdleConnections()
		s.socket.Close()
		s.socket, s.transport, s.client = nil, nil, nil
	}
	return nil
}

func (s *Session) Alive() bool { return s.socket != nil && s.socket.Alive() }

func (s *Session) Execute(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	switch step.Op {
	case "http.sentinel":
		step = contract.Step{Method: http.MethodGet, Path: step.Path}
		if step.Path == "" {
			step.Path = "/healthz"
		}
	case "http.request":
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}

	if !strings.HasPrefix(step.Path, "/") || strings.Contains(step.Path, "#") {
		return nil, nil, contract.Failure(contract.ProtocolViolation, "HTTP path must be an origin-form request target")
	}
	scheme := "http"
	if s.target.TLS {
		scheme = "https"
	}
	var body io.Reader
	if len(step.Chunks) > 0 {
		readers := make([]io.Reader, 0, len(step.Chunks))
		for _, chunk := range step.Chunks {
			readers = append(readers, strings.NewReader(chunk))
		}
		body = io.MultiReader(readers...)
	} else if step.Body != "" {
		body = strings.NewReader(step.Body)
	}
	req, err := http.NewRequestWithContext(ctx, step.Method, scheme+"://"+s.target.Address()+step.Path, body)
	if err != nil {
		return nil, nil, contract.Failure(contract.ProtocolViolation, err.Error())
	}
	req.GetBody = nil
	if len(step.Chunks) > 0 {
		req.TransferEncoding = []string{"chunked"}
	}
	req.Close = step.KeepAlive != nil && !*step.KeepAlive
	if step.ContentType != "" {
		req.Header.Set("Content-Type", step.ContentType)
	}
	for _, header := range step.Headers {
		if strings.EqualFold(header.Name, "Host") {
			req.Host = header.Value
		} else if strings.EqualFold(header.Name, "Connection") {
			for connection := range strings.SplitSeq(header.Value, ",") {
				if strings.EqualFold(strings.TrimSpace(connection), "close") {
					req.Close = true
				}
			}
			if !req.Close {
				req.Header.Add(header.Name, header.Value)
			}
		} else {
			req.Header.Add(header.Name, header.Value)
		}
	}
	if req.Close {
		req.Header.Del("Connection")
	}

	resp, err := s.client.Do(req)
	if err != nil {
		category, _ := s.Classify(err)
		if category != contract.ProtocolViolation {
			s.socket.Close()
		}
		return nil, nil, err
	}
	data, err := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if err != nil {
		s.socket.Close()
		return nil, nil, err
	}
	if closeErr != nil {
		s.socket.Close()
		return nil, nil, closeErr
	}
	if req.Close || resp.Close {
		s.socket.Close()
	}
	return responseValue(resp.StatusCode, resp.Header.Get("Content-Type"), data), nil, nil
}

func responseValue(status int, contentType string, body []byte) contract.Value {
	text := ""
	if utf8.Valid(body) && !bytes.ContainsRune(body, 0) {
		text = string(body)
	}
	return contract.Value{
		"kind": "http_response", "status": status, "content_type": contentType,
		"body": text, "body_b64": base64.StdEncoding.EncodeToString(body),
	}
}

func (s *Session) Classify(err error) (string, string) {
	if err != nil {
		message := err.Error()
		switch {
		case strings.Contains(message, "response headers exceeded"),
			strings.Contains(message, "chunked line too long"),
			strings.Contains(message, "header line too long"):
			return contract.FrameTooLarge, ""
		case strings.Contains(message, "malformed HTTP"), strings.Contains(message, "malformed MIME"),
			strings.Contains(message, "invalid header"), strings.Contains(message, "invalid byte in chunk"),
			strings.Contains(message, "invalid chunk"), strings.Contains(message, "bad Content-Length"),
			strings.Contains(message, "unsupported transfer encoding"), strings.Contains(message, "invalid HTTP"):
			return contract.ProtocolViolation, ""
		}
	}
	return contract.CommonError(err)
}
