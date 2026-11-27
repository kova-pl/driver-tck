package http_oracle

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Session struct {
	contract.NoTransaction
	target    contract.Target
	socket    *contract.Socket
	transport *http.Transport
	client    *http.Client
	ordered   *headerCapture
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
	capture := &headerCapture{Conn: conn}
	var claimed atomic.Bool
	claim := func(context.Context, string, string) (net.Conn, error) {
		if claimed.Swap(true) {
			return nil, contract.ErrClosed
		}
		return capture, nil
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		DialContext: claim, DialTLSContext: claim, Protocols: protocols,
		ExpectContinueTimeout: time.Second, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, DisableCompression: true,
	}
	s.socket, s.transport, s.ordered = socket, transport, capture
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
		s.socket, s.transport, s.client, s.ordered = nil, nil, nil, nil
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
	case "http.sse_stream":
		step.Method = http.MethodGet
		if step.Path == "" {
			step.Path = "/sse"
		}
	case "http.ws_exchange":
		if step.Path == "" {
			step.Path = "/ws"
		}
		return s.wsExchange(ctx, step)
	default:
		return nil, nil, contract.UnknownOperation(step.Op)
	}

	if !validPath(step.Path) {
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

	if step.Op == "http.sse_stream" {
		req.Header.Set("Accept", "text/event-stream")
	}
	if step.HeadersWanted != nil {
		s.ordered.start()
		defer s.ordered.stop()
	}
	resp, err := s.client.Do(req)
	if err != nil {
		category, _ := s.Classify(err)
		if category != contract.ProtocolViolation {
			s.socket.Close()
		}
		return nil, nil, err
	}
	if step.Op == "http.sse_stream" {
		if req.Close || resp.Close {
			defer s.socket.Close()
		}
		defer resp.Body.Close()
		return readSSE(resp, step.MaxEvents)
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
	var headers []contract.Header
	if step.HeadersWanted != nil {
		headers = s.ordered.headers(step.HeadersWanted)
	}
	return contract.HTTPResponse(resp.StatusCode, resp.Header.Get("Content-Type"), data, headers), nil, nil
}

func validPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.Contains(path, "#")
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
