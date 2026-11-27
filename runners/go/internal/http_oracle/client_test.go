package http_oracle

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

func TestResponseEncoding(t *testing.T) {
	got := contract.HTTPResponse(200, "application/octet-stream", []byte{0xff, 0}, nil)
	want := contract.Value{"kind": "http_response", "status": 200, "content_type": "application/octet-stream", "body": "", "body_b64": "/wA="}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "none"},
		{errors.New("malformed HTTP response"), "protocol_violation"},
		{errors.New("net/http: server response headers exceeded 1048576 bytes"), "frame_too_large"},
		{io.ErrUnexpectedEOF, "transport_error"},
		{context.DeadlineExceeded, "timeout"},
		{net.ErrClosed, "closed"},
		{tls.RecordHeaderError{}, "tls_error"},
	} {
		if got, code := New(contract.Target{}).Classify(tc.err); got != tc.want || code != "" {
			t.Errorf("Classify(%v) = %q, %q, want %q and empty code", tc.err, got, code, tc.want)
		}
	}
}

func TestNoRedirectOrReconnect(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	var connections int
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/follow", http.StatusFound)
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			connections++
			mu.Unlock()
		}
	}
	server.Start()
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	session := New(contract.Target{Host: addr.IP.String(), Port: addr.Port})
	if err := session.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	result, err := contract.Execute(t.Context(), contract.Request{Steps: []contract.Step{
		{Op: "http.request", Method: "GET", Path: "/redirect"},
		{Op: "http.request", Method: "GET", Path: "/close"},
		{Op: "http.sentinel"},
	}}, session)
	if err != nil {
		t.Fatal(err)
	}
	if result.Steps[0].Value["status"] != 302 || result.Steps[2].ErrorCategory != "closed" {
		t.Fatalf("steps: %+v", result.Steps)
	}
	mu.Lock()
	defer mu.Unlock()
	if connections != 1 || !reflect.DeepEqual(requests, []string{"/redirect", "/close"}) {
		t.Fatalf("connections = %d, requests = %v", connections, requests)
	}
}
