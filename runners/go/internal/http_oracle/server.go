package http_oracle

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type Ready struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Runner string `json:"runner"`
}

func Serve(ctx context.Context, port int, readyFile string, maxRequests int, timeout time.Duration) error {
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	ready := Ready{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Runner: "go"}
	if err := contract.WriteJSON(readyFile, ready); err != nil {
		return err
	}

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	stopping := make(chan struct{})
	stop := sync.OnceFunc(func() { close(stopping) })
	var accepted atomic.Int64
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			number := accepted.Add(1)
			if maxRequests > 0 && number > int64(maxRequests) {
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if maxRequests > 0 && number == int64(maxRequests) {
				w.Header().Set("Connection", "close")
				defer stop()
			}
			if handle(w, req) {
				stop()
			}
		}),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	case <-stopping:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		_ = server.Close()
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return errors.Join(shutdownErr, err)
	}
	return shutdownErr
}

func handle(w http.ResponseWriter, req *http.Request) (shutdown bool) {
	w.Header().Set("Content-Type", "text/plain")
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/healthz":
		_, _ = io.WriteString(w, "ok")
	case req.Method == http.MethodGet && req.URL.Path == "/echo":
		path := req.URL.EscapedPath()
		if req.URL.RawQuery != "" {
			path += "?" + req.URL.RawQuery
		}
		_, _ = io.WriteString(w, req.Method+" "+path+"|"+req.Header.Get("X-TCK-Echo"))
	case req.Method == http.MethodPost && req.URL.Path == "/echo-body":
		if contentType := req.Header.Get("Content-Type"); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return false
		}
		_, _ = w.Write(body)
	case req.Method == http.MethodGet && req.URL.Path == "/chunked":
		for _, chunk := range []string{"alpha", "beta", "gamma"} {
			_, _ = io.WriteString(w, chunk)
			_ = http.NewResponseController(w).Flush()
		}
	case req.Method == http.MethodHead && req.URL.Path == "/head-check":
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
	case req.Method == http.MethodGet && req.URL.Path == "/status/204":
		w.Header().Del("Content-Type")
		w.WriteHeader(http.StatusNoContent)
	case req.Method == http.MethodGet && req.URL.Path == "/close":
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "bye")
	case req.Method == http.MethodPost && req.URL.Path == "/shutdown":
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "stopping")
		return true
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "not_found")
	}
	return false
}
