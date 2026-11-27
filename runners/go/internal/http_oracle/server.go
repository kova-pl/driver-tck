package http_oracle

import (
	"context"
	"crypto/tls"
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

func Serve(ctx context.Context, port int, readyFile string, maxRequests int, timeout time.Duration, certFile, keyFile string) error {
	var tlsConfig *tls.Config
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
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
	wsCtx, cancelWS := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelWS()
	stopping := make(chan struct{})
	stop := sync.OnceFunc(func() { close(stopping) })
	var accepted atomic.Int64
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server := &http.Server{
		Protocols:         protocols,
		TLSConfig:         tlsConfig,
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
			if handle(wsCtx, w, req) {
				stop()
			}
		}),
	}
	served := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			served <- server.ServeTLS(listener, "", "")
		} else {
			served <- server.Serve(listener)
		}
	}()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	case <-stopping:
	}

	cancelWS()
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

func handle(wsCtx context.Context, w http.ResponseWriter, req *http.Request) (shutdown bool) {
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
	case req.Method == http.MethodGet && req.URL.Path == "/ws":
		w.Header().Del("Content-Type")
		serveWebSocket(wsCtx, w, req)
	case req.Method == http.MethodGet && req.URL.Path == "/sse":
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		events := []string{
			"id: 1\nevent: greeting\ndata: 你好\nretry: 1000\n\n",
			"id: 2\nevent: update\ndata: première ligne\ndata: deuxième ligne\n\n",
			"id: 3\nevent: done\ndata: 完了\n\n",
		}
		size := 0
		for _, event := range events {
			size += len(event)
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		for _, event := range events {
			if _, err := io.WriteString(w, event); err != nil {
				break
			}
			if http.NewResponseController(w).Flush() != nil {
				break
			}
		}
	case req.Method == http.MethodGet && req.URL.Path == "/multi-cookie":
		w.Header().Add("Set-Cookie", "a=1; Path=/")
		w.Header().Add("Set-Cookie", "b=2; Path=/")
		_, _ = io.WriteString(w, "cookies")
	case req.Method == http.MethodGet && req.URL.Path == "/status/304":
		w.Header().Del("Content-Type")
		w.WriteHeader(http.StatusNotModified)
	case req.Method == http.MethodGet && req.URL.Path == "/slow-drain":
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "drained")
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
