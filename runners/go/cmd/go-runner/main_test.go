package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/http_oracle"
)

func TestCapabilities(t *testing.T) {
	var stdout bytes.Buffer
	if err := run(t.Context(), []string{"--capabilities"}, &stdout); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(&stdout)
	var result capabilities
	if err := decoder.Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != "1.0" || result.Runner != "go" || result.Version != "0.1.0" {
		t.Fatalf("unexpected capabilities: %+v", result)
	}
	if len(result.Protocols) != 6 {
		t.Fatalf("protocols: %+v", result.Protocols)
	}
	for _, protocol := range []string{"http", "pg", "redis", "mysql", "kafka", "sqlite"} {
		p := result.Protocols[protocol]
		if p.Status != "active" || len(p.Features) == 0 {
			t.Errorf("%s capability: %+v", protocol, p)
		}
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("trailing stdout: %v, %v", extra, err)
	}
}

func TestCrossTalk(t *testing.T) {
	ready, done := startServer(t, "--timeout-ms", "5000")
	steps := []contract.Step{
		{ID: "connect", Op: "connect"},
		{ID: "echo", Op: "http.request", Method: "GET", Path: "/echo?q=a%2Bb", Headers: []contract.Header{{Name: "X-TCK-Echo", Value: "hello"}}},
		{ID: "echo-body", Op: "http.request", Method: "POST", Path: "/echo-body", ContentType: "application/octet-stream", Body: "a\x00b"},
		{ID: "chunked-upload", Op: "http.request", Method: "POST", Path: "/echo-body", Chunks: []string{"aa", "", "bb"}},
		{ID: "chunked-response", Op: "http.request", Method: "GET", Path: "/chunked"},
		{ID: "head", Op: "http.request", Method: "HEAD", Path: "/head-check"},
		{ID: "204", Op: "http.request", Method: "GET", Path: "/status/204"},
		{ID: "404", Op: "http.request", Method: "GET", Path: "/status/404"},
		{ID: "sentinel", Op: "http.sentinel"},
		{ID: "server-close", Op: "http.request", Method: "GET", Path: "/close"},
		{ID: "closed-sentinel", Op: "http.sentinel"},
		{ID: "close", Op: "close"},
	}
	req := contract.Request{
		SchemaVersion: "1.0", ScenarioID: "http.crosstalk.test", Protocol: "http", Tier: "crosstalk",
		Target: contract.Target{Host: ready.Host, Port: ready.Port, TimeoutMS: 1000},
		Steps:  steps,
	}
	result := executeRequest(t, req)
	if result.SchemaVersion != "1.0" || result.Runner != "go" || result.Protocol != "http" ||
		result.Status != "completed" || result.ScenarioID != req.ScenarioID || len(result.Steps) != len(steps) {
		t.Fatalf("result envelope: %+v", result)
	}
	want := []struct {
		status int
		typ    string
		body   string
	}{
		{200, "text/plain", "GET /echo?q=a%2Bb|hello"},
		{200, "application/octet-stream", "a\x00b"},
		{200, "text/plain", "aabb"},
		{200, "text/plain", "alphabetagamma"},
		{200, "text/plain", ""},
		{204, "", ""},
		{404, "text/plain", "not_found"},
		{200, "text/plain", "ok"},
		{200, "text/plain", "bye"},
	}
	for i, expected := range want {
		step := result.Steps[i+1]
		text := expected.body
		if step.ID == "echo-body" {
			text = ""
		}
		value := contract.Value{
			"kind": "http_response", "status": float64(expected.status), "content_type": expected.typ,
			"body": text, "body_b64": base64.StdEncoding.EncodeToString([]byte(expected.body)),
		}
		if step.Outcome != "ok" || step.ErrorCategory != "none" || step.ConnAliveAfter != (step.ID != "server-close") ||
			step.TxStatus != "none" || len(step.Pushes) != 0 || !reflect.DeepEqual(value, step.Value) {
			t.Errorf("%s: got %+v, want value %v", step.ID, step, value)
		}
	}
	connect, closed, closeStep := result.Steps[0], result.Steps[10], result.Steps[11]
	if connect.Outcome != "ok" || !connect.ConnAliveAfter || closeStep.Outcome != "ok" || closeStep.ConnAliveAfter ||
		closed.ErrorCategory != "closed" || closed.ConnAliveAfter || closed.Outcome != "err" {
		t.Fatalf("connection observations: %+v, %+v, %+v", connect, closed, closeStep)
	}
	if !result.Audit.Supported || result.Audit.FDDelta != result.Audit.FDAfter-result.Audit.FDBefore || result.Audit.FDBefore < 3 {
		t.Fatalf("audit: %+v", result.Audit)
	}

	client := &http.Client{Timeout: time.Second}
	head := exchange(t, client, "HEAD", ready, "/head-check")
	if head.ContentLength <= 0 {
		t.Errorf("HEAD content length: %d", head.ContentLength)
	}
	chunked := exchange(t, client, "GET", ready, "/chunked")
	if !reflect.DeepEqual(chunked.TransferEncoding, []string{"chunked"}) {
		t.Errorf("chunked transfer encoding: %v", chunked.TransferEncoding)
	}
	shutdown := exchange(t, client, "POST", ready, "/shutdown")
	if shutdown.StatusCode != 200 || !shutdown.Close {
		t.Errorf("shutdown response: %+v", shutdown)
	}
	waitServer(t, done)
}

func TestServerLimits(t *testing.T) {
	t.Run("max requests", func(t *testing.T) {
		ready, done := startServer(t, "--max-requests", "1")
		client := &http.Client{Timeout: time.Second}
		if response := exchange(t, client, "GET", ready, "/healthz"); response.StatusCode != 200 || !response.Close {
			t.Fatalf("last response: %+v", response)
		}
		waitServer(t, done)
	})
	t.Run("timeout", func(t *testing.T) {
		_, done := startServer(t, "--timeout-ms", "50")
		waitServer(t, done)
	})
}

func executeRequest(t *testing.T, req contract.Request) contract.Result {
	t.Helper()
	dir := t.TempDir()
	requestPath := filepath.Join(dir, "request.json")
	resultPath := filepath.Join(dir, "result.json")
	if err := contract.WriteJSON(requestPath, req); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"--execute", requestPath, "--output", resultPath}, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	var result contract.Result
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func startServer(t *testing.T, options ...string) (http_oracle.Ready, <-chan error) {
	t.Helper()
	readyPath := filepath.Join(t.TempDir(), "ready.json")
	args := append([]string{"--http-server", "--port", "0", "--ready-file", readyPath}, options...)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- run(ctx, args, io.Discard) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(readyPath)
		if err == nil {
			var ready http_oracle.Ready
			if err := json.Unmarshal(data, &ready); err != nil || ready.Host != "127.0.0.1" || ready.Port == 0 || ready.Runner != "go" {
				t.Fatalf("ready file %s: %v", data, err)
			}
			return ready, done
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("server exited before writing ready file: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	t.Fatal("server did not write ready file")
	return http_oracle.Ready{}, nil
}

func exchange(t *testing.T, client *http.Client, method string, ready http_oracle.Ready, path string) *http.Response {
	t.Helper()
	url := "http://" + ready.Host + ":" + strconv.Itoa(ready.Port) + path
	req, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if path == "/shutdown" && string(body) != "stopping" {
		t.Fatalf("shutdown body: %q", body)
	}
	return resp
}

func waitServer(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not exit gracefully")
	}
}

func TestCrossTalkV2(t *testing.T) {
	ready, done := startServer(t, "--timeout-ms", "5000")
	req := contract.Request{
		SchemaVersion: "1.0", ScenarioID: "http.crosstalk.v2", Protocol: "http",
		Target: contract.Target{Host: ready.Host, Port: ready.Port, TimeoutMS: 1000},
		Steps: []contract.Step{
			{ID: "connect", Op: "connect"},
			{ID: "continue", Op: "http.request", Method: "POST", Path: "/echo-body", Body: "hello",
				Headers: []contract.Header{{Name: "Expect", Value: "100-continue"}}},
			{ID: "cookies", Op: "http.request", Method: "GET", Path: "/multi-cookie", HeadersWanted: []string{"set-cookie"}},
			{ID: "304", Op: "http.request", Method: "GET", Path: "/status/304"},
			{ID: "sse", Op: "http.sse_stream", MaxEvents: 3},
			{ID: "ws", Op: "http.ws_exchange", ExpectPing: true, CloseCode: 1000, Messages: []contract.WSMessage{
				{Kind: "text", Fragments: []string{"你", "好"}},
				{Kind: "binary", Val: "/wA="},
			}},
		},
	}
	result := executeRequest(t, req)
	for _, step := range result.Steps {
		if step.Outcome != "ok" {
			t.Fatalf("unexpected v2 observation: %+v", step)
		}
	}
	steps := result.Steps
	if steps[1].Value["body"] != "hello" || steps[3].Value["status"] != float64(304) || steps[3].Value["body"] != "" {
		t.Fatalf("HTTP responses: %v, %v", steps[1].Value, steps[3].Value)
	}
	cookies := []any{
		map[string]any{"name": "set-cookie", "value": "a=1; Path=/"},
		map[string]any{"name": "set-cookie", "value": "b=2; Path=/"},
	}
	if !reflect.DeepEqual(steps[2].Value["headers"], cookies) {
		t.Fatalf("cookie headers: %v", steps[2].Value)
	}
	events := steps[4].Value["events"].([]any)
	if len(events) != 3 || events[1].(map[string]any)["data"] != "première ligne\ndeuxième ligne" {
		t.Fatalf("SSE events: %v", events)
	}
	ws := steps[5].Value
	replies := []any{
		map[string]any{"kind": "text", "val": "你好"},
		map[string]any{"kind": "binary", "val": "/wA="},
	}
	if ws["pongs"] != float64(1) || ws["close_code"] != float64(1000) || !reflect.DeepEqual(ws["messages"], replies) {
		t.Fatalf("WebSocket response: %v", ws)
	}

	req.Steps = []contract.Step{
		{ID: "connect", Op: "connect"},
		{ID: "cancel", Op: "http.request", Method: "GET", Path: "/slow-drain", CancelAfterMS: 25},
	}
	if step := executeRequest(t, req).Steps[1]; step.ErrorCategory != contract.Cancelled {
		t.Fatalf("cancelled response: %+v", step)
	}
	exchange(t, &http.Client{Timeout: time.Second}, "POST", ready, "/shutdown")
	waitServer(t, done)
}
