package http_oracle

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

type outgoingMessage struct {
	typ       websocket.MessageType
	data      []byte
	fragments [][]byte
}

func decodeMessage(input contract.WSMessage) (outgoingMessage, error) {
	var message outgoingMessage
	switch input.Kind {
	case "text":
		message.typ = websocket.MessageText
	case "binary":
		message.typ = websocket.MessageBinary
	default:
		return message, contract.Failure(contract.ProtocolViolation, "invalid WebSocket message kind")
	}
	parts := input.Fragments
	if len(parts) == 0 {
		parts = []string{input.Val}
	}
	for _, part := range parts {
		data := []byte(part)
		if message.typ == websocket.MessageBinary {
			var err error
			data, err = base64.StdEncoding.DecodeString(part)
			if err != nil {
				return message, contract.Failure(contract.ProtocolViolation, "invalid WebSocket binary base64")
			}
		}
		message.data = append(message.data, data...)
		message.fragments = append(message.fragments, data)
	}
	return message, nil
}

func (m outgoingMessage) write(ctx context.Context, conn *websocket.Conn) error {
	if len(m.fragments) == 1 {
		return conn.Write(ctx, m.typ, m.data)
	}
	// With compression disabled, each Write emits a separate frame. Close
	// sends the final empty continuation frame.
	writer, err := conn.Writer(ctx, m.typ)
	if err != nil {
		return err
	}
	for _, fragment := range m.fragments {
		if _, err := writer.Write(fragment); err != nil {
			return err
		}
	}
	return writer.Close()
}

// The HTTP-only transport already guarantees HTTP/1. Using a lowercase
// wire header avoids net/http's separate HTTP/1-forced WebSocket cache key,
// so the upgrade can claim the socket already used by earlier requests.
type upgradeTransport struct{ *http.Transport }

func (t upgradeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header["upgrade"] = copy.Header["Upgrade"]
	delete(copy.Header, "Upgrade")
	return t.Transport.RoundTrip(copy)
}

func (s *Session) wsExchange(ctx context.Context, step contract.Step) (contract.Value, []contract.Value, error) {
	if !validPath(step.Path) {
		return nil, nil, contract.Failure(contract.ProtocolViolation, "WebSocket path must be an origin-form request target")
	}
	var messages []outgoingMessage
	for _, input := range step.Messages {
		message, err := decodeMessage(input)
		if err != nil {
			return nil, nil, err
		}
		messages = append(messages, message)
	}
	closeCode := websocket.StatusCode(step.CloseCode)
	if closeCode == 0 {
		closeCode = websocket.StatusNormalClosure
	}
	if !(closeCode >= 3000 && closeCode <= 4999 || closeCode >= 1000 && closeCode <= 1014 &&
		closeCode != 1004 && closeCode != 1005 && closeCode != 1006) {
		return nil, nil, contract.Failure(contract.ProtocolViolation, "invalid WebSocket close code")
	}
	scheme := "ws"
	if s.target.TLS {
		scheme = "wss"
	}
	client := *s.client
	client.Transport = upgradeTransport{s.transport}
	opts := &websocket.DialOptions{
		HTTPClient: &client, HTTPHeader: make(http.Header),
	}
	for _, header := range step.Headers {
		if strings.EqualFold(header.Name, "Host") {
			opts.Host = header.Value
		} else {
			opts.HTTPHeader.Add(header.Name, header.Value)
		}
	}
	pongs := 0
	opts.OnPingReceived = func(context.Context, []byte) bool {
		pongs++
		return true // The reader sends a Pong before continuing.
	}
	conn, resp, err := websocket.Dial(ctx, scheme+"://"+s.target.Address()+step.Path, opts)
	if err != nil {
		if resp != nil {
			return nil, nil, contract.Failure(contract.ProtocolViolation, err.Error())
		}
		return nil, nil, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(-1)
	// coder's close handshake has its own timeout. Close the underlying
	// socket on the step's deadline as well.
	stop := context.AfterFunc(ctx, s.socket.Close)
	defer stop()
	messagesReceived := make([]contract.WSMessage, 0, len(messages))
	for _, message := range messages {
		if err := message.write(ctx, conn); err != nil {
			return nil, nil, err
		}
		typ, data, err := conn.Read(ctx)
		if err != nil {
			if code := websocket.CloseStatus(err); code != -1 {
				value := contract.WSMessages(messagesReceived, pongs, int(code))
				return value, nil, contract.Failure(contract.ProtocolViolation, "WebSocket peer closed before all replies arrived")
			}
			return nil, nil, err
		}
		reply := contract.WSMessage{Kind: "text", Val: string(data)}
		if typ == websocket.MessageBinary {
			reply.Kind, reply.Val = "binary", base64.StdEncoding.EncodeToString(data)
		} else if !utf8.Valid(data) {
			return nil, nil, contract.Failure(contract.ProtocolViolation, "WebSocket text is not UTF-8")
		}
		messagesReceived = append(messagesReceived, reply)
	}
	err = conn.Close(closeCode, "")
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if code := websocket.CloseStatus(err); code != -1 {
		closeCode, err = code, nil
	}
	if err != nil {
		return nil, nil, err
	}
	value := contract.WSMessages(messagesReceived, pongs, int(closeCode))
	if step.ExpectPing && pongs == 0 {
		return value, nil, contract.Failure(contract.ProtocolViolation, "WebSocket peer did not send a Ping")
	}
	return value, nil, nil
}

func serveWebSocket(ctx context.Context, w http.ResponseWriter, req *http.Request) {
	conn, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(-1)
	// The reader must keep running while Ping waits for its matching Pong.
	// Gate the first echo on Pong so the exchange exercises the control frame.
	ping := make(chan error, 1)
	go func() { ping <- conn.Ping(ctx) }()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return
	}
	firstEcho := make(chan error, 1)
	go func(done chan<- error) {
		err := <-ping
		if err == nil {
			err = conn.Write(ctx, typ, data)
		}
		done <- err
	}(firstEcho)
	defer func() {
		_ = conn.CloseNow()
		if firstEcho != nil {
			<-firstEcho
		}
	}()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if firstEcho != nil {
			err := <-firstEcho
			firstEcho = nil
			if err != nil {
				return
			}
		}
		if conn.Write(ctx, typ, data) != nil {
			return
		}
	}
}
