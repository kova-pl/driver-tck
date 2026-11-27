package redis_oracle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/redis/go-redis/v9"
)

func TestConnectInitializesConfiguredRedis(t *testing.T) {
	const hello = "*5\r\n$5\r\nhello\r\n$1\r\n2\r\n$4\r\nauth\r\n$7\r\ndefault\r\n$6\r\nsecret\r\n"
	for _, tc := range []struct {
		name      string
		category  string
		exchanges [][2]string
	}{
		{"authenticate and select", contract.None, [][2]string{
			{hello, "*2\r\n$5\r\nproto\r\n:2\r\n"},
			{"*2\r\n$6\r\nselect\r\n$1\r\n3\r\n", "+OK\r\n"},
			{"*1\r\n$4\r\nping\r\n", "+PONG\r\n"},
		}},
		{"rejected credentials", contract.AuthFailed, [][2]string{
			{hello, "-WRONGPASS invalid credentials\r\n"},
			{"*2\r\n$4\r\nauth\r\n$6\r\nsecret\r\n", "-WRONGPASS invalid credentials\r\n"},
		}},
		{"initialization deadline", contract.Timeout, [][2]string{{hello, ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			deadline := time.Now().Add(3 * time.Second)
			if err := listener.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			session := New(contract.Target{
				Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
				Password: "secret", Database: "3", TimeoutMS: 2500,
			})
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- session.Connect(ctx) }()
			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			for _, exchange := range tc.exchanges {
				command, reply := exchange[0], exchange[1]
				data := make([]byte, len(command))
				if _, err := io.ReadFull(conn, data); err != nil || string(data) != command {
					t.Fatalf("request = %q (%v), want %q", data, err, command)
				}
				if _, err := io.WriteString(conn, reply); err != nil {
					t.Fatal(err)
				}
			}
			err = <-result
			defer session.Close(t.Context())
			category, _ := session.Classify(err)
			if category != tc.category || session.Alive() != (tc.category == contract.None) {
				t.Fatalf("Connect = %v (%s), Alive = %v, want %s", err, category, session.Alive(), tc.category)
			}
		})
	}
}

func TestCanonicalValues(t *testing.T) {
	value := encodeValue([]any{
		nil, "text", "a\x00b", int64(42), true, 1.25, math.Inf(-1),
		new(big.Int).Lsh(big.NewInt(1), 64), redisServerError("ERR custom"),
	})
	got, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"items":[{"kind":"null"},{"kind":"text","val":"text"},{"kind":"bytes_b64","val":"YQBi"},{"kind":"int","val":42},{"kind":"bool","val":true},{"kind":"double","val":"1.25"},{"kind":"double","val":"-inf"},{"kind":"bignum","val":"18446744073709551616"},{"kind":"error","val":"ERR custom"}],"kind":"array"}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	hello := encodeHello(map[any]any{"proto": int64(3), "server": "redis", "version": "7.2.0"})
	wantHello := array([]contract.Value{
		contract.Text("server"), contract.Text("redis"), contract.Text("version"), contract.Text("7.2.0"), contract.Text("proto"), contract.Scalar("int", int64(3)),
	})
	if !reflect.DeepEqual(hello, wantHello) {
		t.Fatalf("HELLO = %v, want %v", hello, wantHello)
	}
}

type redisServerError string

func (e redisServerError) Error() string { return string(e) }
func (redisServerError) RedisError()     {}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{redis.Nil, "none"},
		{redis.ErrClosed, "closed"},
		{redisServerError("WRONGPASS invalid credentials"), "auth_failed"},
		{redisServerError("NOAUTH Authentication required"), "auth_failed"},
		{redisServerError("WRONGTYPE wrong type"), "server_rejected"},
		{errors.New("redis: invalid reply"), "protocol_violation"},
		{errors.New("redis: frame too large"), "frame_too_large"},
	} {
		if category, code := New(contract.Target{}).Classify(tc.err); category != tc.want || code != "" {
			t.Errorf("Classify(%v) = %q, %q, want %q and empty code", tc.err, category, code, tc.want)
		}
	}
}

func TestSubscriptionPushKeepsCommandReplyAligned(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr)
	s := New(contract.Target{Host: addr.IP.String(), Port: addr.Port, ProtocolVersion: 3, TimeoutMS: 1000})
	defer s.Close(t.Context())
	if err := s.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		for _, exchange := range [][2]string{
			{"*2\r\n$5\r\nhello\r\n$1\r\n3\r\n", "%1\r\n+proto\r\n:3\r\n"},
			{"*2\r\n$9\r\nSUBSCRIBE\r\n$4\r\nnews\r\n", ">3\r\n+subscribe\r\n+news\r\n:1\r\n"},
			{"*1\r\n$4\r\nPING\r\n", ">3\r\n+message\r\n+news\r\n+hello\r\n>2\r\n+invalidate\r\n*1\r\n+key\r\n+PONG\r\n"},
			{"*2\r\n$4\r\nPING\r\n$4\r\nsync\r\n", "+sync\r\n"},
		} {
			command, reply := exchange[0], exchange[1]
			data := make([]byte, len(command))
			if _, err := io.ReadFull(conn, data); err != nil {
				served <- err
				return
			}
			if string(data) != command {
				served <- fmt.Errorf("got command %q, want %q", data, command)
				return
			}
			if _, err := io.WriteString(conn, reply); err != nil {
				served <- err
				return
			}
		}
		served <- nil
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, _, err := s.Execute(ctx, contract.Step{Op: "redis.subscribe", Channel: "news"})
	want := array([]contract.Value{contract.Text("subscribe"), contract.Text("news"), contract.Scalar("int", int64(1))})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("subscribe = %v, %v", got, err)
	}
	_, pushes, err := s.Execute(ctx, contract.Step{Op: "redis.take_pushes"})
	wantPushes := []contract.Value{
		array([]contract.Value{contract.Text("message"), contract.Text("news"), contract.Text("hello")}),
		array([]contract.Value{contract.Text("invalidate"), array([]contract.Value{contract.Text("key")})}),
	}
	if err != nil || !reflect.DeepEqual(pushes, wantPushes) {
		t.Fatalf("pushes = %v, %v", pushes, err)
	}
	token := "sync"
	got, _, err = s.Execute(ctx, contract.Step{Op: "redis.sentinel", Token: &token})
	if err != nil || !reflect.DeepEqual(got, contract.Text("sync")) || !s.Alive() {
		t.Fatalf("sentinel = %v, %v (alive: %v)", got, err, s.Alive())
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
