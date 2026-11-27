package redis_oracle

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"reflect"
	"testing"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/redis/go-redis/v9"
)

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
