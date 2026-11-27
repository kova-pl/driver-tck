package contract

import (
	"net"
	"testing"
	"time"
)

type blockingCloseConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
}

func (c *blockingCloseConn) Close() error {
	close(c.closing)
	<-c.release
	return nil
}

func TestTrackedConnWaitsForConcurrentClose(t *testing.T) {
	underlying := &blockingCloseConn{closing: make(chan struct{}), release: make(chan struct{})}
	conn := &trackedConn{Conn: underlying}
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { first <- conn.Close() }()
	<-underlying.closing
	go func() { second <- conn.Close() }()
	select {
	case <-second:
		t.Error("second Close returned before the underlying close finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(underlying.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if !t.Failed() {
		if err := <-second; err != nil {
			t.Fatal(err)
		}
	}
}
