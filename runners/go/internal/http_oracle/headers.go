package http_oracle

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

// net/http groups response headers into a map. Capture the final header block
// on the already-open HTTP/1 socket to retain order across different names.
type headerCapture struct {
	net.Conn
	mu      sync.Mutex
	active  bool
	pending []byte
	final   string
}

func (c *headerCapture) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active, c.pending, c.final = true, nil, ""
}

func (c *headerCapture) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active, c.pending, c.final = false, nil, ""
}

func (c *headerCapture) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active || n == 0 {
		return n, err
	}
	c.pending = append(c.pending, p[:n]...)
	for {
		end := bytes.Index(c.pending, []byte("\r\n\r\n"))
		if end < 0 {
			break
		}
		block := c.pending[:end]
		status, _, _ := bytes.Cut(block, []byte("\r\n"))
		fields := bytes.Fields(status)
		if len(fields) < 2 {
			c.active = false
			break
		}
		code, _ := strconv.Atoi(string(fields[1]))
		if code < 100 || code >= 200 || code == 101 {
			c.final, c.active = string(block), false
			break
		}
		c.pending = c.pending[end+4:]
	}
	if !c.active || len(c.pending) > 10<<20 {
		c.active, c.pending = false, nil
	}
	return n, err
}

func (c *headerCapture) headers(wanted []string) []contract.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := make(map[string]bool, len(wanted))
	for _, name := range wanted {
		names[strings.ToLower(name)] = true
	}
	headers := make([]contract.Header, 0)
	_, fields, _ := strings.Cut(c.final, "\r\n")
	lastWanted := false
	for field := range strings.SplitSeq(fields, "\r\n") {
		if strings.HasPrefix(field, " ") || strings.HasPrefix(field, "\t") {
			if lastWanted {
				headers[len(headers)-1].Value += " " + strings.TrimSpace(field)
			}
			continue
		}
		name, value, ok := strings.Cut(field, ":")
		name = strings.ToLower(name)
		lastWanted = ok && names[name]
		if lastWanted {
			headers = append(headers, contract.Header{Name: name, Value: strings.Trim(value, " \t")})
		}
	}
	return headers
}
