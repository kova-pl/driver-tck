package http_oracle

import (
	"bufio"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
)

func readSSE(resp *http.Response, limit int) (contract.Value, []contract.Value, error) {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || mediaType != "text/event-stream" {
		return nil, nil, contract.Failure(contract.ProtocolViolation, "expected a 200 text/event-stream response")
	}
	events, err := parseSSE(resp.Body, limit)
	return contract.SSEEvents(events), nil, err
}

func parseSSE(body io.Reader, limit int) ([]contract.SSEEvent, error) {
	reader := bufio.NewReader(body)
	var events []contract.SSEEvent
	event := contract.SSEEvent{Retry: -1}
	var data, line strings.Builder
	first, skipLF := true, false
	for limit <= 0 || len(events) < limit {
		b, err := reader.ReadByte()
		if errors.Is(err, io.EOF) {
			break // An event without a terminating blank line is incomplete.
		}
		if err != nil {
			return events, err
		}
		if skipLF {
			skipLF = false
			if b == '\n' {
				continue
			}
		}
		if b != '\n' && b != '\r' {
			line.WriteByte(b)
			continue
		}
		skipLF = b == '\r'
		fieldLine := strings.ToValidUTF8(line.String(), "\uFFFD")
		line.Reset()
		if first {
			fieldLine = strings.TrimPrefix(fieldLine, "\uFEFF")
			first = false
		}
		if fieldLine == "" {
			if data.Len() > 0 {
				event.Data = strings.TrimSuffix(data.String(), "\n")
				if event.Event == "" {
					event.Event = "message"
				}
				events = append(events, event)
			}
			data.Reset()
			event = contract.SSEEvent{ID: event.ID, Retry: -1}
			continue
		}
		field, value, _ := strings.Cut(fieldLine, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event.Event = value
		case "id":
			if !strings.ContainsRune(value, 0) {
				event.ID = value
			}
		case "data":
			data.WriteString(value)
			data.WriteByte('\n')
		case "retry":
			if value != "" && strings.Trim(value, "0123456789") == "" {
				if retry, err := strconv.ParseInt(value, 10, 64); err == nil {
					event.Retry = retry
				}
			}
		}
	}
	return events, nil
}
