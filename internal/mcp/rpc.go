package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const maxFrame = 4 << 20

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("JSON-RPC %d: %s", e.Code, e.Message) }

type response struct {
	ID     json.RawMessage
	Method string
	Result json.RawMessage
	Error  *rpcError
	framed bool
	err    error
}

type client struct {
	ctx     context.Context
	in      io.Writer
	replies chan response
	framed  bool
	id      int
}

// readFrame accepts newline-delimited MCP and legacy Content-Length headers.
// Limit both forms before allocating a server-controlled amount of memory.
func readFrame(r *bufio.Reader) ([]byte, bool, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(part)+len(line) > maxFrame {
			return nil, false, errors.New("oversized MCP line")
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && !(err == io.EOF && len(line) > 0) {
			return nil, false, err
		}
		break
	}
	key, value, _ := bytes.Cut(line, []byte(":"))
	if !bytes.EqualFold(key, []byte("Content-Length")) {
		return bytes.TrimSpace(line), false, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(value)))
	if err != nil || n < 1 || n > maxFrame {
		return nil, true, errors.New("invalid MCP Content-Length")
	}
	for limit := 8192; limit > 0; {
		hdr, err := r.ReadSlice('\n')
		if err != nil {
			return nil, true, err
		}
		limit -= len(hdr)
		if len(bytes.TrimSpace(hdr)) == 0 {
			data := make([]byte, n)
			_, err = io.ReadFull(r, data)
			return data, true, err
		}
	}
	return nil, true, errors.New("oversized MCP headers")
}

func (c *client) readLoop(out io.Reader) {
	r := bufio.NewReader(out)
	for {
		data, framed, err := readFrame(r)
		var reply response
		if err == nil {
			if len(data) == 0 {
				continue
			}
			err = json.Unmarshal(data, &reply)
		}
		reply.framed, reply.err = framed, err
		select {
		case c.replies <- reply:
		case <-c.ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *client) write(msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if c.framed {
		if _, err = fmt.Fprintf(c.in, "Content-Length: %d\r\n\r\n", len(data)); err != nil {
			return err
		}
	} else {
		data = append(data, '\n')
	}
	_, err = c.in.Write(data)
	return err
}

func (c *client) call(method string, params any) (json.RawMessage, error) {
	c.id++
	if err := c.write(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	// Some servers silently drop optional methods instead of returning -32601.
	phase := 5 * time.Second
	if method == "resources/list" || method == "prompts/list" {
		phase = 500 * time.Millisecond
	}
	timer := time.NewTimer(phase)
	defer timer.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return nil, c.ctx.Err()
		case <-timer.C:
			return nil, context.DeadlineExceeded
		case reply := <-c.replies:
			if reply.err != nil {
				return nil, reply.err
			}
			c.framed = reply.framed
			if reply.Method != "" {
				if len(reply.ID) == 0 { // server notification
					continue
				}
				msg := map[string]any{"jsonrpc": "2.0", "id": reply.ID}
				if reply.Method == "ping" {
					msg["result"] = struct{}{}
				} else {
					msg["error"] = rpcError{Code: -32601, Message: "Method not found"}
				}
				if err := c.write(msg); err != nil {
					return nil, err
				}
				continue
			}
			if strings.Trim(string(reply.ID), `"`) != strconv.Itoa(c.id) {
				continue
			}
			if reply.Error != nil {
				return nil, reply.Error
			}
			if len(reply.Result) == 0 {
				return nil, errors.New("MCP response missing result")
			}
			return reply.Result, nil
		}
	}
}
