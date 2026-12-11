package mcpx

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"sync"
)

// StdioTransport speaks newline-delimited JSON-RPC to a local process. In
// production the process runs as a dedicated unprivileged user with an
// allowlisted environment and no access to the vault.
type StdioTransport struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	mu   sync.Mutex
	next int64
}

// NewStdio starts command and connects to its stdin/stdout.
func NewStdio(ctx context.Context, command string, args, env []string) (*StdioTransport, error) {
	if command == "" {
		return nil, fmt.Errorf("mcpx: empty command")
	}
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcpx: stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcpx: stdout: %w", err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcpx: start %s: %w", command, err)
	}
	t := newStream(stdin, stdout)
	t.cmd = cmd
	return t, nil
}

// newStream builds a transport over arbitrary streams (test seam).
func newStream(in io.WriteCloser, out io.Reader) *StdioTransport {
	return &StdioTransport{in: in, out: bufio.NewReader(out)}
}

// Request implements Transport.
func (t *StdioTransport) Request(_ context.Context, method string, params any) (json.RawMessage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next++
	id := t.next
	req := rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}
	line, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("mcpx: encode %s: %w", method, err)
	}
	if _, err := t.in.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("mcpx: write %s: %w", method, err)
	}
	wantID := strconv.FormatInt(id, 10)
	for {
		raw, err := t.out.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("mcpx: read %s response: %w", method, err)
		}
		if len(raw) > maxMessageBytes {
			return nil, fmt.Errorf("mcpx: %s response exceeds %d bytes", method, maxMessageBytes)
		}
		var resp rpcResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("mcpx: decode %s response: %w", method, err)
		}
		if string(resp.ID) != wantID {
			continue // notification or unrelated response
		}
		return resp.check(method)
	}
}

// Notify implements Transport.
func (t *StdioTransport) Notify(_ context.Context, method string, params any) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	line, err := json.Marshal(rpcNotification{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("mcpx: encode %s: %w", method, err)
	}
	if _, err := t.in.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("mcpx: write %s: %w", method, err)
	}
	return nil
}

// Close closes stdin and reaps the process.
func (t *StdioTransport) Close() error {
	if t.in != nil {
		if err := t.in.Close(); err != nil {
			return fmt.Errorf("mcpx: close stdin: %w", err)
		}
	}
	if t.cmd != nil {
		if err := t.cmd.Wait(); err != nil {
			return fmt.Errorf("mcpx: process: %w", err)
		}
	}
	return nil
}
