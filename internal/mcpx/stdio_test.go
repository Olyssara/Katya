package mcpx

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

// pipeServer answers JSON-RPC requests read from in and written to out.
func pipeServer(t *testing.T, in io.Reader, out io.Writer, respond func(req map[string]any) string) chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(in)
		for scanner.Scan() {
			var req map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				return
			}
			if reply := respond(req); reply != "" {
				if _, err := fmt.Fprintln(out, reply); err != nil {
					return
				}
			}
		}
	}()
	return done
}

func TestStdioTransportRequestAndNotify(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	transport := newStream(inW, outR)

	serverDone := pipeServer(t, inR, outW, func(req map[string]any) string {
		if req["id"] == nil {
			return "" // notification: no response
		}
		id, _ := json.Marshal(req["id"])
		// An unrelated notification first: the client must skip it.
		return fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"method\":\"log\"}\n{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"ok\":true}}", id)
	})

	raw, err := transport.Request(context.Background(), "initialize", map[string]any{})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Fatalf("result = %q", raw)
	}
	if err := transport.Notify(context.Background(), "notifications/initialized", nil); err != nil {
		t.Fatalf("notify: %v", err)
	}
	if err := transport.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	<-serverDone
}

func TestStdioTransportErrorResponse(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	transport := newStream(inW, outR)
	serverDone := pipeServer(t, inR, outW, func(req map[string]any) string {
		id, _ := json.Marshal(req["id"])
		return fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"method not found\"}}", id)
	})
	_, err := transport.Request(context.Background(), "tools/nope", nil)
	if err == nil || !strings.Contains(err.Error(), "method not found") {
		t.Fatalf("err = %v, want the server message", err)
	}
	_ = transport.Close()
	<-serverDone
}

func TestStdioTransportReadFailure(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	transport := newStream(inW, outR)
	go func() {
		_, _ = io.Copy(io.Discard, inR)
	}()
	// The server writes nothing and closes the output.
	_ = outW.Close()
	if _, err := transport.Request(context.Background(), "initialize", nil); err == nil {
		t.Fatal("expected a read error")
	}
	_ = transport.Close()
}
