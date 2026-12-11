package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"golang.org/x/crypto/ssh"
)

// startTestServer runs a minimal SSH server. handler receives the command
// string and writes the output; it returns the exit status.
func startTestServer(t *testing.T, handler func(cmd string, ch ssh.Channel) int) (addr string, hostKey ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "test" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	srvCfg.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveConn(conn, srvCfg, handler)
		}
	}()
	return listener.Addr().String(), signer.PublicKey()
}

func serveConn(conn net.Conn, cfg *ssh.ServerConfig, handler func(string, ssh.Channel) int) {
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range requests {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, nil)
				code := handler(payload.Command, ch)
				status := struct{ Status uint32 }{uint32(code)}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&status))
				return
			}
		}()
	}
}

func dialTest(t *testing.T, addr string, pin string, confirm func(string) bool, mode PQMode) *Client {
	t.Helper()
	client, err := Dial(context.Background(), Config{
		Addr:           addr,
		User:           "test",
		Password:       []byte("secret"),
		HostKeyPin:     pin,
		ConfirmHostKey: confirm,
		RequirePQ:      mode,
		DialTimeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestDialAndRun(t *testing.T) {
	addr, hostKey := startTestServer(t, func(cmd string, ch ssh.Channel) int {
		_, _ = fmt.Fprintf(ch, "ran: %s", cmd)
		_, _ = fmt.Fprintf(ch.Stderr(), "warn")
		return 0
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQRequired)
	out, err := client.Run(context.Background(), []string{"echo", "hello world"}, Limits{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit = %d", out.ExitCode)
	}
	if string(out.Stdout) != `ran: 'echo' 'hello world'` {
		t.Fatalf("stdout = %q", out.Stdout)
	}
	if string(out.Stderr) != "warn" {
		t.Fatalf("stderr = %q", out.Stderr)
	}
}

func TestDialHostKeyPinning(t *testing.T) {
	addr, hostKey := startTestServer(t, func(string, ssh.Channel) int { return 0 })
	fingerprint := ssh.FingerprintSHA256(hostKey)

	t.Run("wrong pin is a hard failure", func(t *testing.T) {
		_, err := Dial(context.Background(), Config{
			Addr: addr, User: "test", Password: []byte("secret"),
			HostKeyPin: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		})
		if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
			t.Fatalf("err = %v, want host key mismatch", err)
		}
	})
	t.Run("first connect needs confirmation", func(t *testing.T) {
		_, err := Dial(context.Background(), Config{
			Addr: addr, User: "test", Password: []byte("secret"),
		})
		if err == nil || !strings.Contains(err.Error(), "was not confirmed") {
			t.Fatalf("err = %v, want unconfirmed host key", err)
		}
	})
	t.Run("confirmed first connect succeeds", func(t *testing.T) {
		var seen string
		client, err := Dial(context.Background(), Config{
			Addr: addr, User: "test", Password: []byte("secret"),
			ConfirmHostKey: func(fp string) bool { seen = fp; return true },
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = client.Close() }()
		if seen != fingerprint {
			t.Fatalf("confirm saw %q, want %q", seen, fingerprint)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		_, err := Dial(context.Background(), Config{
			Addr: addr, User: "test", Password: []byte("wrong"), HostKeyPin: fingerprint,
		})
		if err == nil {
			t.Fatal("expected authentication failure")
		}
	})
}

func TestRunExitCodeAndLimits(t *testing.T) {
	addr, hostKey := startTestServer(t, func(_ string, ch ssh.Channel) int {
		_, _ = ch.Write([]byte(strings.Repeat("x", 10000)))
		return 7
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQWarn)

	out, err := client.Run(context.Background(), []string{"true"}, Limits{MaxOutput: 128})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.ExitCode != 7 {
		t.Fatalf("exit = %d, want 7", out.ExitCode)
	}
	if len(out.Stdout) > 128+len("...[truncated]") {
		t.Fatalf("output not capped: %d bytes", len(out.Stdout))
	}
	if !strings.HasSuffix(string(out.Stdout), "...[truncated]") {
		t.Fatalf("missing truncation marker: %q", out.Stdout[len(out.Stdout)-20:])
	}
}

func TestRunInputStreamsOutput(t *testing.T) {
	addr, hostKey := startTestServer(t, func(_ string, ch ssh.Channel) int {
		_, _ = ch.Write([]byte("hello "))
		_, _ = ch.Write([]byte("world"))
		_, _ = ch.Stderr().Write([]byte("warn"))
		return 0
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQWarn)

	var stdout, stderr strings.Builder
	out, err := client.RunInputStream(context.Background(), []string{"echo"}, nil, Limits{},
		func(stream string, chunk []byte) {
			switch stream {
			case "stdout":
				stdout.Write(chunk)
			case "stderr":
				stderr.Write(chunk)
			}
		})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if stdout.String() != "hello world" || stderr.String() != "warn" {
		t.Fatalf("streamed stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
	if string(out.Stdout) != "hello world" || string(out.Stderr) != "warn" {
		t.Fatalf("final output = %q / %q", out.Stdout, out.Stderr)
	}
}

func TestRunStreamingRespectsCap(t *testing.T) {
	addr, hostKey := startTestServer(t, func(_ string, ch ssh.Channel) int {
		_, _ = ch.Write([]byte(strings.Repeat("x", 1000)))
		return 0
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQWarn)
	streamed := 0
	if _, err := client.RunInputStream(context.Background(), []string{"echo"}, nil, Limits{MaxOutput: 100},
		func(_ string, chunk []byte) { streamed += len(chunk) }); err != nil {
		t.Fatalf("run: %v", err)
	}
	if streamed > 100 {
		t.Fatalf("streamed %d bytes, want at most the 100-byte cap", streamed)
	}
}

func TestRunTimeout(t *testing.T) {
	addr, hostKey := startTestServer(t, func(_ string, ch ssh.Channel) int {
		time.Sleep(5 * time.Second)
		return 0
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQOff)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.Run(ctx, []string{"sleep", "5"}, Limits{Timeout: time.Second})
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %v", elapsed)
	}
}

func TestRunRejectsEmptyArgv(t *testing.T) {
	addr, hostKey := startTestServer(t, func(string, ssh.Channel) int { return 0 })
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQWarn)
	if _, err := client.Run(context.Background(), nil, Limits{}); err == nil {
		t.Fatal("expected empty argv to be refused")
	}
}

func TestActionArgv(t *testing.T) {
	tests := []struct {
		name    string
		action  policy.Action
		want    []string
		wantErr bool
	}{
		{"explicit argv wins", policy.Action{Tool: "ssh_exec", Argv: []string{"/usr/bin/df", "-h"}},
			[]string{"/usr/bin/df", "-h"}, false},
		{"restart", policy.Action{Tool: "restart_unit", Unit: "nginx.service"},
			[]string{"/usr/bin/systemctl", "restart", "nginx.service"}, false},
		{"reload", policy.Action{Tool: "reload_unit", Unit: "nginx.service"},
			[]string{"/usr/bin/systemctl", "reload", "nginx.service"}, false},
		{"unit status", policy.Action{Tool: "unit_status", Unit: "nginx.service"},
			[]string{"/usr/bin/systemctl", "status", "nginx.service"}, false},
		{"read file", policy.Action{Tool: "read_file", Path: "/etc/nginx/nginx.conf"},
			[]string{"/usr/bin/cat", "/etc/nginx/nginx.conf"}, false},
		{"read file without path", policy.Action{Tool: "read_file"}, nil, true},
		{"unexecutable tool", policy.Action{Tool: "submit_plan"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ActionArgv(tt.action)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ActionArgv error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.want != nil && strings.Join(got, " ") != strings.Join(tt.want, " ") {
				t.Fatalf("ActionArgv = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRunAction(t *testing.T) {
	addr, hostKey := startTestServer(t, func(cmd string, ch ssh.Channel) int {
		_, _ = fmt.Fprintf(ch, "cmd=%s", cmd)
		return 0
	})
	client := dialTest(t, addr, ssh.FingerprintSHA256(hostKey), nil, PQWarn)
	out, err := client.RunAction(context.Background(),
		policy.Action{Tool: "restart_unit", Unit: "nginx.service"}, Limits{})
	if err != nil {
		t.Fatalf("run action: %v", err)
	}
	if !strings.Contains(string(out.Stdout), "systemctl") || !strings.Contains(string(out.Stdout), "nginx.service") {
		t.Fatalf("stdout = %q", out.Stdout)
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		argv []string
		want string
	}{
		{[]string{"rm", "-rf", "/"}, `'rm' '-rf' '/'`},
		{[]string{"echo", "a b"}, `'echo' 'a b'`},
		{[]string{"echo", "a'; rm -rf /; 'b"}, `'echo' 'a'\''; rm -rf /; '\''b'`},
		{[]string{"echo", "$(whoami)"}, `'echo' '$(whoami)'`},
	}
	for _, tt := range tests {
		if got := ShellQuote(tt.argv); got != tt.want {
			t.Fatalf("ShellQuote(%q) = %q, want %q", tt.argv, got, tt.want)
		}
	}
}
