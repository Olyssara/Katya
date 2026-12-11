// Package sshx owns SSH connections to targets: host-key pinning, PQ key
// exchange preference, keepalive and bounded command execution.
// See docs/ssh-access.md.
package sshx

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"golang.org/x/crypto/ssh"
)

const (
	defaultDialTimeout = 10 * time.Second
	defaultCmdTimeout  = 30 * time.Second
	defaultMaxOutput   = 64 << 10
	keepaliveInterval  = 15 * time.Second
)

// PQMode is the ssh.require_pq policy value.
type PQMode string

const (
	// PQRequired refuses any classical key exchange.
	PQRequired PQMode = "true"
	// PQWarn prefers PQ but allows classical X25519.
	PQWarn PQMode = "warn"
	// PQOff leaves the preference order but allows classical.
	PQOff PQMode = "false"
)

// Config describes one target connection.
type Config struct {
	Addr           string
	User           string
	Password       []byte
	Signer         ssh.Signer
	HostKeyPin     string // ssh.FingerprintSHA256 output; empty = TOFU
	ConfirmHostKey func(fingerprint string) bool
	RequirePQ      PQMode
	DialTimeout    time.Duration
}

// Client is one live SSH connection.
type Client struct {
	conn  *ssh.Client
	addr  string
	done  chan struct{}
	once  sync.Once
}

// Limits bound one command.
type Limits struct {
	Timeout   time.Duration
	MaxOutput int64
}

// Output is the command result. A non-zero ExitCode is not an error.
type Output struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Dial connects, pins the host key and starts keepalives.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Addr == "" || cfg.User == "" {
		return nil, fmt.Errorf("sshx: address and user are required")
	}
	var auth []ssh.AuthMethod
	if cfg.Signer != nil {
		auth = append(auth, ssh.PublicKeys(cfg.Signer))
	}
	if len(cfg.Password) > 0 {
		auth = append(auth, ssh.Password(string(cfg.Password)))
	}
	if len(auth) == 0 {
		return nil, fmt.Errorf("sshx: no authentication method")
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}

	clientCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback(cfg),
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
		},
		Config: ssh.Config{
			KeyExchanges: kexAlgorithms(cfg.RequirePQ),
			Ciphers:      []string{ssh.CipherChaCha20Poly1305, ssh.CipherAES256GCM},
		},
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("sshx: dial %s: %w", cfg.Addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, cfg.Addr, clientCfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sshx: handshake with %s: %w", cfg.Addr, err)
	}
	c := &Client{conn: ssh.NewClient(sshConn, chans, reqs), addr: cfg.Addr, done: make(chan struct{})}
	go c.keepalive()
	return c, nil
}

func hostKeyCallback(cfg Config) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if cfg.HostKeyPin != "" {
			if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(cfg.HostKeyPin)) != 1 {
				return fmt.Errorf("sshx: host key mismatch: got %s", fingerprint)
			}
			return nil
		}
		if cfg.ConfirmHostKey == nil || !cfg.ConfirmHostKey(fingerprint) {
			return fmt.Errorf("sshx: host key %s was not confirmed", fingerprint)
		}
		return nil
	}
}

func kexAlgorithms(mode PQMode) []string {
	if mode == PQRequired {
		return []string{ssh.KeyExchangeMLKEM768X25519}
	}
	return []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}
}

func (c *Client) keepalive() {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			if _, _, err := c.conn.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}
}

// Run executes argv and returns bounded output. The SSH wire protocol carries
// a command string, so argv is quoted here, never by callers.
func (c *Client) Run(ctx context.Context, argv []string, limits Limits) (Output, error) {
	return c.RunInput(ctx, argv, nil, limits)
}

// StreamFunc receives command output as it arrives ("stdout" or "stderr").
type StreamFunc func(stream string, chunk []byte)

// RunInput is Run with stdin attached (used to write file content).
func (c *Client) RunInput(ctx context.Context, argv []string, stdin io.Reader, limits Limits) (Output, error) {
	return c.RunInputStream(ctx, argv, stdin, limits, nil)
}

// RunInputStream is RunInput with live output. Chunks are capped like the
// final output.
func (c *Client) RunInputStream(ctx context.Context, argv []string, stdin io.Reader, limits Limits, stream StreamFunc) (Output, error) {
	if len(argv) == 0 {
		return Output{}, fmt.Errorf("sshx: empty argv")
	}
	timeout := limits.Timeout
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	maxOutput := limits.MaxOutput
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutput
	}

	session, err := c.conn.NewSession()
	if err != nil {
		return Output{}, fmt.Errorf("sshx: new session: %w", err)
	}
	defer func() { _ = session.Close() }()

	stdout := &cappedBuffer{max: maxOutput, stream: stream, name: "stdout"}
	stderr := &cappedBuffer{max: maxOutput, stream: stream, name: "stderr"}
	session.Stdout = stdout
	session.Stderr = stderr
	session.Stdin = stdin
	if err := session.Start(ShellQuote(argv)); err != nil {
		return Output{}, fmt.Errorf("sshx: start %q: %w", argv[0], err)
	}

	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return Output{}, fmt.Errorf("sshx: command cancelled: %w", ctx.Err())
	case err := <-done:
		out := Output{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
		if err == nil {
			return out, nil
		}
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			out.ExitCode = exitErr.ExitStatus()
			return out, nil
		}
		return out, fmt.Errorf("sshx: wait: %w", err)
	}
}

// ActionArgv maps a policy action to the argv executed on the target.
// Explicit argv always wins; tool-only actions get their canonical command.
func ActionArgv(a policy.Action) ([]string, error) {
	if len(a.Argv) > 0 {
		return a.Argv, nil
	}
	switch a.Tool {
	case "restart_unit":
		return []string{"/usr/bin/systemctl", "restart", a.Unit}, nil
	case "reload_unit":
		return []string{"/usr/bin/systemctl", "reload", a.Unit}, nil
	case "unit_status":
		return []string{"/usr/bin/systemctl", "status", a.Unit}, nil
	case "read_file":
		if a.Path == "" {
			return nil, fmt.Errorf("sshx: read_file needs a path")
		}
		return []string{"/usr/bin/cat", a.Path}, nil
	case "write_file_with_backup":
		if a.Path == "" || len(a.Content) == 0 {
			return nil, fmt.Errorf("sshx: write_file_with_backup needs a path and content")
		}
		return []string{"/usr/bin/tee", "--", a.Path}, nil
	default:
		return nil, fmt.Errorf("sshx: tool %q cannot be executed over SSH", a.Tool)
	}
}

// RunAction executes a policy action with bounded output. File writes send
// their content on stdin.
func (c *Client) RunAction(ctx context.Context, a policy.Action, limits Limits) (Output, error) {
	return c.RunActionStream(ctx, a, limits, nil)
}

// RunActionStream is RunAction with live output.
func (c *Client) RunActionStream(ctx context.Context, a policy.Action, limits Limits, stream StreamFunc) (Output, error) {
	argv, err := ActionArgv(a)
	if err != nil {
		return Output{}, err
	}
	var stdin io.Reader
	if len(a.Content) > 0 {
		stdin = bytes.NewReader(a.Content)
	}
	return c.RunInputStream(ctx, argv, stdin, limits, stream)
}

// Close stops keepalives and the connection. It is safe to call twice.
func (c *Client) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.conn.Close()
}

// ShellQuote quotes argv for a POSIX shell, keeping every element a single
// token regardless of spaces, quotes or metacharacters.
func ShellQuote(argv []string) string {
	quoted := make([]string, len(argv))
	for i, arg := range argv {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
	stream    StreamFunc
	name      string
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := c.max - int64(c.buf.Len())
	if remaining <= 0 {
		c.truncated = true
		return n, nil
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
		c.truncated = true
	}
	c.buf.Write(p)
	if c.stream != nil && len(p) > 0 {
		c.stream(c.name, p)
	}
	return n, nil
}

func (c *cappedBuffer) Bytes() []byte {
	if !c.truncated {
		return c.buf.Bytes()
	}
	return append(c.buf.Bytes(), []byte("...[truncated]")...)
}
