package node

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/proto"
)

func writeTestFiles(t *testing.T, nodeID, controllerID *pqcrypto.Identity) (string, string) {
	t.Helper()
	dir := t.TempDir()
	idFile := filepath.Join(dir, "node.id")
	pinFile := filepath.Join(dir, "controller.pin")
	if err := os.WriteFile(idFile, nodeID.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinFile, controllerID.Public().Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return idFile, pinFile
}

func TestNodeReconnectsAfterDrop(t *testing.T) {
	controllerID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idFile, pinFile := writeTestFiles(t, nodeID, controllerID)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	accepts := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepts <- struct{}{}
			_ = conn.Close() // drop immediately: the node must retry
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Controller:        listener.Addr().String(),
			IdentityFile:      idFile,
			ControllerPinFile: pinFile,
			HeartbeatInterval: 20 * time.Millisecond,
		})
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-accepts:
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("node did not reconnect after the connection dropped")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("node did not stop after cancellation")
	}
}

type fakeWatcher struct {
	failures []Failure
}

func (f *fakeWatcher) Watch(ctx context.Context, out chan<- Failure) error {
	for _, failure := range f.failures {
		select {
		case out <- failure:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	<-ctx.Done()
	return nil
}

func TestNodeConnectsAndReports(t *testing.T) {
	controllerID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idFile, pinFile := writeTestFiles(t, nodeID, controllerID)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := pqcrypto.TLSOptions{}
	serverCfg, err := pqcrypto.TLSConfig(pqcrypto.RoleController, controllerID, nodeID.Public(), opts)
	if err != nil {
		t.Fatal(err)
	}
	frames := make(chan proto.Message, 8)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		tlsConn := tls.Server(conn, serverCfg)
		if err := tlsConn.Handshake(); err != nil {
			serverErr <- err
			return
		}
		if err := pqcrypto.Authenticate(tlsConn, controllerID, pqcrypto.RoleController, nodeID.Public(), opts); err != nil {
			serverErr <- err
			return
		}
		for {
			var length uint32
			if err := binary.Read(tlsConn, binary.BigEndian, &length); err != nil {
				serverErr <- err
				return
			}
			if length > proto.MaxMessageSize {
				serverErr <- io.ErrUnexpectedEOF
				return
			}
			buf := make([]byte, length)
			if _, err := io.ReadFull(tlsConn, buf); err != nil {
				serverErr <- err
				return
			}
			msg, err := proto.Parse(buf)
			if err != nil {
				serverErr <- err
				return
			}
			frames <- msg
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Controller:        listener.Addr().String(),
			IdentityFile:      idFile,
			ControllerPinFile: pinFile,
			HeartbeatInterval: 20 * time.Millisecond,
			Watcher: &fakeWatcher{failures: []Failure{{
				Unit: "nginx.service", Kind: "failed", Signature: "exit 1",
				Severity: "high", Summary: "crashed", LogExcerpt: "password=hunter2",
				At: time.Now(),
			}}},
		})
	}()

	var sawHello, sawHeartbeat, sawIncident bool
	deadline := time.After(5 * time.Second)
	for !sawHello || !sawHeartbeat || !sawIncident {
		select {
		case msg := <-frames:
			switch msg.Type {
			case "hello":
				sawHello = true
			case "heartbeat":
				sawHeartbeat = true
			case "incident":
				var inc proto.Incident
				if err := msg.DecodeBody(&inc); err != nil {
					cancel()
					t.Fatalf("decode incident: %v", err)
				}
				if inc.Unit != "nginx.service" || len(inc.Fingerprint) != 64 {
					cancel()
					t.Fatalf("incident = %+v", inc)
				}
				if strings.Contains(inc.LogExcerpt, "hunter2") {
					cancel()
					t.Fatalf("node sent an unredacted secret: %q", inc.LogExcerpt)
				}
				sawIncident = true
			}
		case err := <-serverErr:
			cancel()
			t.Fatalf("fake controller: %v", err)
		case <-deadline:
			cancel()
			t.Fatal("node did not send hello, heartbeat and incident")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("node run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("node did not stop after context cancellation")
	}
}
