package pqcrypto

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

type pairResult struct {
	clientErr     error
	serverErr     error
	clientBinding []byte
	serverBinding []byte
	clientCurve   tls.CurveID
}

// serverPin is the server identity the client pins; clientPin is the client
// identity the server pins.
func runPair(
	serverID, clientID *Identity,
	serverPin, clientPin PublicIdentity,
	serverRole, clientRole Role,
	serverOpts, clientOpts TLSOptions,
	mutateClient func(*tls.Config),
) pairResult {
	serverCfg, err := TLSConfig(serverRole, serverID, clientPin, serverOpts)
	if err != nil {
		return pairResult{clientErr: err}
	}
	clientCfg, err := TLSConfig(clientRole, clientID, serverPin, clientOpts)
	if err != nil {
		return pairResult{clientErr: err}
	}
	if mutateClient != nil {
		mutateClient(clientCfg)
	}

	serverSide, clientSide := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverSide.SetDeadline(deadline)
	_ = clientSide.SetDeadline(deadline)
	serverTLS := tls.Server(serverSide, serverCfg)
	clientTLS := tls.Client(clientSide, clientCfg)

	type serverOutcome struct {
		err     error
		binding []byte
	}
	done := make(chan serverOutcome, 1)
	go func() {
		if err := serverTLS.Handshake(); err != nil {
			done <- serverOutcome{err: err}
			return
		}
		b, err := ExportBinding(serverTLS)
		if err != nil {
			done <- serverOutcome{err: err}
			return
		}
		err = Authenticate(serverTLS, serverID, serverRole, clientPin, serverOpts)
		done <- serverOutcome{err: err, binding: b}
	}()

	result := pairResult{}
	if err := clientTLS.Handshake(); err != nil {
		result.clientErr = err
	} else {
		result.clientCurve = clientTLS.ConnectionState().CurveID
		result.clientBinding, result.clientErr = ExportBinding(clientTLS)
		if result.clientErr == nil {
			result.clientErr = Authenticate(clientTLS, clientID, clientRole, serverPin, clientOpts)
		}
	}
	if result.clientErr != nil {
		_ = clientTLS.Close() // unblock the peer when the client aborts
	}
	outcome := <-done
	result.serverErr = outcome.err
	result.serverBinding = outcome.binding
	return result
}

func testIdentities(t *testing.T) (*Identity, *Identity) {
	t.Helper()
	server, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	client, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func TestTLSChannelBindingHappyPath(t *testing.T) {
	serverID, clientID := testIdentities(t)
	r := runPair(serverID, clientID, serverID.Public(), clientID.Public(),
		RoleController, RoleNode, TLSOptions{}, TLSOptions{}, nil)
	if r.clientErr != nil {
		t.Fatalf("client: %v", r.clientErr)
	}
	if r.serverErr != nil {
		t.Fatalf("server: %v", r.serverErr)
	}
	if r.clientCurve != tls.X25519MLKEM768 {
		t.Fatalf("curve = %d, want X25519MLKEM768", r.clientCurve)
	}
	if string(r.clientBinding) != string(r.serverBinding) {
		t.Fatal("both peers must derive the same channel binding value")
	}
}

func TestTLSChannelBindingRejections(t *testing.T) {
	serverID, clientID := testIdentities(t)
	otherID, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("client pins wrong identity", func(t *testing.T) {
		r := runPair(serverID, clientID, otherID.Public(), clientID.Public(),
			RoleController, RoleNode, TLSOptions{}, TLSOptions{}, nil)
		if r.clientErr == nil && r.serverErr == nil {
			t.Fatal("expected pinned identity mismatch to fail")
		}
	})
	t.Run("server pins wrong identity", func(t *testing.T) {
		r := runPair(serverID, clientID, serverID.Public(), otherID.Public(),
			RoleController, RoleNode, TLSOptions{}, TLSOptions{}, nil)
		if r.clientErr == nil && r.serverErr == nil {
			t.Fatal("expected pinned identity mismatch to fail")
		}
	})
	t.Run("same role on both sides", func(t *testing.T) {
		r := runPair(serverID, clientID, serverID.Public(), clientID.Public(),
			RoleController, RoleController, TLSOptions{}, TLSOptions{}, nil)
		if r.clientErr == nil && r.serverErr == nil {
			t.Fatal("expected identical roles to be refused")
		}
	})
	t.Run("classical curve without compat", func(t *testing.T) {
		r := runPair(serverID, clientID, serverID.Public(), clientID.Public(),
			RoleController, RoleNode, TLSOptions{}, TLSOptions{Compat: true},
			func(cfg *tls.Config) { cfg.CurvePreferences = []tls.CurveID{tls.X25519} })
		if r.serverErr == nil {
			t.Fatal("expected classical curve to be refused without compat")
		}
	})
}
