package pqcrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	exportLabel = "KATYA-CHANNEL-BINDING-v1"
	authPrefix  = "KATYA-AUTH-v1"
	authContext = "katya/auth/v1"
	placeholderName = "katya.invalid"
	maxAuthMessage  = 8192
)

// Role identifies which side of the controller↔node channel is authenticating.
type Role string

const (
	RoleController Role = "controller"
	RoleNode       Role = "node"
)

// TLSOptions controls the transport profile. Compat allows the classical
// X25519 group for old nodes and MUST be flagged in the UI and audit log.
type TLSOptions struct {
	Compat bool
}

type authMessage struct {
	Role      Role   `json:"role"`
	Public    []byte `json:"public"`
	Signature []byte `json:"signature"`
}

// TLSConfig builds the transport config. Trust does not come from X.509: the
// self-signed certificate is a placeholder whose Ed25519 key must match the
// pinned identity, and Authenticate binds the session with a composite
// signature over the TLS exporter value.
func TLSConfig(role Role, id *Identity, pinned PublicIdentity, opts TLSOptions) (*tls.Config, error) {
	if id == nil || len(pinned.Ed25519) != ed25519.PublicKeySize || pinned.MLDSA == nil {
		return nil, fmt.Errorf("pqcrypto: TLS identity is incomplete")
	}
	curves := []tls.CurveID{tls.X25519MLKEM768}
	if opts.Compat {
		curves = append(curves, tls.X25519)
	}
	cert, err := placeholderCert(id)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: curves,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		},
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
		// Certificate verification is replaced by VerifyPeerCertificate below
		// plus the application-layer composite channel binding in Authenticate.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("pqcrypto: peer sent no certificate")
			}
			peerCert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("pqcrypto: parse peer certificate: %w", err)
			}
			pub, ok := peerCert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("pqcrypto: peer certificate key is not Ed25519")
			}
			if subtle.ConstantTimeCompare(pub, pinned.Ed25519) != 1 {
				return fmt.Errorf("pqcrypto: peer certificate does not match pinned identity")
			}
			return nil
		},
	}
	if role == RoleController || role == RoleNode {
		cfg.ServerName = placeholderName
	}
	return cfg, nil
}

func placeholderCert(id *Identity) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: placeholderName},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{placeholderName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.edPriv.Public(), id.edPriv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pqcrypto: create placeholder certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: id.edPriv}, nil
}

// ExportBinding derives the per-session binding value B from the TLS exporter.
// It is bound to the exact handshake transcript.
func ExportBinding(conn *tls.Conn) ([]byte, error) {
	state := conn.ConnectionState()
	if !state.HandshakeComplete {
		return nil, fmt.Errorf("pqcrypto: TLS handshake is not complete")
	}
	b, err := state.ExportKeyingMaterial(exportLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: TLS exporter: %w", err)
	}
	return b, nil
}

// Authenticate performs the application-layer composite handshake after TLS.
// Both peers send their signed role + exporter value and verify the other
// against the pinned composite identity.
func Authenticate(conn *tls.Conn, id *Identity, role Role, pinned PublicIdentity, opts TLSOptions) error {
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("pqcrypto: TLS 1.3 required, got %#04x", state.Version)
	}
	if !opts.Compat && state.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("pqcrypto: hybrid group required, got curve %d", state.CurveID)
	}
	if opts.Compat && state.CurveID != tls.X25519MLKEM768 && state.CurveID != tls.X25519 {
		return fmt.Errorf("pqcrypto: unsupported curve %d", state.CurveID)
	}
	b, err := ExportBinding(conn)
	if err != nil {
		return err
	}

	body := authBody(role, b)
	sig, err := id.SignDetached(authContext, []byte(body))
	if err != nil {
		return fmt.Errorf("pqcrypto: sign channel binding: %w", err)
	}
	out := authMessage{Role: role, Public: id.Public().Bytes(), Signature: sig}

	// The client writes first and the server reads first: net.Pipe and other
	// synchronous transports would deadlock if both peers wrote simultaneously.
	var peer authMessage
	if role == RoleController {
		peer, err = receiveAuth(conn)
		if err != nil {
			return err
		}
		if err := sendAuth(conn, out); err != nil {
			return err
		}
	} else {
		if err := sendAuth(conn, out); err != nil {
			return err
		}
		peer, err = receiveAuth(conn)
		if err != nil {
			return err
		}
	}
	if peer.Role == role {
		return fmt.Errorf("pqcrypto: peer role %q must differ from local role", peer.Role)
	}
	if subtle.ConstantTimeCompare(peer.Public, pinned.Bytes()) != 1 {
		return fmt.Errorf("pqcrypto: peer identity does not match pin")
	}
	peerPub, err := ParsePublicIdentity(peer.Public)
	if err != nil {
		return fmt.Errorf("pqcrypto: parse peer identity: %w", err)
	}
	if err := VerifyDetached(peerPub, authContext, []byte(authBody(peer.Role, b)), peer.Signature); err != nil {
		return fmt.Errorf("pqcrypto: channel binding failed: %w", err)
	}
	return nil
}

func authBody(role Role, binding []byte) string {
	return authPrefix + string(role) + string(binding)
}

func sendAuth(conn *tls.Conn, msg authMessage) error {
	if err := json.NewEncoder(conn).Encode(msg); err != nil {
		return fmt.Errorf("pqcrypto: send auth message: %w", err)
	}
	return nil
}

func receiveAuth(conn *tls.Conn) (authMessage, error) {
	var msg authMessage
	if err := json.NewDecoder(io.LimitReader(conn, maxAuthMessage)).Decode(&msg); err != nil {
		return authMessage{}, fmt.Errorf("pqcrypto: receive auth message: %w", err)
	}
	return msg, nil
}
