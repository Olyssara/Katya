package controller

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/proto"
)

// NodeStatus tracks the most recent heartbeat from connected nodes.
type NodeStatus struct {
	mu     sync.Mutex
	nodes  map[string]int64
	lastHB int64
}

func newNodeStatus() *NodeStatus {
	return &NodeStatus{nodes: make(map[string]int64)}
}

// Snapshot returns the number of seen nodes and the latest heartbeat time.
func (s *NodeStatus) Snapshot() (int, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.nodes), s.lastHB
}

func (s *NodeStatus) recordNode(nodeID string, ts int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[nodeID] = ts
}

func (s *NodeStatus) recordHeartbeat(ts int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ts > s.lastHB {
		s.lastHB = ts
	}
}

// serveNodeStream accepts pinned nodes, authenticates each channel and
// processes hello/heartbeat frames until the connection closes. The listener
// must already speak TLS (wrap it with tls.NewListener).
// EventPublisher is implemented by the dashboard's SSE hub.
type EventPublisher interface {
	Publish(topic, data string)
}

func serveNodeStream(ctx context.Context, listener net.Listener, id *pqcrypto.Identity, pin pqcrypto.PublicIdentity, status *NodeStatus, db *sql.DB, publisher EventPublisher) {
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go handleNodeConn(ctx, conn, id, pin, status, db, publisher)
	}
}

func handleNodeConn(ctx context.Context, conn net.Conn, id *pqcrypto.Identity, pin pqcrypto.PublicIdentity, status *NodeStatus, db *sql.DB, publisher EventPublisher) {
	defer func() { _ = conn.Close() }()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	if err := pqcrypto.Authenticate(tlsConn, id, pqcrypto.RoleController, pin, pqcrypto.TLSOptions{}); err != nil {
		return
	}
	var nodeFingerprint string
	var serverID int64
	var hasServer bool
	if publisher != nil {
		defer publisher.Publish(serverTopic(serverID, hasServer), "node disconnected")
	}
	for {
		msg, err := readFrame(tlsConn)
		if err != nil {
			return
		}
		switch msg.Type {
		case "hello":
			var hello proto.Hello
			if msg.DecodeBody(&hello) == nil && nodeFingerprintRE.MatchString(hello.NodeID) {
				nodeFingerprint = hello.NodeID
				status.recordNode(hello.NodeID, msg.TS)
				if db != nil {
					if err := ensureNodeIdentity(ctx, db, pin); err != nil {
						slog.Warn("could not record node identity", "error", err)
					}
					serverID, hasServer = nodeServerID(ctx, db, hello.NodeID)
				}
				if publisher != nil {
					publisher.Publish(serverTopic(serverID, hasServer), "node connected")
				}
			}
		case "heartbeat":
			status.recordHeartbeat(msg.TS)
			if publisher != nil {
				publisher.Publish(serverTopic(serverID, hasServer), "heartbeat")
			}
		case "incident":
			if nodeFingerprint == "" || db == nil {
				continue
			}
			if _, err := recordIncident(ctx, db, nodeFingerprint, msg, IncidentCooldown); err != nil {
				slog.Warn("could not record node incident", "error", err)
			}
		}
	}
}

func readFrame(conn net.Conn) (proto.Message, error) {
	var length uint32
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return proto.Message{}, err
	}
	if length == 0 || length > proto.MaxMessageSize {
		return proto.Message{}, fmt.Errorf("controller: invalid frame length %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return proto.Message{}, err
	}
	return proto.Parse(buf)
}

func heartbeatFresh(last int64, now time.Time) bool {
	return last != 0 && now.Sub(time.Unix(last, 0)) < 5*time.Minute
}

// ensureNodeIdentity records the pinned node identity (idempotent) so an
// admin can link it to a server.
func ensureNodeIdentity(ctx context.Context, db *sql.DB, pub pqcrypto.PublicIdentity) error {
	if db == nil {
		return nil
	}
	_, err := db.ExecContext(ctx,
		`INSERT INTO identities(role, suite, public_key, fingerprint, status, created_at)
		 VALUES ('node', ?, ?, ?, 'active', ?)
		 ON CONFLICT(fingerprint) DO NOTHING`,
		pqcrypto.SuiteID, pub.Bytes(), pqcrypto.IdentityFingerprint(pub), time.Now().Unix())
	return err
}

// nodeServerID resolves a node identity fingerprint to its server.
func nodeServerID(ctx context.Context, db *sql.DB, fingerprint string) (int64, bool) {
	var id int64
	err := db.QueryRowContext(ctx,
		`SELECT s.id FROM servers s JOIN identities i ON i.id = s.node_identity_id
		 WHERE i.fingerprint = ?`, fingerprint,
	).Scan(&id)
	return id, err == nil
}

func serverTopic(serverID int64, ok bool) string {
	if !ok {
		return "plans" // no server mapping: keep the event on a valid topic
	}
	return fmt.Sprintf("server:%d", serverID)
}
