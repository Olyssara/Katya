package controller

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/node"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
)

const testMigrations = "../../migrations"

func setupVault(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("test-passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	recoveryFile := filepath.Join(dir, "recovery.key")
	if err := InitVault(dataDir, passFile, recoveryFile); err != nil {
		t.Fatalf("init vault: %v", err)
	}
	return dataDir, passFile, recoveryFile
}

func TestInitVaultWritesOfflineRecoveryKey(t *testing.T) {
	dataDir, _, recoveryFile := setupVault(t)
	if _, err := os.Stat(filepath.Join(dataDir, vaultFileName)); err != nil {
		t.Fatalf("vault file: %v", err)
	}
	raw, err := os.ReadFile(recoveryFile)
	if err != nil {
		t.Fatalf("recovery file: %v", err)
	}
	if _, err := pqcrypto.ParseKEMKey(raw); err != nil {
		t.Fatalf("recovery key is not a valid hybrid private key: %v", err)
	}
}

func TestServeHealthAndShutdown(t *testing.T) {
	dataDir, passFile, _ := setupVault(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			DataDir:        dataDir,
			PassphraseFile: passFile,
			MigrationsDir:  testMigrations,
			Listener:       listener,
		})
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	url := "http://" + listener.Addr().String() + "/healthz"
	var resp *http.Response
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = client.Get(url)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("health check: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	var health map[string]any
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("health body is not JSON: %v", err)
	}
	if resp.StatusCode != http.StatusOK || health["status"] != "ok" {
		t.Fatalf("health response = %d %q", resp.StatusCode, body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}
	if _, err := os.Stat(filepath.Join(dataDir, dbFileName)); err != nil {
		t.Fatalf("database was not created: %v", err)
	}
}

func TestServeRequiresVault(t *testing.T) {
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("test-passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), Config{
		DataDir:        filepath.Join(dir, "data"),
		PassphraseFile: passFile,
		MigrationsDir:  testMigrations,
	})
	if err == nil {
		t.Fatal("expected serve without a vault to fail")
	}
}

func TestServeRejectsWrongPassphrase(t *testing.T) {
	dataDir, _, _ := setupVault(t)
	badPass := filepath.Join(filepath.Dir(dataDir), "wrong.txt")
	if err := os.WriteFile(badPass, []byte("wrong passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), Config{
		DataDir:        dataDir,
		PassphraseFile: badPass,
		MigrationsDir:  testMigrations,
	})
	if err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
}

func TestNodeConnectsToController(t *testing.T) {
	dataDir, passFile, _ := setupVault(t)
	controllerPub := filepath.Join(filepath.Dir(dataDir), "controller.pub")
	if err := InitIdentity(dataDir, controllerPub); err != nil {
		t.Fatalf("init controller identity: %v", err)
	}

	nodeID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	nodeIdentity := filepath.Join(filepath.Dir(dataDir), "node.id")
	nodePin := filepath.Join(filepath.Dir(dataDir), "node.pub")
	if err := os.WriteFile(nodeIdentity, nodeID.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nodePin, nodeID.Public().Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(ctx, Config{
			DataDir:        dataDir,
			PassphraseFile: passFile,
			MigrationsDir:  testMigrations,
			Listener:       httpListener,
			NodeListener:   nodeListener,
			NodeListen:     nodeListener.Addr().String(),
			NodePinFile:    nodePin,
		})
	}()

	nodeCtx, nodeCancel := context.WithCancel(ctx)
	nodeDone := make(chan error, 1)
	go func() {
		nodeDone <- node.Run(nodeCtx, node.Config{
			Controller:        nodeListener.Addr().String(),
			IdentityFile:      nodeIdentity,
			ControllerPinFile: controllerPub,
			HeartbeatInterval: 20 * time.Millisecond,
		})
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	url := "http://" + httpListener.Addr().String() + "/healthz"
	deadline := time.Now().Add(10 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("controller never reported the node")
		}
		resp, err := client.Get(url)
		if err == nil {
			var health struct {
				NodesSeen      int  `json:"nodes_seen"`
				HeartbeatFresh bool `json:"heartbeat_fresh"`
			}
			err = json.NewDecoder(resp.Body).Decode(&health)
			_ = resp.Body.Close()
			if err == nil && health.NodesSeen >= 1 && health.HeartbeatFresh {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	nodeCancel()
	select {
	case err := <-nodeDone:
		if err != nil {
			t.Fatalf("node: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("node did not stop")
	}
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("controller: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("controller did not stop")
	}
}
