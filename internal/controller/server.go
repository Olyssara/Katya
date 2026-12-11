// Package controller wires the controller's entrypoint to the store and vault.
// It owns no policy or crypto logic; those live in the dedicated packages.
package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/skills"
	"github.com/ClayzaAubert/Katya/internal/store"
	"github.com/ClayzaAubert/Katya/internal/web"
)

const (
	vaultFileName = "vault.json"
	dbFileName    = "katya.db"
)

// Config holds the controller runtime settings. All secrets stay in files
// referenced by path; they are never accepted as flags or stored in config.
type Config struct {
	DataDir        string
	Listen         string
	MigrationsDir  string
	PassphraseFile string
	Dev            bool

	// NodeListen enables the node stream listener. NodePinFile is then
	// required. Production pins come from the store; this file is for dev.
	NodeListen   string
	NodePinFile  string
	IdentityFile string
	PolicyDir    string
	SkillsDir    string

	// Listener and NodeListener are test seams. When nil, the corresponding
	// address is used.
	Listener     net.Listener
	NodeListener net.Listener
}

func readPassphrase(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("passphrase file is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	pass := append([]byte(nil), trimmed...)
	clear(raw)
	if len(pass) == 0 {
		clear(pass)
		return nil, fmt.Errorf("passphrase file is empty")
	}
	return pass, nil
}

// InitVault creates a vault and writes the offline recovery key to recoveryFile.
func InitVault(dataDir, passphraseFile, recoveryFile string) error {
	if dataDir == "" || recoveryFile == "" {
		return fmt.Errorf("data directory and recovery output are required")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	vaultPath := filepath.Join(dataDir, vaultFileName)
	if _, err := os.Stat(vaultPath); err == nil {
		return fmt.Errorf("vault already exists at %s", vaultPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check vault: %w", err)
	}

	pass, err := readPassphrase(passphraseFile)
	if err != nil {
		return err
	}
	defer clear(pass)
	vault, recoveryKey, err := secrets.New(pass)
	if err != nil {
		return fmt.Errorf("create vault: %w", err)
	}
	blob, err := vault.Marshal()
	if err != nil {
		return fmt.Errorf("marshal vault: %w", err)
	}
	if err := os.WriteFile(vaultPath, blob, 0600); err != nil {
		return fmt.Errorf("write vault: %w", err)
	}
	recovery := recoveryKey.Bytes()
	defer clear(recovery)
	if err := os.WriteFile(recoveryFile, recovery, 0400); err != nil {
		return fmt.Errorf("write recovery key: %w", err)
	}
	return nil
}

// Run opens the store, unlocks the vault and serves the health endpoint until
// ctx is cancelled or the server fails.
func Run(ctx context.Context, cfg Config) (err error) {
	if cfg.DataDir == "" {
		return fmt.Errorf("data directory is required")
	}
	if cfg.MigrationsDir == "" {
		cfg.MigrationsDir = "migrations"
	}
	if cfg.SkillsDir == "" {
		cfg.SkillsDir = "skills"
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}

	db, err := store.Open(ctx, filepath.Join(cfg.DataDir, dbFileName), cfg.MigrationsDir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close store: %w", closeErr)
		}
	}()

	pass, err := readPassphrase(cfg.PassphraseFile)
	if err != nil {
		return err
	}
	defer clear(pass)
	vaultBlob, err := os.ReadFile(filepath.Join(cfg.DataDir, vaultFileName))
	if err != nil {
		return fmt.Errorf("read vault: %w", err)
	}
	mk, err := secrets.Unlock(vaultBlob, pass)
	if err != nil {
		return fmt.Errorf("unlock vault: %w", err)
	}
	defer clear(mk)
	slog.Info("controller vault unlocked", "data", cfg.DataDir, "dev", cfg.Dev)

	identityFile := cfg.IdentityFile
	if identityFile == "" {
		identityFile = filepath.Join(cfg.DataDir, controllerIdentityFile)
	}
	var identity *pqcrypto.Identity
	var webOpts []web.Option
	if idRaw, err := os.ReadFile(identityFile); err == nil {
		identity, err = pqcrypto.ParseIdentity(idRaw)
		clear(idRaw)
		if err != nil {
			return fmt.Errorf("parse controller identity: %w", err)
		}
		webOpts = append(webOpts, web.WithIdentity(identity))
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read controller identity: %w", err)
	}
	engine := policy.New()
	if cfg.PolicyDir != "" {
		if err := engine.LoadRulesDir(cfg.PolicyDir); err != nil {
			return fmt.Errorf("load policy rules: %w", err)
		}
		slog.Info("policy rules loaded", "dir", cfg.PolicyDir)
	}
	notifier, telegramHook, err := startTelegram(ctx, db, mk, identity)
	if err != nil {
		return err
	}
	mcpRegistrations, closeMCP, err := connectMCP(ctx, db, mk, nil)
	if err != nil {
		return err
	}
	defer closeMCP()
	if identity != nil {
		webOpts = append(webOpts, web.WithInvestigator(NewInvestigator(db, mk, identity, notifier, engine, cfg.SkillsDir, mcpRegistrations)))
	}
	hub := web.NewEventHub()
	execRunner := NewExecutor(db, mk, engine, hub)
	webOpts = append(webOpts,
		web.WithPlanExecutor(execRunner),
		web.WithMasterKey(mk),
		web.WithSkills(skills.NewLoader(cfg.SkillsDir)),
		web.WithHub(hub),
	)
	go runScheduler(ctx, db, execRunner, time.Minute)

	mux := http.NewServeMux()
	if telegramHook != nil {
		mux.Handle("POST /telegram/webhook", telegramHook)
	}
	webServer := web.New(db, webOpts...)
	webServer.Register(mux)

	status := newNodeStatus()
	if cfg.NodeListen != "" {
		if cfg.NodePinFile == "" {
			return fmt.Errorf("node pin file is required when the node listener is enabled")
		}
		if identity == nil {
			return fmt.Errorf("controller identity is required when the node listener is enabled")
		}
		pinRaw, err := os.ReadFile(cfg.NodePinFile)
		if err != nil {
			return fmt.Errorf("read node pin: %w", err)
		}
		pin, err := pqcrypto.ParsePublicIdentity(pinRaw)
		if err != nil {
			return fmt.Errorf("parse node pin: %w", err)
		}
		nodeListener := cfg.NodeListener
		if nodeListener == nil {
			nodeListener, err = net.Listen("tcp", cfg.NodeListen)
			if err != nil {
				return fmt.Errorf("listen for nodes: %w", err)
			}
		}
		defer func() { _ = nodeListener.Close() }()
		opts := pqcrypto.TLSOptions{}
		tlsCfg, err := pqcrypto.TLSConfig(pqcrypto.RoleController, identity, pin, opts)
		if err != nil {
			return fmt.Errorf("node TLS config: %w", err)
		}
		go serveNodeStream(ctx, tls.NewListener(nodeListener, tlsCfg), identity, pin, status, db, webServer)
		slog.Info("node stream listening", "addr", nodeListener.Addr().String())
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		n, last := status.Snapshot()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ok",
			"nodes_seen":     n,
			"heartbeat_fresh": heartbeatFresh(last, time.Now()),
		})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	listener := cfg.Listener
	if listener == nil {
		listener, err = net.Listen("tcp", cfg.Listen)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	case serveErr := <-serveErr:
		if serveErr != nil && serveErr != http.ErrServerClosed {
			return fmt.Errorf("serve: %w", serveErr)
		}
		return nil
	}
}
