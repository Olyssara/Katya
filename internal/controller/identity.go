package controller

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
)

const controllerIdentityFile = "controller.id"

// InitIdentity creates the controller identity on first use and writes its
// public half for nodes to pin. The private key stays in the data directory.
func InitIdentity(dataDir, publicOut string) error {
	if dataDir == "" || publicOut == "" {
		return fmt.Errorf("data directory and public output are required")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	path := filepath.Join(dataDir, controllerIdentityFile)

	var id *pqcrypto.Identity
	if raw, err := os.ReadFile(path); err == nil {
		id, err = pqcrypto.ParseIdentity(raw)
		clear(raw)
		if err != nil {
			return fmt.Errorf("parse controller identity: %w", err)
		}
	} else if os.IsNotExist(err) {
		id, err = pqcrypto.GenerateIdentity()
		if err != nil {
			return fmt.Errorf("generate controller identity: %w", err)
		}
		secret := id.Bytes()
		defer clear(secret)
		if err := os.WriteFile(path, secret, 0600); err != nil {
			return fmt.Errorf("write controller identity: %w", err)
		}
	} else {
		return fmt.Errorf("read controller identity: %w", err)
	}

	public := id.Public().Bytes()
	if err := os.WriteFile(publicOut, public, 0644); err != nil {
		return fmt.Errorf("write public identity: %w", err)
	}
	return nil
}
