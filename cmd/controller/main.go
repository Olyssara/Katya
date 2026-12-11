// Command katya-controller is Server A: dashboard, Telegram bot, agent,
// policy engine, SSH manager and store. This file only parses the CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/ClayzaAubert/Katya/internal/controller"
	"github.com/ClayzaAubert/Katya/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "katya-controller:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: katya-controller <serve|vault init> [options]")
	}
	switch args[0] {
	case "genkey":
		fs := flag.NewFlagSet("genkey", flag.ContinueOnError)
		dataDir := fs.String("data", "", "data directory")
		publicOut := fs.String("public-out", "", "where to write the public identity for nodes to pin")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := controller.InitIdentity(*dataDir, *publicOut); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Controller identity ready. Nodes pin %s.\n", *publicOut)
		return nil
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		dataDir := fs.String("data", "", "data directory")
		listen := fs.String("listen", "127.0.0.1:8443", "listen address")
		migrations := fs.String("migrations", "migrations", "migrations directory")
		passFile := fs.String("pass-file", "", "file containing the vault passphrase")
		dev := fs.Bool("dev", false, "local development mode")
		nodeListen := fs.String("node-listen", "", "listen address for node connections (disabled when empty)")
		nodePin := fs.String("node-pin", "", "pinned node public identity file")
		identity := fs.String("identity", "", "controller identity file (default DATA/controller.id)")
		policyDir := fs.String("policy-dir", "", "directory with admin policy rules (policy.d)")
		skillsDir := fs.String("skills-dir", "skills", "directory with SKILL.md runbooks")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return controller.Run(ctx, controller.Config{
			DataDir:        *dataDir,
			Listen:         *listen,
			MigrationsDir:  *migrations,
			PassphraseFile: *passFile,
			Dev:            *dev,
			NodeListen:     *nodeListen,
			NodePinFile:    *nodePin,
			IdentityFile:   *identity,
			PolicyDir:      *policyDir,
			SkillsDir:      *skillsDir,
		})
	case "audit":
		if len(args) < 2 || args[1] != "verify" {
			return errors.New("usage: katya-controller audit verify --data DIR [--migrations DIR]")
		}
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		dataDir := fs.String("data", "", "data directory")
		migrations := fs.String("migrations", "migrations", "migrations directory")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if *dataDir == "" {
			return errors.New("--data is required")
		}
		db, err := store.Open(context.Background(), filepath.Join(*dataDir, "katya.db"), *migrations)
		if err != nil {
			return err
		}
		verified, verifyErr := store.VerifyAudit(context.Background(), db)
		if closeErr := db.Close(); closeErr != nil && verifyErr == nil {
			return closeErr
		}
		if verifyErr != nil {
			return verifyErr
		}
		fmt.Fprintf(os.Stderr, "Audit chain OK: %d entries verified.\n", verified)
		return nil
	case "vault":
		if len(args) < 2 || args[1] != "init" {
			return errors.New("usage: katya-controller vault init --data DIR --pass-file FILE --recovery-out FILE")
		}
		fs := flag.NewFlagSet("vault init", flag.ContinueOnError)
		dataDir := fs.String("data", "", "data directory")
		passFile := fs.String("pass-file", "", "file containing the vault passphrase")
		recovery := fs.String("recovery-out", "", "where to write the offline recovery key")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if err := controller.InitVault(*dataDir, *passFile, *recovery); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Recovery key written to %s - keep it offline.\n", *recovery)
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
