// Command katya-node is Server B: systemd/journald/health watcher that dials
// out to the controller. This file only parses the CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/node"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "katya-node:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: katya-node <init|run> [options]")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		identity := fs.String("identity", "", "where to write the node identity (0600)")
		publicOut := fs.String("public-out", "", "where to write the public identity to pin on the controller")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *identity == "" || *publicOut == "" {
			return errors.New("init requires --identity and --public-out")
		}
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			return fmt.Errorf("generate identity: %w", err)
		}
		if err := os.WriteFile(*identity, id.Bytes(), 0600); err != nil {
			return fmt.Errorf("write identity: %w", err)
		}
		if err := os.WriteFile(*publicOut, id.Public().Bytes(), 0644); err != nil {
			return fmt.Errorf("write public identity: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Node identity created. Pin %s on the controller.\n", *publicOut)
		return nil
	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		controller := fs.String("controller", "127.0.0.1:8443", "controller address")
		identity := fs.String("identity", "", "node identity file (0600)")
		pin := fs.String("controller-pin", "", "pinned controller public identity file")
		compat := fs.Bool("compat", false, "allow classical X25519 fallback (must be flagged in audit)")
		watch := fs.Bool("watch", false, "watch failed systemd units (Linux)")
		units := fs.String("units", "", "comma-separated units to watch (default: all failed)")
		bufferDir := fs.String("buffer-dir", "", "directory for buffering incidents while disconnected")
		healthFile := fs.String("health-file", "", "JSON file with health checks")
		healthInterval := fs.Duration("health-interval", time.Minute, "health check interval")
		diskLimit := fs.Float64("disk-limit", 0, "disk usage percent that triggers a failure (0 disables)")
		memLimit := fs.Float64("mem-limit", 0, "memory usage percent that triggers a failure")
		loadLimit := fs.Float64("load-limit", 0, "load average that triggers a failure")
		resourceUnit := fs.String("resource-unit", "host", "unit that resource failures are attributed to")
		resourceInterval := fs.Duration("resource-interval", time.Minute, "resource sampling interval")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		var checks []node.HealthCheck
		if *healthFile != "" {
			raw, err := os.ReadFile(*healthFile)
			if err != nil {
				return fmt.Errorf("read health file: %w", err)
			}
			if err := json.Unmarshal(raw, &checks); err != nil {
				return fmt.Errorf("parse health file: %w", err)
			}
		}
		var watcher node.Watcher
		if *watch {
			var watched []string
			if *units != "" {
				watched = strings.Split(*units, ",")
			}
			watcher = &node.SystemdWatcher{Runner: node.ExecRunner{}, Units: watched}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return node.Run(ctx, node.Config{
			Controller:        *controller,
			IdentityFile:      *identity,
			ControllerPinFile: *pin,
			Compat:            *compat,
			Watcher:           watcher,
			BufferDir:         *bufferDir,
			HealthChecks:      checks,
			HealthInterval:    *healthInterval,
			ResourceLimits: node.ResourceLimits{
				DiskPercent: *diskLimit,
				MemPercent:  *memLimit,
				Load:        *loadLimit,
			},
			ResourceInterval: *resourceInterval,
			ResourceUnit:     *resourceUnit,
		})
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
