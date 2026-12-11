package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunRejectsBadArguments(t *testing.T) {
	tests := [][]string{
		{},
		{"bogus"},
		{"init"},
		{"run"},
	}
	for _, args := range tests {
		if err := run(args); err == nil {
			t.Fatalf("run(%q) unexpectedly succeeded", args)
		}
	}
}

func TestNodeInitCLI(t *testing.T) {
	dir := t.TempDir()
	identity := filepath.Join(dir, "node.id")
	publicOut := filepath.Join(dir, "node.pub")
	if err := run([]string{"init", "--identity", identity, "--public-out", publicOut}); err != nil {
		t.Fatalf("init: %v", err)
	}
	for _, path := range []string{identity, publicOut} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected %s: %v", path, err)
		}
	}
}
