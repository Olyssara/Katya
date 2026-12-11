package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSkill(t *testing.T, root, name, skillMD string, extras map[string]string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(skillMD), 0644); err != nil {
		t.Fatal(err)
	}
	for rel, content := range extras {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

const validSkill = `---
name: test-skill
description: A test skill.
services: ["nginx.service"]
tags: probe
---

# Test skill

Do the thing.
`

func TestLoadBuiltinNginxRecovery(t *testing.T) {
	loader := NewLoader(filepath.Join("..", "..", "skills"))
	list, err := loader.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found bool
	for _, summary := range list {
		if summary.Name == "nginx-recovery" && summary.Description != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("nginx-recovery not listed: %+v", list)
	}
	skill, err := loader.Load("nginx-recovery")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(skill.Services) != 1 || skill.Services[0] != "nginx.service" {
		t.Fatalf("services = %v", skill.Services)
	}
	if !strings.Contains(skill.Body, "## Investigate") || !strings.Contains(skill.Body, "Do not") {
		t.Fatalf("body not loaded: %q", skill.Body)
	}
}

func TestListSortsAndSkipsNonSkills(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "zeta", strings.Replace(validSkill, "test-skill", "zeta", 1), nil)
	writeSkill(t, root, "alpha", strings.Replace(validSkill, "test-skill", "alpha", 1), nil)
	if err := os.MkdirAll(filepath.Join(root, "not-a-skill"), 0755); err != nil {
		t.Fatal(err)
	}
	list, err := NewLoader(root).List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "zeta" {
		t.Fatalf("list = %+v, want sorted [alpha zeta]", list)
	}
}

func TestLoadReferences(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "test-skill", validSkill, map[string]string{
		"reference/common-errors.md": "# Common errors\n",
		"checks/health.sh":           "#!/bin/sh\n",
	})
	skill, err := NewLoader(root).Load("test-skill")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(skill.References) != 2 {
		t.Fatalf("references = %+v", skill.References)
	}
	if skill.References[0].Name != "checks/health.sh" || skill.References[1].Name != "reference/common-errors.md" {
		t.Fatalf("references not sorted: %+v", skill.References)
	}
	if len(skill.Tags) != 1 || skill.Tags[0] != "probe" {
		t.Fatalf("tags = %v", skill.Tags)
	}
}

func TestLoadRejections(t *testing.T) {
	tests := []struct {
		name     string
		dirName  string
		content  string
		loadName string
	}{
		{"missing frontmatter", "x", "# no frontmatter\n", "x"},
		{"unterminated", "x", "---\nname: x\n", "x"},
		{"unknown key", "x", "---\nname: x\ndescription: d\npermissions: all\n---\nbody", "x"},
		{"missing description", "x", "---\nname: x\n---\nbody", "x"},
		{"name mismatch", "x", "---\nname: y\ndescription: d\n---\nbody", "x"},
		{"bad service", "x", "---\nname: x\ndescription: d\nservices: [\"nginx\"]\n---\nbody", "x"},
		{"empty body", "x", "---\nname: x\ndescription: d\n---\n", "x"},
		{"traversal", "x", validSkill, "../x"},
		{"slash", "x", validSkill, "a/b"},
		{"dot", "x", validSkill, ".."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeSkill(t, root, tt.dirName, tt.content, nil)
			if _, err := NewLoader(root).Load(tt.loadName); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestOversizedReferenceRejected(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "test-skill", validSkill, map[string]string{
		"big.bin": strings.Repeat("x", maxRefBytes+1),
	})
	if _, err := NewLoader(root).Load("test-skill"); err == nil {
		t.Fatal("expected an oversized reference to be rejected")
	}
}

func TestParseListForms(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{`["a.service","b.service"]`, "a.service,b.service"},
		{`"a.service"`, "a.service"},
		{`a.service`, "a.service"},
	}
	for _, tt := range tests {
		list, err := parseList(tt.raw)
		if err != nil {
			t.Fatalf("parseList(%q): %v", tt.raw, err)
		}
		if strings.Join(list, ",") != tt.want {
			t.Fatalf("parseList(%q) = %v, want %s", tt.raw, list, tt.want)
		}
	}
	if _, err := parseList(`[1,2]`); err == nil {
		t.Fatal("expected a non-string JSON array to fail")
	}
}
