package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, engine *Engine, doc string) {
	t.Helper()
	if err := engine.LoadRulesYAML([]byte(doc)); err != nil {
		t.Fatalf("LoadRulesYAML: %v", err)
	}
}

func TestAdminRuleAddsAllowance(t *testing.T) {
	engine := New()
	loadYAML(t, engine, `
rules:
  - id: custom-probe
    tier: T0
    argv: ["/usr/bin/customctl", "probe", "{unit}"]
    where:
      unit: { in: monitored_units }
`)
	ctx := Context{MonitoredUnits: []string{"nginx.service"}}

	tier, reason := engine.Classify(Action{Argv: []string{"/usr/bin/customctl", "probe", "nginx.service"}}, ctx)
	if tier != TierT0 || reason != "" {
		t.Fatalf("classify monitored = %s %q, want T0", tier, reason)
	}
	tier, _ = engine.Classify(Action{Argv: []string{"/usr/bin/customctl", "probe", "sshd.service"}}, ctx)
	if tier != TierT3 {
		t.Fatalf("unmonitored unit = %s, want T3 (default deny)", tier)
	}
	if decision := engine.Evaluate(Action{Argv: []string{"/usr/bin/customctl", "probe", "nginx.service"}}, ctx); !decision.Allow || decision.RuleID != "custom-probe" {
		t.Fatalf("evaluate = %+v, want allowed by custom-probe", decision)
	}
}

func TestAdminRuleCanOnlyRestrict(t *testing.T) {
	engine := New()
	// df is T0 by default; an admin rule raising it to T1 must win.
	loadYAML(t, engine, `
rules:
  - id: df-needs-plan
    tier: T1
    argv: ["/usr/bin/df"]
`)
	decision := engine.Evaluate(Action{Argv: []string{"/usr/bin/df"}}, Context{})
	if decision.Allow {
		t.Fatal("a stricter admin rule must deny in investigate mode")
	}
	if decision.Tier != TierT1 {
		t.Fatalf("tier = %s, want T1", decision.Tier)
	}
}

func TestAdminToolRuleWithPathAndSize(t *testing.T) {
	engine := New()
	// A path the built-in rules do not cover, so only the admin rule decides.
	loadYAML(t, engine, `
rules:
  - id: edit-myapp
    tier: T1
    tool: write_file_with_backup
    where:
      path: { glob: "/etc/myapp/*.conf" }
      max_bytes: 1024
`)
	action := Action{Tool: "write_file_with_backup", Path: "/etc/myapp/app.conf", Size: 100}
	if tier, _ := engine.Classify(action, Context{}); tier != TierT1 {
		t.Fatalf("matching action = %s, want T1", tier)
	}
	action.Size = 2048
	if tier, _ := engine.Classify(action, Context{}); tier != TierT3 {
		t.Fatalf("oversized action = %s, want T3", tier)
	}
	action = Action{Tool: "write_file_with_backup", Path: "/etc/ssh/sshd_config", Size: 10}
	if tier, _ := engine.Classify(action, Context{}); tier != TierT3 {
		t.Fatalf("out-of-glob action = %s, want T3", tier)
	}
}

func TestLoadRulesYAMLRejections(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"no rules", "rules: []"},
		{"missing id", `rules: [{tier: T0, argv: ["/x"]}]`},
		{"t3 rule", `rules: [{id: a, tier: T3, argv: ["/x"]}]`},
		{"unknown tier", `rules: [{id: a, tier: T9, argv: ["/x"]}]`},
		{"unknown field", `rules: [{id: a, tier: T0, argv: ["/x"], permissions: all}]`},
		{"no argv or tool", `rules: [{id: a, tier: T0}]`},
		{"unknown placeholder", `rules: [{id: a, tier: T0, argv: ["/x", "{path}"]}]`},
		{"two unit placeholders", `rules: [{id: a, tier: T0, argv: ["{unit}", "{unit}"]}]`},
		{"unit where without placeholder", `rules: [{id: a, tier: T0, argv: ["/x"], where: {unit: {in: monitored_units}}}]`},
		{"bad unit where", `rules: [{id: a, tier: T0, argv: ["/x", "{unit}"], where: {unit: {in: anywhere}}}]`},
		{"bad glob", `rules: [{id: a, tier: T0, tool: read_file, where: {path: {glob: "[abc"}}}]`},
		{"malformed yaml", "rules: ["},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := New().LoadRulesYAML([]byte(tt.doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadRulesDir(t *testing.T) {
	dir := t.TempDir()
	if err := New().LoadRulesDir(dir); err != nil {
		t.Fatalf("empty/missing dir must not fail: %v", err)
	}
	if err := New().LoadRulesDir(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing dir must not fail: %v", err)
	}
	write := func(name, doc string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("10-a.yaml", `rules: [{id: a, tier: T0, argv: ["/usr/bin/df"]}]`)
	write("notes.txt", "ignored")
	engine := New()
	if err := engine.LoadRulesDir(dir); err != nil {
		t.Fatalf("load dir: %v", err)
	}
	if tier, _ := engine.Classify(Action{Argv: []string{"/usr/bin/df"}}, Context{}); tier != TierT0 {
		t.Fatalf("df = %s, want T0", tier)
	}
	write("20-bad.yaml", "rules: [{id: b, tier: T3}]")
	err := New().LoadRulesDir(dir)
	if err == nil || !strings.Contains(err.Error(), "20-bad.yaml") {
		t.Fatalf("err = %v, want it to name the bad file", err)
	}
}
