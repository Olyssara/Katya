package planner

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
)

func TestCanonicalJSON(t *testing.T) {
	tests := []struct {
		name    string
		in      any
		want    string
		wantErr bool
	}{
		{"object keys sorted", map[string]any{"b": 2, "a": 1}, `{"a":1,"b":2}`, false},
		{"nested", map[string]any{"z": map[string]any{"b": true, "a": nil}, "a": []any{}},
			`{"a":[],"z":{"a":null,"b":true}}`, false},
		{"string escapes", "a\"b\\c\n\x01", `"a\"b\\c\n\u0001"`, false},
		{"unicode kept", "€", `"€"`, false},
		{"html chars not escaped", "<&>", `"<&>"`, false},
		{"integers", []any{0, -1, 42}, `[0,-1,42]`, false},
		{"float rejected", 1.5, "", true},
		{"exponent rejected", 1e21, "", true},
		{"utf16 key order", map[string]any{"\uffff": 3, "😀": 2, "€": 1},
			"{\"€\":1,\"😀\":2,\"\uffff\":3}", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CanonicalJSON(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("CanonicalJSON(%v) = %q, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func testNow() time.Time { return time.Unix(1765000000, 0) }

func testContext(now time.Time) policy.Context {
	return policy.Context{
		MonitoredUnits: []string{"nginx.service"},
		PlanUnits:      []string{"nginx.service"},
		Now:            now,
	}
}

func goodPlan(now time.Time) Plan {
	return Plan{
		Timeline:  Timeline{FirstSeen: now.Add(-time.Hour).Unix()},
		RootCause: "nginx vhost syntax error after deploy",
		Evidence:  []string{"journalctl: invalid directive in app.conf"},
		Steps: []Step{
			{
				N:    1,
				Tier: policy.TierT0,
				Commands: []Command{
					{Argv: []string{"/usr/bin/systemctl", "status", "nginx.service"}},
				},
			},
			{
				N:    2,
				Tier: policy.TierT1,
				Commands: []Command{
					{Tool: "restart_unit", Unit: "nginx.service"},
				},
				Verify:   []Command{{Argv: []string{"/usr/sbin/nginx", "-t"}}},
				Rollback: "restore the previous vhost from backup and restart",
			},
		},
		Restart:         Restart{Mode: RestartNow},
		Risk:            "a few seconds of downtime",
		SuccessCriteria: []string{"nginx.service active", "HTTP 200 on /"},
		ExpiresAt:       now.Add(2 * time.Hour).Unix(),
	}
}

func TestHashDeterministicAndTamperEvident(t *testing.T) {
	now := testNow()
	plan := goodPlan(now)

	first, err := Hash(plan)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	second, err := Hash(plan)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if first != second {
		t.Fatal("hash must be deterministic")
	}
	if len(first) != 64 {
		t.Fatalf("hash = %q, want 64 hex chars", first)
	}

	tampered := plan
	tampered.RootCause = "something else"
	other, err := Hash(tampered)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if first == other {
		t.Fatal("changing the plan must change the hash")
	}
}

func TestValidateAcceptsGoodPlan(t *testing.T) {
	now := testNow()
	sub, err := Submit(goodPlan(now), policy.New(), testContext(now), now)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if sub.Hash == "" || len(sub.Canonical) == 0 {
		t.Fatal("submission is empty")
	}
	// Canonicalization must be idempotent: re-encoding the parsed output
	// yields identical bytes.
	dec := json.NewDecoder(bytes.NewReader(sub.Canonical))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		t.Fatalf("canonical output is not valid JSON: %v", err)
	}
	again, err := CanonicalJSON(generic)
	if err != nil {
		t.Fatalf("re-canonicalize: %v", err)
	}
	if !bytes.Equal(again, sub.Canonical) {
		t.Fatalf("canonicalization is not idempotent:\n first %q\nsecond %q", sub.Canonical, again)
	}
}

func TestValidateRejections(t *testing.T) {
	now := testNow()
	engine := policy.New()
	ctx := testContext(now)

	tests := []struct {
		name   string
		mutate func(*Plan)
	}{
		{"empty root cause", func(p *Plan) { p.RootCause = " " }},
		{"no evidence", func(p *Plan) { p.Evidence = nil }},
		{"empty evidence item", func(p *Plan) { p.Evidence = []string{""} }},
		{"past expiry", func(p *Plan) { p.ExpiresAt = now.Add(-time.Minute).Unix() }},
		{"expiry beyond max ttl", func(p *Plan) { p.ExpiresAt = now.Add(MaxTTL + time.Hour).Unix() }},
		{"bad restart mode", func(p *Plan) { p.Restart = Restart{Mode: "later"} }},
		{"scheduled without time", func(p *Plan) { p.Restart = Restart{Mode: RestartScheduled} }},
		{"no success criteria", func(p *Plan) { p.SuccessCriteria = nil }},
		{"no steps", func(p *Plan) { p.Steps = nil }},
		{"duplicate step number", func(p *Plan) { p.Steps[1].N = 1 }},
		{"t3 step", func(p *Plan) { p.Steps[1].Tier = policy.TierT3 }},
		{"missing rollback", func(p *Plan) { p.Steps[1].Rollback = "" }},
		{"t3 command", func(p *Plan) {
			p.Steps[1].Commands = append(p.Steps[1].Commands, Command{Argv: []string{"/usr/bin/rm", "-rf", "/"}})
		}},
		{"unclassified command", func(p *Plan) {
			p.Steps[0].Commands = append(p.Steps[0].Commands, Command{Argv: []string{"/usr/bin/cat", "/etc/hostname"}})
		}},
		{"understated tier", func(p *Plan) {
			p.Steps[1].Tier = policy.TierT0
		}},
		{"t1 command outside plan units", func(p *Plan) {
			p.Steps[1].Commands = []Command{{Tool: "restart_unit", Unit: "postgres.service"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := goodPlan(now)
			tt.mutate(&plan)
			if err := Validate(plan, engine, ctx, now); err == nil {
				t.Fatal("expected validation to fail")
			}
		})
	}
}

func TestPlanActionsAndUnits(t *testing.T) {
	plan := goodPlan(testNow())
	actions := plan.PlanActions()
	if len(actions) != 3 {
		t.Fatalf("got %d actions, want 3 (2 commands + 1 verify)", len(actions))
	}
	units := plan.PlanUnits()
	if len(units) != 1 || units[0] != "nginx.service" {
		t.Fatalf("units = %v, want [nginx.service]", units)
	}
}

func TestSignAndVerifyPlan(t *testing.T) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	now := testNow()
	sub, err := Submit(goodPlan(now), policy.New(), testContext(now), now)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}

	sig, err := Sign(sub.Canonical, id)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifySignature(id.Public(), sub.Canonical, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}

	tampered := append([]byte(nil), sub.Canonical...)
	tampered[len(tampered)-2] ^= 0x01
	if err := VerifySignature(id.Public(), tampered, sig); err == nil {
		t.Fatal("tampered plan must not verify")
	}
}

func TestSchemaMatchesPlanShape(t *testing.T) {
	var schema struct {
		Type       string         `json:"type"`
		Required   []string       `json:"required"`
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal([]byte(Schema), &schema); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if schema.Type != "object" {
		t.Fatalf("schema type = %q", schema.Type)
	}
	// Every required top-level key must exist on Plan, or the model is told to
	// send a field that the planner rejects.
	raw, err := json.Marshal(goodPlan(testNow()))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range schema.Required {
		if _, ok := fields[key]; !ok {
			t.Fatalf("schema requires %q but Plan has no such field", key)
		}
		if _, ok := schema.Properties[key]; !ok {
			t.Fatalf("schema requires %q without describing it", key)
		}
	}
}
