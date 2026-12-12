package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/llm"
	"github.com/ClayzaAubert/Katya/internal/mcpx"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/skills"
	"github.com/ClayzaAubert/Katya/internal/sshx"
	"github.com/ClayzaAubert/Katya/internal/store"
)

type fakeChat struct {
	responses []llm.Response
	requests  []llm.Request
}

func (f *fakeChat) Chat(_ context.Context, req llm.Request) (llm.Response, error) {
	f.requests = append(f.requests, req)
	if len(f.responses) == 0 {
		return llm.Response{}, fmt.Errorf("fake chat ran out of responses")
	}
	resp := f.responses[0]
	f.responses = f.responses[1:]
	return resp, nil
}

type fakeRunner struct {
	calls []policy.Action
}

func (f *fakeRunner) RunAction(_ context.Context, a policy.Action, _ sshx.Limits) (sshx.Output, error) {
	f.calls = append(f.calls, a)
	return sshx.Output{ExitCode: 0, Stdout: []byte("unit is active")}, nil
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func sealSetting(t *testing.T, db *sql.DB, mk []byte, key, value string) {
	t.Helper()
	blob, err := secrets.SealSecret(mk, secrets.SettingID(key), secrets.SettingAAD(key), []byte(value))
	if err != nil {
		t.Fatalf("seal setting: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO settings(key, value_enc, updated_at) VALUES (?, ?, ?)`,
		key, blob, time.Now().Unix()); err != nil {
		t.Fatalf("insert setting: %v", err)
	}
}

func sealSecret(t *testing.T, db *sql.DB, mk []byte, kind string, value []byte) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO secrets(kind, envelope, key_version, created_at) VALUES (?, ?, 1, ?)`,
		kind, []byte{}, time.Now().Unix())
	if err != nil {
		t.Fatalf("insert secret: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := secrets.SealSecret(mk, secrets.SecretID(id), secrets.SecretAAD(id), value)
	if err != nil {
		t.Fatalf("seal secret: %v", err)
	}
	if _, err := db.Exec(`UPDATE secrets SET envelope = ? WHERE id = ?`, blob, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func validPlan(now time.Time) planner.Plan {
	return planner.Plan{
		Timeline:  planner.Timeline{FirstSeen: now.Add(-time.Hour).Unix()},
		RootCause: "nginx vhost syntax error",
		Evidence:  []string{"journalctl: invalid directive"},
		Steps: []planner.Step{
			{N: 1, Tier: policy.TierT0, Commands: []planner.Command{
				{Argv: []string{"/usr/bin/systemctl", "status", "nginx.service"}},
			}},
			{N: 2, Tier: policy.TierT1, Commands: []planner.Command{
				{Tool: "restart_unit", Unit: "nginx.service"},
			}, Rollback: "restore backup and restart"},
		},
		Restart:         planner.Restart{Mode: planner.RestartNow},
		Risk:            "brief downtime",
		SuccessCriteria: []string{"nginx active"},
		ExpiresAt:       now.Add(time.Hour).Unix(),
	}
}

type investigationFixture struct {
	deps       InvestigateDeps
	incidentID string
	runner     *fakeRunner
	chat       *fakeChat
	identity   *pqcrypto.Identity
	gotServer  ServerTarget
	gotCred    []byte
	gotLLM     []string
}

func setupInvestigation(t *testing.T, responses []llm.Response) *investigationFixture {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "katya.db"), testMigrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	vault, _, err := secrets.New([]byte("test-passphrase"))
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	blob, err := vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	mk, err := secrets.Unlock(blob, []byte("test-passphrase"))
	if err != nil {
		t.Fatalf("unlock vault: %v", err)
	}
	t.Cleanup(func() { clear(mk) })

	sealSetting(t, db, mk, "llm.base_url", "http://llm.example.invalid/v1")
	sealSetting(t, db, mk, "llm.model", "test-model")
	sealSetting(t, db, mk, "llm.api_key", "sk-test")
	credential := []byte("FAKE-SSH-PRIVATE-KEY")
	sshSecretID := sealSecret(t, db, mk, "ssh_key", credential)

	now := time.Now()
	res, err := db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, secret_id, host_key_fp, sudo_mode, created_at)
		VALUES ('s1', '127.0.0.1', 'katya', 'key', ?, 'SHA256:test', 'dedicated', ?)`, sshSecretID, now.Unix())
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}
	serverID, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO services(server_id, unit, monitored) VALUES (?, 'nginx.service', 1)`, serverID)
	if err != nil {
		t.Fatalf("insert service: %v", err)
	}
	serviceID, _ := res.LastInsertId()
	incidentID := "01JINCIDENT"
	if _, err := db.Exec(`INSERT INTO incidents(id, service_id, fingerprint, severity, state, first_seen, last_seen)
		VALUES (?, ?, 'fp', 'high', 'TRIAGE', ?, ?)`, incidentID, serviceID, now.Unix(), now.Unix()); err != nil {
		t.Fatalf("insert incident: %v", err)
	}

	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fakeChat := &fakeChat{responses: responses}
	runner := &fakeRunner{}
	fixture := &investigationFixture{
		incidentID: incidentID,
		runner:     runner,
		chat:       fakeChat,
		identity:   identity,
	}
	fixture.deps = InvestigateDeps{
		DB:       db,
		MK:       mk,
		Engine:   policy.New(),
		Identity: identity,
		SSH: func(_ context.Context, server ServerTarget, cred []byte) (ActionRunner, io.Closer, error) {
			fixture.gotServer = server
			fixture.gotCred = append([]byte(nil), cred...)
			return runner, nopCloser{}, nil
		},
		Chat: func(providers []llm.Provider) llm.Client {
			if len(providers) > 0 {
				first := providers[0]
				fixture.gotLLM = []string{first.BaseURL, first.Model, first.APIKey}
			}
			return fakeChat
		},
		Now: func() time.Time { return now },
	}
	return fixture
}

type fakeNotifier struct {
	calls []string
	err   error
}

func (f *fakeNotifier) NotifyPlan(_ context.Context, planID, hash, server, unit, rootCause string, expiresAt int64) error {
	f.calls = append(f.calls, fmt.Sprintf("%s|%s|%s|%s|%s|%d", planID, hash, server, unit, rootCause, expiresAt))
	return f.err
}

func planToolCall(t *testing.T, plan planner.Plan) llm.ToolCall {
	t.Helper()
	args, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return llm.ToolCall{ID: "call_plan", Type: "function",
		Function: llm.FunctionCall{Name: "submit_plan", Arguments: string(args)}}
}

func TestDefaultFactories(t *testing.T) {
	chat := defaultChatFactory([]llm.Provider{
		{Name: "primary", BaseURL: "http://llm.example.invalid/v1", Model: "model-x", APIKey: "key-y"},
		{Name: "backup", BaseURL: "http://llm2.example.invalid/v1", Model: "model-z"},
	})
	multi, ok := chat.(*llm.MultiClient)
	if !ok {
		t.Fatalf("chat = %T, want *llm.MultiClient", chat)
	}
	if multi.Len() != 2 {
		t.Fatalf("providers = %d, want 2", multi.Len())
	}

	if _, _, err := defaultSSHFactory(context.Background(),
		ServerTarget{Host: "127.0.0.1", Port: 22, AuthMethod: "key"}, []byte("not a key")); err == nil {
		t.Fatal("expected an invalid private key to fail")
	}
	if _, _, err := defaultSSHFactory(context.Background(),
		ServerTarget{AuthMethod: "bogus"}, nil); err == nil {
		t.Fatal("expected an unsupported auth method to fail")
	}
}

func TestInvestigateStoresSignedPlan(t *testing.T) {
	now := time.Now()
	plan := validPlan(now)
	fixture := setupInvestigation(t, []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "call_status", Type: "function",
				Function: llm.FunctionCall{Name: "unit_status", Arguments: `{"unit":"nginx.service"}`}},
		}}},
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, plan)}}},
	})

	notifier := &fakeNotifier{}
	fixture.deps.Notify = notifier
	planID, err := Investigate(context.Background(), fixture.deps, fixture.incidentID)
	if err != nil {
		t.Fatalf("investigate: %v", err)
	}
	if planID == "" {
		t.Fatal("empty plan id")
	}
	if len(notifier.calls) != 1 {
		t.Fatalf("notifier calls = %v, want 1", notifier.calls)
	}
	for _, want := range []string{planID, "127.0.0.1", "nginx.service", "nginx vhost syntax error"} {
		if !strings.Contains(notifier.calls[0], want) {
			t.Fatalf("notification %q missing %q", notifier.calls[0], want)
		}
	}
	if len(fixture.runner.calls) != 1 || fixture.runner.calls[0].Tool != "unit_status" {
		t.Fatalf("runner calls = %+v", fixture.runner.calls)
	}
	if fixture.gotServer.Host != "127.0.0.1" || fixture.gotServer.HostKeyFP != "SHA256:test" {
		t.Fatalf("server target = %+v", fixture.gotServer)
	}
	if string(fixture.gotCred) != "FAKE-SSH-PRIVATE-KEY" {
		t.Fatalf("credential = %q", fixture.gotCred)
	}
	if len(fixture.gotLLM) != 3 || fixture.gotLLM[0] != "http://llm.example.invalid/v1" ||
		fixture.gotLLM[1] != "test-model" || fixture.gotLLM[2] != "sk-test" {
		t.Fatalf("LLM settings = %v", fixture.gotLLM)
	}

	var (
		body, hash string
		sig        []byte
		status     string
		version    int
	)
	if err := fixture.deps.DB.QueryRow(
		`SELECT body_json, hash, signature, status, version FROM plans WHERE id = ?`, planID,
	).Scan(&body, &hash, &sig, &status, &version); err != nil {
		t.Fatalf("read stored plan: %v", err)
	}
	if status != "pending" || version != 1 {
		t.Fatalf("status = %q, version = %d", status, version)
	}

	var stored planner.Plan
	if err := json.Unmarshal([]byte(body), &stored); err != nil {
		t.Fatalf("decode stored plan: %v", err)
	}
	wantHash, err := planner.Hash(stored)
	if err != nil {
		t.Fatal(err)
	}
	if hash != wantHash {
		t.Fatalf("stored hash = %q, want %q", hash, wantHash)
	}
	if err := planner.VerifySignature(fixture.identity.Public(), []byte(body), sig); err != nil {
		t.Fatalf("stored plan signature does not verify: %v", err)
	}
}

func TestInvestigateNoActionNeeded(t *testing.T) {
	fixture := setupInvestigation(t, []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "c1", Type: "function",
				Function: llm.FunctionCall{Name: "no_action_needed", Arguments: `{"summary":"unit is active, no change needed"}`}},
		}}},
	})
	notifier := &fakeNotifier{}
	fixture.deps.Notify = notifier

	planID, err := Investigate(context.Background(), fixture.deps, fixture.incidentID)
	if err != nil {
		t.Fatalf("investigate: %v", err)
	}
	if planID != "" {
		t.Fatalf("plan id = %q, want none", planID)
	}
	if len(notifier.calls) != 0 {
		t.Fatalf("notifier calls = %v, want none", notifier.calls)
	}
	var count int
	if err := fixture.deps.DB.QueryRow(`SELECT COUNT(*) FROM plans`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("stored %d plans for a no-action investigation", count)
	}
}

func TestDecodePlan(t *testing.T) {
	raw, err := json.Marshal(validPlan(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodePlan(raw); err != nil {
		t.Fatalf("direct plan: %v", err)
	}
	if _, err := decodePlan([]byte(`{"plan":` + string(raw) + `}`)); err != nil {
		t.Fatalf("wrapped plan: %v", err)
	}
	for _, bad := range []string{
		`{"root_cause":"x","surprise":1}`,
		`{"plan":{"plan":` + string(raw) + `}}`,
		`{"note":"no plan here"}`,
	} {
		if _, err := decodePlan([]byte(bad)); err == nil {
			t.Fatalf("accepted an invalid plan: %s", bad)
		}
	}
}

type fakeToolSkillLoader struct {
	content string
	err     error
	names   []string
}

func (f *fakeToolSkillLoader) Load(_ context.Context, name string) (string, error) {
	f.names = append(f.names, name)
	return f.content, f.err
}

func TestInvestigateLoadsSkill(t *testing.T) {
	now := time.Now()
	fixture := setupInvestigation(t, []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "call_skill", Type: "function",
				Function: llm.FunctionCall{Name: "load_skill", Arguments: `{"name":"nginx-recovery"}`}},
		}}},
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, validPlan(now))}}},
	})
	loader := &fakeToolSkillLoader{content: "# Skill: nginx-recovery\n\ncheck nginx -t"}
	fixture.deps.Skills = loader

	planID, err := Investigate(context.Background(), fixture.deps, fixture.incidentID)
	if err != nil {
		t.Fatalf("investigate: %v", err)
	}
	if planID == "" {
		t.Fatal("no plan stored")
	}
	if len(loader.names) != 1 || loader.names[0] != "nginx-recovery" {
		t.Fatalf("loader calls = %v", loader.names)
	}
	found := false
	for _, m := range fixture.chat.requests[1].Messages {
		if strings.Contains(m.Content, "check nginx -t") {
			found = true
		}
	}
	if !found {
		t.Fatal("skill content was not fed back to the model")
	}
}

type fakeMCPCaller struct {
	calls []string
}

func (f *fakeMCPCaller) CallTool(_ context.Context, name string, args json.RawMessage) (string, error) {
	f.calls = append(f.calls, name+" "+string(args))
	return "mcp output", nil
}

func TestInvestigateExposesMCPTools(t *testing.T) {
	now := time.Now()
	fixture := setupInvestigation(t, []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "c1", Type: "function",
				Function: llm.FunctionCall{Name: "mcp.srv.echo", Arguments: `{"x":1}`}},
		}}},
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, validPlan(now))}}},
	})
	caller := &fakeMCPCaller{}
	fixture.deps.MCP = []MCPRegistration{{
		Server: "srv",
		Tools:  []mcpx.Tool{{Name: "echo", Description: "Echo"}},
		Caller: caller,
		Tiers:  map[string]policy.Tier{"mcp.srv.echo": policy.TierT0},
	}}
	if _, err := Investigate(context.Background(), fixture.deps, fixture.incidentID); err != nil {
		t.Fatalf("investigate: %v", err)
	}
	if len(caller.calls) != 1 || !strings.HasPrefix(caller.calls[0], "echo ") {
		t.Fatalf("MCP calls = %v", caller.calls)
	}
}

func TestSkillToolLoader(t *testing.T) {
	fixture := setupInvestigation(t, nil)
	loader := skillToolLoader{loader: skills.NewLoader(filepath.Join("..", "..", "skills")), db: fixture.deps.DB}
	ctx := context.Background()

	out, err := loader.Load(ctx, "nginx-recovery")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !strings.Contains(out, "# Skill: nginx-recovery") || !strings.Contains(out, "## Investigate") {
		t.Fatalf("skill content = %q", out)
	}
	if _, err := loader.Load(ctx, "does-not-exist"); err == nil {
		t.Fatal("expected an unknown skill to fail")
	}
	if _, err := fixture.deps.DB.Exec(
		`INSERT INTO skills(name, path, enabled) VALUES ('nginx-recovery', 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(ctx, "nginx-recovery"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("err = %v, want disabled", err)
	}
}

func TestInvestigateSurvivesNotifierFailure(t *testing.T) {
	now := time.Now()
	fixture := setupInvestigation(t, []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, validPlan(now))}}},
	})
	fixture.deps.Notify = &fakeNotifier{err: fmt.Errorf("telegram down")}
	if _, err := Investigate(context.Background(), fixture.deps, fixture.incidentID); err != nil {
		t.Fatalf("a notification failure must not fail the investigation: %v", err)
	}
}

func TestInvestigateRefusals(t *testing.T) {
	now := time.Now()

	t.Run("forbidden plan", func(t *testing.T) {
		plan := validPlan(now)
		plan.Steps[1].Commands = append(plan.Steps[1].Commands,
			planner.Command{Argv: []string{"/usr/bin/rm", "-rf", "/"}})
		fixture := setupInvestigation(t, []llm.Response{
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, plan)}}},
		})
		if _, err := Investigate(context.Background(), fixture.deps, fixture.incidentID); err == nil {
			t.Fatal("expected a forbidden plan to be rejected")
		}
		var plans int
		if err := fixture.deps.DB.QueryRow(`SELECT COUNT(*) FROM plans`).Scan(&plans); err != nil {
			t.Fatal(err)
		}
		if plans != 0 {
			t.Fatal("a rejected plan must not be stored")
		}
	})

	t.Run("no plan submitted", func(t *testing.T) {
		fixture := setupInvestigation(t, []llm.Response{
			{Message: llm.Message{Role: "assistant", Content: "nothing to do"}},
		})
		if _, err := Investigate(context.Background(), fixture.deps, fixture.incidentID); err == nil {
			t.Fatal("expected an error when the agent submits no plan")
		}
	})

	t.Run("expired plan", func(t *testing.T) {
		plan := validPlan(now)
		plan.ExpiresAt = now.Add(-time.Minute).Unix()
		fixture := setupInvestigation(t, []llm.Response{
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{planToolCall(t, plan)}}},
		})
		if _, err := Investigate(context.Background(), fixture.deps, fixture.incidentID); err == nil {
			t.Fatal("expected an expired plan to be rejected")
		}
	})

	t.Run("missing dependencies", func(t *testing.T) {
		fixture := setupInvestigation(t, nil)
		bad := fixture.deps
		bad.Identity = nil
		if _, err := Investigate(context.Background(), bad, fixture.incidentID); err == nil {
			t.Fatal("expected nil identity to be rejected")
		}
		bad = fixture.deps
		bad.SSH = nil
		if _, err := Investigate(context.Background(), bad, fixture.incidentID); err == nil {
			t.Fatal("expected nil SSH factory to be rejected")
		}
	})

	t.Run("unknown incident", func(t *testing.T) {
		fixture := setupInvestigation(t, nil)
		if _, err := Investigate(context.Background(), fixture.deps, "missing"); err == nil {
			t.Fatal("expected an unknown incident to fail")
		}
	})
}
