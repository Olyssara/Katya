package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/mcpx"
	"github.com/ClayzaAubert/Katya/internal/policy"
)

type fakeExec struct {
	calls []policy.Action
	fail  bool
}

func (f *fakeExec) Run(_ context.Context, a policy.Action) (Output, error) {
	f.calls = append(f.calls, a)
	if f.fail {
		return Output{}, fmt.Errorf("ssh connection lost")
	}
	return Output{ExitCode: 0, Stdout: []byte("ok")}, nil
}

func investigateCtx() policy.Context {
	return policy.Context{
		Mode:           policy.ModeInvestigate,
		MonitoredUnits: []string{"nginx.service"},
		PlanUnits:      []string{"nginx.service"},
	}
}

func newRegistry(t *testing.T) (*Registry, *fakeExec) {
	t.Helper()
	exec := &fakeExec{}
	return New(policy.New(), exec), exec
}

func TestDefinitionsAreSortedAndControl(t *testing.T) {
	r, _ := newRegistry(t)
	defs := r.Definitions()
	if len(defs) == 0 {
		t.Fatal("no definitions")
	}
	control := map[string]bool{}
	for i, d := range defs {
		control[d.Name] = d.Control
		if i > 0 && defs[i-1].Name >= d.Name {
			t.Fatalf("definitions not sorted: %q before %q", defs[i-1].Name, d.Name)
		}
	}
	for _, name := range []string{"ask_admin", "submit_plan", "no_action_needed", "report"} {
		if !control[name] {
			t.Fatalf("%s must be a control tool", name)
		}
	}
	for _, name := range []string{"unit_status", "journal_query", "restart_unit", "ssh_exec"} {
		if control[name] {
			t.Fatalf("%s must be executable, not control", name)
		}
	}
}

func TestCallExecutesAllowedTool(t *testing.T) {
	r, exec := newRegistry(t)
	res, err := r.Call(context.Background(), "unit_status",
		json.RawMessage(`{"unit":"nginx.service"}`), investigateCtx())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.Executed || !res.Decision.Allow {
		t.Fatalf("result = %+v, want executed and allowed", res)
	}
	if len(exec.calls) != 1 || exec.calls[0].Argv[1] != "status" {
		t.Fatalf("executor calls = %+v", exec.calls)
	}
}

func TestCallRefusesT3AndUnmonitored(t *testing.T) {
	r, exec := newRegistry(t)

	res, err := r.Call(context.Background(), "ssh_exec",
		json.RawMessage(`{"argv":["/usr/bin/rm","-rf","/"]}`), investigateCtx())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.Decision.Allow || res.Executed {
		t.Fatalf("T3 was allowed: %+v", res)
	}

	res, err = r.Call(context.Background(), "unit_status",
		json.RawMessage(`{"unit":"sshd.service"}`), investigateCtx())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.Decision.Allow || res.Executed {
		t.Fatalf("unmonitored unit was allowed: %+v", res)
	}
	if len(exec.calls) != 0 {
		t.Fatalf("executor must not run denied actions: %+v", exec.calls)
	}
}

func TestCallRejectsBadInput(t *testing.T) {
	r, exec := newRegistry(t)
	tests := []struct {
		name string
		tool string
		args string
	}{
		{"unknown tool", "nope", `{}`},
		{"unknown field", "unit_status", `{"unit":"nginx.service","extra":1}`},
		{"missing unit", "unit_status", `{}`},
		{"flag injection since", "journal_query", `{"unit":"nginx.service","since":"--vacuum-time=1d"}`},
		{"flag injection grep", "journal_query", `{"unit":"nginx.service","grep":"-x"}`},
		{"control char", "journal_query", `{"unit":"nginx.service","grep":"a\nb"}`},
		{"bad config binary", "config_test", `{"binary":"bash"}`},
		{"empty argv", "ssh_exec", `{"argv":[]}`},
		{"malformed json", "read_file", `{`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := r.Call(context.Background(), tt.tool, json.RawMessage(tt.args), investigateCtx()); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	if len(exec.calls) != 0 {
		t.Fatalf("executor ran despite invalid input: %+v", exec.calls)
	}
}

func TestControlToolsNeverExecute(t *testing.T) {
	r, exec := newRegistry(t)
	for _, name := range []string{"ask_admin", "submit_plan", "no_action_needed", "report"} {
		res, err := r.Call(context.Background(), name, json.RawMessage(`{"text":"hi"}`), investigateCtx())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !res.Control || res.Executed {
			t.Fatalf("%s = %+v, want control and not executed", name, res)
		}
	}
	if len(exec.calls) != 0 {
		t.Fatal("control tools must not reach the executor")
	}
}

type fakeMCP struct {
	calls []string
	out   string
	err   error
}

func (f *fakeMCP) CallTool(_ context.Context, name string, args json.RawMessage) (string, error) {
	f.calls = append(f.calls, name+" "+string(args))
	return f.out, f.err
}

func TestMCPTools(t *testing.T) {
	reg, exec := newRegistry(t)
	mcp := &fakeMCP{out: "mcp result"}
	defs := []mcpx.Tool{
		{Name: "echo", Description: "Echo"},
		{Name: "restart", Description: "Restart"},
		{Name: ""},
	}
	if err := reg.RegisterMCP("srv", defs, mcp); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.RegisterMCP("srv", defs, mcp); err != nil {
		t.Fatalf("second register: %v", err)
	}
	pctx := investigateCtx()
	pctx.MCPToolTiers = map[string]policy.Tier{"mcp.srv.echo": policy.TierT0}

	res, err := reg.Call(context.Background(), "mcp.srv.echo", json.RawMessage(`{"x":1}`), pctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.Executed || string(res.Output.Stdout) != "mcp result" {
		t.Fatalf("result = %+v", res)
	}
	if len(mcp.calls) != 1 || mcp.calls[0] != `echo {"x":1}` {
		t.Fatalf("mcp calls = %v", mcp.calls)
	}
	if len(exec.calls) != 0 {
		t.Fatal("MCP tools must not reach the SSH executor")
	}

	res, err = reg.Call(context.Background(), "mcp.srv.restart", json.RawMessage(`{}`), pctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.Executed || res.Decision.Allow {
		t.Fatalf("unmapped T1 tool executed in investigate: %+v", res)
	}
	if len(mcp.calls) != 1 {
		t.Fatal("a refused MCP tool still ran")
	}

	big := json.RawMessage(`{"x":"` + strings.Repeat("a", maxMCPArgs) + `"}`)
	if _, err := reg.Call(context.Background(), "mcp.srv.echo", big, pctx); err == nil {
		t.Fatal("expected oversized arguments to be rejected")
	}
	if err := reg.RegisterMCP("", defs, mcp); err == nil {
		t.Fatal("expected an empty server name to fail")
	}
	if err := reg.RegisterMCP("srv", defs, nil); err == nil {
		t.Fatal("expected a nil caller to fail")
	}
}

type fakeSkillLoader struct {
	content string
	err     error
	names   []string
}

func (f *fakeSkillLoader) Load(_ context.Context, name string) (string, error) {
	f.names = append(f.names, name)
	return f.content, f.err
}

func TestLoadSkillTool(t *testing.T) {
	reg, exec := newRegistry(t)
	loader := &fakeSkillLoader{content: "# Skill: alpha\n\nprocedure"}
	if err := reg.RegisterSkillLoader(loader); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := reg.RegisterSkillLoader(loader); err != nil {
		t.Fatalf("second register: %v", err)
	}

	res, err := reg.Call(context.Background(), "load_skill", json.RawMessage(`{"name":"alpha"}`), investigateCtx())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.Local || res.Executed || string(res.Payload) != loader.content {
		t.Fatalf("result = %+v", res)
	}
	if len(loader.names) != 1 || loader.names[0] != "alpha" {
		t.Fatalf("loader calls = %v", loader.names)
	}
	if len(exec.calls) != 0 {
		t.Fatal("load_skill must not reach the executor")
	}

	if _, err := reg.Call(context.Background(), "load_skill", json.RawMessage(`{}`), investigateCtx()); err == nil {
		t.Fatal("expected a missing name to fail")
	}
	if _, err := reg.Call(context.Background(), "load_skill", json.RawMessage(`{"name":"alpha","x":1}`), investigateCtx()); err == nil {
		t.Fatal("expected an unknown field to fail")
	}

	loader.err = fmt.Errorf("unknown skill")
	if _, err := reg.Call(context.Background(), "load_skill", json.RawMessage(`{"name":"alpha"}`), investigateCtx()); err == nil {
		t.Fatal("expected the loader error to propagate")
	}
	if err := reg.RegisterSkillLoader(nil); err == nil {
		t.Fatal("expected a nil loader to fail")
	}
}

func TestExecutorErrorIsReported(t *testing.T) {
	r, exec := newRegistry(t)
	exec.fail = true
	if _, err := r.Call(context.Background(), "unit_status",
		json.RawMessage(`{"unit":"nginx.service"}`), investigateCtx()); err == nil {
		t.Fatal("expected executor error to propagate")
	}
}
func TestSubmitPlanAdvertisesSchema(t *testing.T) {
	r, _ := newRegistry(t)
	for _, d := range r.Definitions() {
		if d.Name != "submit_plan" {
			continue
		}
		var schema struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal([]byte(d.Parameters), &schema); err != nil {
			t.Fatalf("submit_plan parameters are not valid JSON: %v", err)
		}
		if len(schema.Properties) == 0 {
			t.Fatal("submit_plan must advertise the plan schema")
		}
		return
	}
	t.Fatal("submit_plan is not registered")
}
