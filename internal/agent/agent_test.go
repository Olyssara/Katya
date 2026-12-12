package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/llm"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/tools"
)

type fakeChat struct {
	responses []llm.Response
	requests  []llm.Request
	err       error
}

func (f *fakeChat) Chat(_ context.Context, req llm.Request) (llm.Response, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return llm.Response{}, f.err
	}
	if len(f.responses) == 0 {
		return llm.Response{}, fmt.Errorf("fake chat ran out of scripted responses")
	}
	resp := f.responses[0]
	f.responses = f.responses[1:]
	return resp, nil
}

type fakeExec struct {
	calls  []policy.Action
	output tools.Output
}

func (f *fakeExec) Run(_ context.Context, a policy.Action) (tools.Output, error) {
	f.calls = append(f.calls, a)
	if f.output.Stdout != nil || f.output.Stderr != nil || f.output.ExitCode != 0 {
		return f.output, nil
	}
	return tools.Output{ExitCode: 0, Stdout: []byte("active")}, nil
}

func toolCall(id, name, args string) llm.ToolCall {
	return llm.ToolCall{ID: id, Type: "function", Function: llm.FunctionCall{Name: name, Arguments: args}}
}

func newConfig(chat *fakeChat, exec *fakeExec) Config {
	return Config{
		Chat: chat,
		Tools: tools.New(policy.New(), exec),
		PolicyContext: policy.Context{
			Mode:           policy.ModeInvestigate,
			MonitoredUnits: []string{"nginx.service"},
		},
		SystemPrompt: "you are Katya",
	}
}

func TestRunExecutesToolThenFinishes(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("call_1", "unit_status", `{"unit":"nginx.service"}`),
		}}},
		{Message: llm.Message{Role: "assistant", Content: "nginx is active"}},
	}}
	exec := &fakeExec{}
	result, err := Run(context.Background(), newConfig(chat, exec), "check nginx")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.Final != "nginx is active" || result.Steps != 2 {
		t.Fatalf("result = %+v", result)
	}
	if len(exec.calls) != 1 {
		t.Fatalf("executor calls = %+v", exec.calls)
	}
	// The tool result must be fed back to the model.
	last := chat.requests[1].Messages
	found := false
	for _, m := range last {
		if m.Role == "tool" && m.ToolCallID == "call_1" && strings.Contains(m.Content, "active") {
			found = true
		}
	}
	if !found {
		t.Fatalf("tool result missing from the second request: %+v", last)
	}
	if len(chat.requests[0].Tools) == 0 {
		t.Fatal("tool definitions were not sent to the model")
	}
}

func TestRunStopsOnControlTools(t *testing.T) {
	tests := []struct {
		name string
		call llm.ToolCall
		want func(Result) bool
	}{
		{"submit_plan", toolCall("c1", "submit_plan", `{"root_cause":"x"}`),
			func(r Result) bool { return string(r.Plan) == `{"root_cause":"x"}` }},
		{"ask_admin", toolCall("c2", "ask_admin", `{"question":"continue?"}`),
			func(r Result) bool { return r.Question == "continue?" }},
		{"report", toolCall("c3", "report", `{"summary":"fixed"}`),
			func(r Result) bool { return r.Final == "fixed" }},
		{"no_action_needed", toolCall("c4", "no_action_needed", `{"summary":"unit is healthy"}`),
			func(r Result) bool { return r.NoAction && r.Final == "unit is healthy" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chat := &fakeChat{responses: []llm.Response{
				{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{tt.call}}},
			}}
			exec := &fakeExec{}
			result, err := Run(context.Background(), newConfig(chat, exec), "go")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if !tt.want(result) {
				t.Fatalf("result = %+v", result)
			}
			if len(chat.requests) != 1 {
				t.Fatalf("made %d requests, want 1 (control tool must end the loop)", len(chat.requests))
			}
			if len(exec.calls) != 0 {
				t.Fatalf("control tool reached the executor: %+v", exec.calls)
			}
		})
	}
}

func TestRunFeedsPolicyRefusalBack(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("call_1", "restart_unit", `{"unit":"nginx.service"}`),
		}}},
		{Message: llm.Message{Role: "assistant", Content: "cannot restart in investigate mode"}},
	}}
	exec := &fakeExec{}
	if _, err := Run(context.Background(), newConfig(chat, exec), "restart nginx"); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(exec.calls) != 0 {
		t.Fatal("a refused action must not reach the executor")
	}
	toolMsg := chat.requests[1].Messages[len(chat.requests[1].Messages)-1]
	if !strings.Contains(toolMsg.Content, "refused by policy") {
		t.Fatalf("refusal not fed back: %q", toolMsg.Content)
	}
}

func TestRunUnknownToolAndBadArgsAreFedBack(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("call_1", "nope", `{}`),
			toolCall("call_2", "unit_status", `{"unit":"nginx.service","extra":1}`),
		}}},
		{Message: llm.Message{Role: "assistant", Content: "done"}},
	}}
	exec := &fakeExec{}
	if _, err := Run(context.Background(), newConfig(chat, exec), "x"); err != nil {
		t.Fatalf("run: %v", err)
	}
	msgs := chat.requests[1].Messages
	var errors int
	for _, m := range msgs {
		if m.Role == "tool" && strings.HasPrefix(m.Content, "error:") {
			errors++
		}
	}
	if errors != 2 {
		t.Fatalf("got %d error results, want 2: %+v", errors, msgs)
	}
}

func TestRunRedactsToolOutput(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("call_1", "unit_status", `{"unit":"nginx.service"}`),
		}}},
		{Message: llm.Message{Role: "assistant", Content: "done"}},
	}}
	exec := &fakeExec{output: tools.Output{
		ExitCode: 0,
		Stdout:   []byte("config: password=hunter2"),
	}}
	if _, err := Run(context.Background(), newConfig(chat, exec), "check"); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, m := range chat.requests[1].Messages {
		if strings.Contains(m.Content, "hunter2") {
			t.Fatalf("secret reached the model: %q", m.Content)
		}
	}
}

type fakeLocalSkillLoader struct {
	content string
}

func (f fakeLocalSkillLoader) Load(_ context.Context, _ string) (string, error) {
	return f.content, nil
}

func TestRunFeedsLocalToolResult(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("call_1", "load_skill", `{"name":"alpha"}`),
		}}},
		{Message: llm.Message{Role: "assistant", Content: "followed the skill"}},
	}}
	registry := tools.New(policy.New(), &fakeExec{})
	if err := registry.RegisterSkillLoader(fakeLocalSkillLoader{content: "# Skill: alpha\n\nprocedure"}); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Chat:          chat,
		Tools:         registry,
		PolicyContext: policy.Context{Mode: policy.ModeInvestigate},
		SystemPrompt:  "prompt",
	}
	if _, err := Run(context.Background(), cfg, "investigate"); err != nil {
		t.Fatalf("run: %v", err)
	}
	last := chat.requests[1].Messages
	toolMsg := last[len(last)-1]
	if toolMsg.Role != "tool" || !strings.Contains(toolMsg.Content, "procedure") {
		t.Fatalf("local tool result not fed back: %+v", toolMsg)
	}
}

func TestRunFeedsPlanRejectionBack(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("c1", "submit_plan", `{"root_cause":"bad"}`),
		}}},
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{
			toolCall("c2", "no_action_needed", `{"summary":"nothing safe to do"}`),
		}}},
	}}
	cfg := newConfig(chat, &fakeExec{})
	var rejected int
	cfg.ValidatePlan = func(json.RawMessage) error {
		rejected++
		return fmt.Errorf("step 1 is forbidden")
	}
	result, err := Run(context.Background(), cfg, "go")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if rejected != 1 {
		t.Fatalf("validator calls = %d, want 1", rejected)
	}
	if !result.NoAction || result.Plan != nil {
		t.Fatalf("result = %+v, want the follow-up no-action conclusion", result)
	}
	last := chat.requests[1].Messages[len(chat.requests[1].Messages)-1]
	if last.Role != "tool" || !strings.Contains(last.Content, "plan rejected") {
		t.Fatalf("rejection not fed back: %+v", last)
	}
}

func TestRunStepBudget(t *testing.T) {
	chat := &fakeChat{responses: []llm.Response{
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{toolCall("c", "unit_status", `{"unit":"nginx.service"}`)}}},
		{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{toolCall("d", "unit_status", `{"unit":"nginx.service"}`)}}},
	}}
	cfg := newConfig(chat, &fakeExec{})
	cfg.MaxSteps = 2
	if _, err := Run(context.Background(), cfg, "loop"); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("err = %v, want step budget exhaustion", err)
	}
}

func TestRunPropagatesChatError(t *testing.T) {
	chat := &fakeChat{err: fmt.Errorf("provider down")}
	if _, err := Run(context.Background(), newConfig(chat, &fakeExec{}), "x"); err == nil {
		t.Fatal("expected the chat error to propagate")
	}
}

func TestRunRejectsNilDependencies(t *testing.T) {
	if _, err := Run(context.Background(), Config{}, "x"); err == nil {
		t.Fatal("expected nil chat client to fail")
	}
	chat := &fakeChat{}
	if _, err := Run(context.Background(), Config{Chat: chat}, "x"); err == nil {
		t.Fatal("expected nil tool registry to fail")
	}
}

func TestToolDefinitionsShape(t *testing.T) {
	defs := toolDefinitions(tools.New(policy.New(), &fakeExec{}))
	if len(defs) == 0 {
		t.Fatal("no tool definitions")
	}
	for _, d := range defs {
		if d.Type != "function" || d.Function.Name == "" {
			t.Fatalf("bad definition: %+v", d)
		}
		var schema map[string]any
		if err := json.Unmarshal(d.Function.Parameters, &schema); err != nil || schema["type"] != "object" {
			t.Fatalf("bad parameters schema: %s", d.Function.Parameters)
		}
		if d.Function.Name == "submit_plan" {
			if _, ok := schema["properties"]; !ok {
				t.Fatalf("submit_plan schema lost its properties: %s", d.Function.Parameters)
			}
		}
	}
}
