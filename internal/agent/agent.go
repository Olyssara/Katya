// Package agent is the LLM loop: it sends messages and tool definitions to the
// model, routes requested tool calls through the policy-gated registry, and
// stops on a plan, a question, a no-action conclusion, a report or the step budget.
// See docs/agent.md §2-§3.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/llm"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/tools"
)

// DefaultMaxSteps matches docs/agent.md §9.
const DefaultMaxSteps = 40

// Config wires the loop.
type Config struct {
	Chat          llm.Client
	Tools         *tools.Registry
	PolicyContext policy.Context
	MaxSteps      int
	SystemPrompt  string
	// ValidatePlan checks a submitted plan before the loop ends. A rejection
	// is fed back to the model like a tool refusal so it can adapt.
	ValidatePlan func(json.RawMessage) error
}

// Result is the loop outcome. Exactly one of Final, Plan, Question is set;
// NoAction marks an explicit "nothing to change" conclusion.
type Result struct {
	Final    string
	Plan     json.RawMessage
	Question string
	NoAction bool
	Steps    int
	Messages []llm.Message
}

// Run drives the model until it stops requesting tools or a control tool ends
// the loop.
func Run(ctx context.Context, cfg Config, userMessage string) (Result, error) {
	if cfg.Chat == nil {
		return Result{}, fmt.Errorf("agent: nil chat client")
	}
	if cfg.Tools == nil {
		return Result{}, fmt.Errorf("agent: nil tool registry")
	}
	maxSteps := cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}

	messages := []llm.Message{
		{Role: "system", Content: cfg.SystemPrompt},
		{Role: "user", Content: userMessage},
	}
	toolDefs := toolDefinitions(cfg.Tools)
	for step := 1; step <= maxSteps; step++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		llmStart := time.Now()
		resp, err := cfg.Chat.Chat(ctx, llm.Request{Messages: messages, Tools: toolDefs})
		slog.Info("agent llm call", "step", step, "duration", time.Since(llmStart),
			"tool_calls", len(resp.Message.ToolCalls), "failed", err != nil)
		if err != nil {
			return Result{}, fmt.Errorf("agent: chat: %w", err)
		}
		messages = append(messages, resp.Message)
		if len(resp.Message.ToolCalls) == 0 {
			return Result{Final: resp.Message.Content, Steps: step, Messages: messages}, nil
		}
		for _, call := range resp.Message.ToolCalls {
			toolStart := time.Now()
			payload, control, done, err := dispatch(ctx, cfg, call)
			slog.Info("agent tool call", "step", step, "tool", call.Function.Name,
				"duration", time.Since(toolStart), "failed", err != nil)
			if err != nil {
				// Tool errors are fed back to the model, not fatal.
				messages = append(messages, llm.Message{
					Role: "tool", ToolCallID: call.ID,
					Content: "error: " + err.Error(),
				})
				continue
			}
			if control {
				result := Result{Steps: step, Messages: messages}
				switch call.Function.Name {
				case "submit_plan":
					if cfg.ValidatePlan != nil {
						if err := cfg.ValidatePlan(json.RawMessage(payload)); err != nil {
							slog.Info("agent plan rejected", "step", step, "reason", err)
							messages = append(messages, llm.Message{
								Role: "tool", ToolCallID: call.ID,
								Content: "error: plan rejected: " + err.Error(),
							})
							continue
						}
					}
					result.Plan = json.RawMessage(payload)
				case "ask_admin":
					var q struct {
						Question string `json:"question"`
					}
					_ = json.Unmarshal([]byte(payload), &q)
					result.Question = q.Question
				case "report":
					var rep struct {
						Summary string `json:"summary"`
					}
					_ = json.Unmarshal([]byte(payload), &rep)
					result.Final = rep.Summary
				case "no_action_needed":
					var na struct {
						Summary string `json:"summary"`
					}
					_ = json.Unmarshal([]byte(payload), &na)
					result.Final = na.Summary
					result.NoAction = true
				}
				if done {
					return result, nil
				}
			}
			messages = append(messages, llm.Message{
				Role: "tool", ToolCallID: call.ID, Content: payload,
			})
		}
	}
	return Result{}, fmt.Errorf("agent: step budget of %d exhausted", maxSteps)
}

func dispatch(ctx context.Context, cfg Config, call llm.ToolCall) (payload string, control, done bool, err error) {
	if call.Function.Arguments == "" {
		call.Function.Arguments = "{}"
	}
	res, err := cfg.Tools.Call(ctx, call.Function.Name, json.RawMessage(call.Function.Arguments), cfg.PolicyContext)
	if err != nil {
		return "", false, false, err
	}
	if res.Local {
		return string(res.Payload), false, false, nil
	}
	if res.Control {
		raw := string(res.Payload)
		if raw == "" {
			raw = "{}"
		}
		switch call.Function.Name {
		case "submit_plan", "ask_admin", "no_action_needed", "report":
			return raw, true, true, nil
		}
		return raw, true, false, nil
	}
	if !res.Decision.Allow {
		return "refused by policy: " + res.Decision.Reason, false, false, nil
	}
	return formatOutput(res.Output), false, false, nil
}

func formatOutput(out tools.Output) string {
	trim := func(b []byte) string {
		const max = 4096
		s := strings.ToValidUTF8(string(b), "")
		if len(s) > max {
			s = s[:max] + "...[truncated]"
		}
		return policy.Redact(s)
	}
	encoded, err := json.Marshal(map[string]any{
		"exit_code": out.ExitCode,
		"stdout":    trim(out.Stdout),
		"stderr":    trim(out.Stderr),
	})
	if err != nil {
		return fmt.Sprintf("exit_code=%d", out.ExitCode)
	}
	return string(encoded)
}

func toolDefinitions(registry *tools.Registry) []llm.Tool {
	defs := registry.Definitions()
	out := make([]llm.Tool, 0, len(defs))
	for _, d := range defs {
		params := json.RawMessage(`{"type":"object"}`)
		if d.Parameters != "" {
			params = json.RawMessage(d.Parameters)
		}
		out = append(out, llm.Tool{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        d.Name,
				Description: d.Description,
				Parameters:  params,
			},
		})
	}
	return out
}
