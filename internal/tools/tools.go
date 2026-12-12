// Package tools is the built-in tool registry. Every executable tool call is
// converted to a policy.Action and evaluated by internal/policy before it can
// touch the system. Control tools (ask_admin, submit_plan, no_action_needed, report) do not
// execute anything. See docs/agent.md §4.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/mcpx"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
)

// Output is the result of an executed action.
type Output struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Executor performs a policy-allowed action. In production it is backed by
// SSH; tests use a fake.
type Executor interface {
	Run(ctx context.Context, a policy.Action) (Output, error)
}

// Definition describes a tool for the LLM.
type Definition struct {
	Name        string
	Description string
	Parameters  string // JSON Schema; empty means {"type":"object"}
	Control     bool   // handled by the agent loop, never executed
}

// Result is returned to the model. A policy refusal is a normal result, not
// an error, so the model can adapt.
type Result struct {
	Decision policy.Decision
	Output   Output
	Executed bool
	Control  bool
	Local    bool // handled in-process (e.g. load_skill); no policy action
	Payload  json.RawMessage
}

// Registry dispatches tool calls through policy.
type Registry struct {
	engine   *policy.Engine
	exec     Executor
	order    []string
	run        map[string]func(json.RawMessage) (policy.Action, error)
	defs       map[string]Definition
	mcpCalls   map[string]func(context.Context, json.RawMessage) (string, error)
	localCalls map[string]func(context.Context, json.RawMessage) (string, error)
}

// New creates a registry with the built-in tools.
func New(engine *policy.Engine, exec Executor) *Registry {
	r := &Registry{
		engine:   engine,
		exec:     exec,
		run:        make(map[string]func(json.RawMessage) (policy.Action, error)),
		defs:       make(map[string]Definition),
		mcpCalls:   make(map[string]func(context.Context, json.RawMessage) (string, error)),
		localCalls: make(map[string]func(context.Context, json.RawMessage) (string, error)),
	}
	r.register()
	return r
}

// MCPCaller invokes a remote MCP tool and returns its text output.
type MCPCaller interface {
	CallTool(ctx context.Context, name string, args json.RawMessage) (string, error)
}

// SkillLoader returns a skill's full instructions.
type SkillLoader interface {
	Load(ctx context.Context, name string) (string, error)
}

// RegisterSkillLoader exposes the load_skill tool. Registering twice is a
// no-op.
func (r *Registry) RegisterSkillLoader(loader SkillLoader) error {
	if loader == nil {
		return fmt.Errorf("tools: nil skill loader")
	}
	if _, exists := r.defs["load_skill"]; exists {
		return nil
	}
	r.add(Definition{Name: "load_skill", Description: "Load a skill's full instructions by name"}, nil)
	r.localCalls["load_skill"] = func(ctx context.Context, args json.RawMessage) (string, error) {
		v, err := decode[struct {
			Name string `json:"name"`
		}](args)
		if err != nil {
			return "", err
		}
		if v.Name == "" {
			return "", fmt.Errorf("name is required")
		}
		return loader.Load(ctx, v.Name)
	}
	return nil
}

const maxMCPArgs = 64 << 10

// RegisterMCP exposes MCP tools as mcp.<server>.<tool>. Tiers come from
// policy.Context.MCPToolTiers at call time (default T1).
func (r *Registry) RegisterMCP(server string, defs []mcpx.Tool, caller MCPCaller) error {
	if server == "" {
		return fmt.Errorf("tools: empty MCP server name")
	}
	if caller == nil {
		return fmt.Errorf("tools: nil MCP caller")
	}
	for _, def := range defs {
		if def.Name == "" {
			continue
		}
		name := "mcp." + server + "." + def.Name
		if _, exists := r.defs[name]; exists {
			continue
		}
		toolName := def.Name
		r.add(Definition{Name: name, Description: def.Description},
			func(json.RawMessage) (policy.Action, error) {
				return policy.Action{Tool: name}, nil
			})
		r.mcpCalls[name] = func(ctx context.Context, args json.RawMessage) (string, error) {
			return caller.CallTool(ctx, toolName, args)
		}
	}
	return nil
}

// Definitions lists the tools for the LLM, sorted by name.
func (r *Registry) Definitions() []Definition {
	names := append([]string(nil), r.order...)
	sort.Strings(names)
	out := make([]Definition, 0, len(names))
	for _, name := range names {
		out = append(out, r.defs[name])
	}
	return out
}

// Call validates arguments, evaluates policy and (if allowed) executes.
func (r *Registry) Call(ctx context.Context, name string, args json.RawMessage, pctx policy.Context) (Result, error) {
	def, ok := r.defs[name]
	if !ok {
		return Result{}, fmt.Errorf("tools: unknown tool %q", name)
	}
	if fn, ok := r.localCalls[name]; ok {
		text, err := fn(ctx, args)
		if err != nil {
			return Result{}, fmt.Errorf("tools: %s: %w", name, err)
		}
		return Result{Local: true, Payload: json.RawMessage(text)}, nil
	}
	if def.Control {
		return Result{Control: true, Payload: args}, nil
	}
	build, ok := r.run[name]
	if !ok {
		return Result{}, fmt.Errorf("tools: tool %q has no executor", name)
	}
	action, err := build(args)
	if err != nil {
		return Result{}, fmt.Errorf("tools: %s: %w", name, err)
	}
	decision := r.engine.Evaluate(action, pctx)
	if !decision.Allow {
		return Result{Decision: decision}, nil
	}
	if call, ok := r.mcpCalls[name]; ok {
		if len(args) > maxMCPArgs {
			return Result{}, fmt.Errorf("tools: %s arguments exceed %d bytes", name, maxMCPArgs)
		}
		text, err := call(ctx, args)
		if err != nil {
			return Result{Decision: decision, Executed: true}, fmt.Errorf("tools: %s: %w", name, err)
		}
		return Result{Decision: decision, Executed: true, Output: Output{Stdout: []byte(text)}}, nil
	}
	if r.exec == nil {
		return Result{}, fmt.Errorf("tools: %s has no executor", name)
	}
	out, err := r.exec.Run(ctx, action)
	if err != nil {
		return Result{Decision: decision, Executed: true}, fmt.Errorf("tools: %s: %w", name, err)
	}
	return Result{Decision: decision, Output: out, Executed: true}, nil
}

func (r *Registry) add(def Definition, build func(json.RawMessage) (policy.Action, error)) {
	r.defs[def.Name] = def
	r.order = append(r.order, def.Name)
	if build != nil {
		r.run[def.Name] = build
	}
}

func decode[T any](args json.RawMessage) (T, error) {
	var v T
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		var zero T
		return zero, fmt.Errorf("invalid arguments: %w", err)
	}
	return v, nil
}

// safeArg rejects flag injection and control characters in free-form args.
func safeArg(name, value string) error {
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("%s may not start with '-'", name)
	}
	if strings.ContainsAny(value, "\x00\n\r") {
		return fmt.Errorf("%s contains control characters", name)
	}
	return nil
}

func (r *Registry) register() {
	r.add(Definition{Name: "unit_status", Description: "systemd status of a monitored unit"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Unit string `json:"unit"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Unit == "" {
				return policy.Action{}, fmt.Errorf("unit is required")
			}
			return policy.Action{Tool: "unit_status", Unit: v.Unit,
				Argv: []string{"/usr/bin/systemctl", "status", v.Unit}}, nil
		})
	r.add(Definition{Name: "journal_query", Description: "bounded journald query"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Unit  string `json:"unit"`
				Since string `json:"since"`
				Grep  string `json:"grep"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Unit == "" {
				return policy.Action{}, fmt.Errorf("unit is required")
			}
			// Bound the output: an unbounded journalctl can run for minutes.
			argv := []string{"/usr/bin/journalctl", "-u", v.Unit, "-n", "200", "--no-pager"}
			if v.Since != "" {
				if err := safeArg("since", v.Since); err != nil {
					return policy.Action{}, err
				}
				argv = append(argv, "--since", v.Since)
			}
			if v.Grep != "" {
				if err := safeArg("grep", v.Grep); err != nil {
					return policy.Action{}, err
				}
				argv = append(argv, "--grep", v.Grep)
			}
			return policy.Action{Tool: "journal_query", Argv: argv}, nil
		})
	r.add(Definition{Name: "read_file", Description: "read an allowlisted text file"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Path string `json:"path"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Path == "" {
				return policy.Action{}, fmt.Errorf("path is required")
			}
			return policy.Action{Tool: "read_file", Path: v.Path}, nil
		})
	r.add(Definition{Name: "config_test", Description: "validate service config without editing"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Binary string `json:"binary"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			switch v.Binary {
			case "nginx", "apachectl", "httpd", "sshd":
			default:
				return policy.Action{}, fmt.Errorf("binary %q is not testable", v.Binary)
			}
			return policy.Action{Tool: "config_test",
				Argv: []string{"/usr/sbin/" + v.Binary, "-t"}}, nil
		})
	r.add(Definition{Name: "restart_unit", Description: "restart a planned unit"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Unit string `json:"unit"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Unit == "" {
				return policy.Action{}, fmt.Errorf("unit is required")
			}
			return policy.Action{Tool: "restart_unit", Unit: v.Unit}, nil
		})
	r.add(Definition{Name: "reload_unit", Description: "reload a planned unit"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Unit string `json:"unit"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Unit == "" {
				return policy.Action{}, fmt.Errorf("unit is required")
			}
			return policy.Action{Tool: "reload_unit", Unit: v.Unit}, nil
		})
	r.add(Definition{Name: "write_file_with_backup", Description: "atomic config write with backup"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Path string `json:"path"`
				Size int64  `json:"size"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if v.Path == "" {
				return policy.Action{}, fmt.Errorf("path is required")
			}
			if v.Size <= 0 {
				return policy.Action{}, fmt.Errorf("size must be positive")
			}
			return policy.Action{Tool: "write_file_with_backup", Path: v.Path, Size: v.Size}, nil
		})
	r.add(Definition{Name: "ssh_exec", Description: "run an argv-matched command"},
		func(args json.RawMessage) (policy.Action, error) {
			v, err := decode[struct {
				Argv []string `json:"argv"`
			}](args)
			if err != nil {
				return policy.Action{}, err
			}
			if len(v.Argv) == 0 {
				return policy.Action{}, fmt.Errorf("argv is required")
			}
			return policy.Action{Tool: "ssh_exec", Argv: v.Argv}, nil
		})
	r.add(Definition{Name: "ask_admin", Description: "ask the admin a question (pauses the incident)", Control: true}, nil)
	r.add(Definition{Name: "submit_plan", Description: "submit a structured plan for approval; the arguments are the plan object itself, not wrapped in a \"plan\" key", Parameters: planner.Schema, Control: true}, nil)
	r.add(Definition{Name: "no_action_needed", Description: "conclude that the service is healthy and no change is needed", Control: true}, nil)
	r.add(Definition{Name: "report", Description: "final report", Control: true}, nil)
}
