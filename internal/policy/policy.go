// Package policy is the authority for every action: the LLM, skills and MCP
// only produce requests, and this engine decides. Tiers T0-T3 are defined in
// docs/policy-engine.md. T3 is hard-coded and can never be unlocked.
package policy

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Tier is a risk tier from docs/policy-engine.md.
type Tier uint8

const (
	// TierT0 is read-only and runs automatically.
	TierT0 Tier = iota
	// TierT1 is a light mutation and needs an approved plan.
	TierT1
	// TierT2 is a heavy mutation and needs explicit per-step approval.
	TierT2
	// TierT3 is forbidden and can never run.
	TierT3
)

func (t Tier) String() string {
	switch t {
	case TierT0:
		return "T0"
	case TierT1:
		return "T1"
	case TierT2:
		return "T2"
	case TierT3:
		return "T3"
	default:
		return "unknown"
	}
}

// MarshalText encodes a tier as "T0".."T3" in JSON.
func (t Tier) MarshalText() ([]byte, error) {
	if t > TierT3 {
		return nil, fmt.Errorf("policy: invalid tier %d", t)
	}
	return []byte(t.String()), nil
}

// UnmarshalText decodes "T0".."T3".
func (t *Tier) UnmarshalText(b []byte) error {
	switch string(b) {
	case "T0":
		*t = TierT0
	case "T1":
		*t = TierT1
	case "T2":
		*t = TierT2
	case "T3":
		*t = TierT3
	default:
		return fmt.Errorf("policy: unknown tier %q", string(b))
	}
	return nil
}

// Mode is the agent mode. Investigate allows only T0; build allows plan-bound
// mutations.
type Mode uint8

const (
	// ModeInvestigate is read-only.
	ModeInvestigate Mode = iota
	// ModeBuild executes an approved plan.
	ModeBuild
)

// Action is one requested effect. Commands are argv arrays, never shell
// strings.
type Action struct {
	Tool    string   // e.g. "ssh_exec", "restart_unit", "read_file"
	Argv    []string // full argv; Argv[0] is the binary
	Path    string   // file tools
	Unit    string   // systemd unit tools
	Size    int64    // bytes written by file tools
	Content []byte   // bytes a file tool writes; deliberately not in CanonicalAction
}

// MaxContentSize caps file content carried by an action (256 KiB, matching the
// nginx config write limit in docs/policy-engine.md).
const MaxContentSize = 262144

// Context is the state the decision is made against.
type Context struct {
	Mode           Mode
	DryRun         bool
	KillSwitch     bool
	MonitoredUnits []string
	PlanUnits      []string
	PlanHash       string
	ApprovedHash   string
	PlanExpires    time.Time
	PlanActions    []string // CanonicalAction of every approved step
	StepApproved   bool     // T2 per-step approval token
	MCPToolTiers   map[string]Tier // admin mapping for mcp.<server>.<tool>
	Now            time.Time
}

// MapMCPTier clamps an admin-assigned MCP tier: unmapped or invalid values
// default to T1, and MCP can never reach T3.
func MapMCPTier(mapped Tier) Tier {
	switch mapped {
	case TierT0, TierT1, TierT2:
		return mapped
	default:
		return TierT1
	}
}

// Decision is the policy verdict.
type Decision struct {
	Allow     bool
	Tier      Tier
	RuleID    string
	Reason    string
	Simulated bool
}

// CanonicalAction is the stable representation stored in approved plans.
func CanonicalAction(a Action) string {
	return strings.Join([]string{
		a.Tool,
		strings.Join(a.Argv, "\x00"),
		a.Path,
		a.Unit,
	}, "\x01")
}

type rule struct {
	id    string
	tier  Tier
	match func(Action, *Context) bool
}

// Engine evaluates actions against the built-in rules.
type Engine struct {
	rules []rule
}

// New returns an engine with the built-in default rules.
func New() *Engine {
	return &Engine{rules: builtinRules()}
}

var unitRE = regexp.MustCompile(`^[A-Za-z0-9@:._-]+\.(service|socket|timer)$`)

// Evaluate applies the algorithm from docs/policy-engine.md §4.
func (e *Engine) Evaluate(a Action, ctx Context) Decision {
	if ctx.Now.IsZero() {
		ctx.Now = time.Now()
	}
	tier, ruleID, reason := e.classify(a, &ctx)
	if reason != "" {
		return Decision{Tier: tier, RuleID: ruleID, Reason: reason}
	}
	deny := func(reason string) Decision {
		return Decision{Tier: tier, RuleID: ruleID, Reason: reason}
	}

	switch ctx.Mode {
	case ModeInvestigate:
		if tier != TierT0 {
			return deny("investigate mode allows only T0")
		}
	case ModeBuild:
		if tier >= TierT1 {
			if ctx.PlanHash == "" || ctx.PlanHash != ctx.ApprovedHash {
				return deny("plan is not approved (hash mismatch)")
			}
			if !ctx.Now.Before(ctx.PlanExpires) {
				return deny("plan approval has expired")
			}
			if !contains(ctx.PlanActions, CanonicalAction(a)) {
				return deny("action is not part of the approved plan")
			}
		}
	default:
		return deny("unknown mode")
	}

	if ctx.KillSwitch {
		return deny("kill switch is engaged")
	}
	if tier == TierT2 && !ctx.StepApproved {
		return deny("T2 requires explicit per-step approval")
	}

	d := Decision{Allow: true, Tier: tier, RuleID: ruleID, Reason: "allowed"}
	if ctx.DryRun {
		d.Simulated = true
		d.Reason = "allowed (dry-run: simulated)"
	}
	return d
}

// Classify reports the tier for a without enforcing mode, plan or approval
// state. The second result explains a T3 classification (deny-listed,
// invalid or unmatched action) and is empty otherwise.
func (e *Engine) Classify(a Action, ctx Context) (Tier, string) {
	if ctx.Now.IsZero() {
		ctx.Now = time.Now()
	}
	tier, _, reason := e.classify(a, &ctx)
	return tier, reason
}

// classify returns the tier, matched rule ID and a denial reason (empty when
// a rule matched).
func (e *Engine) classify(a Action, ctx *Context) (Tier, string, string) {
	if err := validateAction(a); err != nil {
		return TierT3, "validation", err.Error()
	}
	if reason := matchT3(a); reason != "" {
		return TierT3, "t3", reason
	}
	if strings.HasPrefix(a.Tool, "mcp.") {
		mapped, ok := ctx.MCPToolTiers[a.Tool]
		if !ok {
			mapped = TierT1 // conservative default per docs/agent.md §8
		}
		return MapMCPTier(mapped), "mcp-tier", ""
	}
	var best rule
	found := false
	for _, r := range e.rules {
		if r.match(a, ctx) {
			if !found || r.tier > best.tier {
				best = r
				found = true
			}
		}
	}
	if !found {
		return TierT3, "default-deny", "no rule matches; unknown is denied"
	}
	return best.tier, best.id, ""
}

func validateAction(a Action) error {
	if len(a.Argv) == 0 && a.Tool == "" && a.Path == "" && a.Unit == "" {
		return fmt.Errorf("empty action")
	}
	for _, arg := range a.Argv {
		if strings.ContainsRune(arg, 0) || strings.ContainsAny(arg, "\n\r") {
			return fmt.Errorf("argument contains NUL or newline")
		}
	}
	if a.Unit != "" && !unitRE.MatchString(a.Unit) {
		return fmt.Errorf("invalid unit name %q", a.Unit)
	}
	if a.Tool == "ssh_exec" {
		if len(a.Argv) == 0 {
			return fmt.Errorf("ssh_exec requires argv")
		}
		if !path.IsAbs(strings.ReplaceAll(a.Argv[0], "\\", "/")) {
			return fmt.Errorf("ssh_exec requires an absolute binary path")
		}
		if strings.Contains(a.Argv[0], "..") {
			return fmt.Errorf("binary path may not contain a parent reference")
		}
	}
	if a.Size < 0 {
		return fmt.Errorf("negative size")
	}
	if len(a.Content) > MaxContentSize {
		return fmt.Errorf("content exceeds %d bytes", MaxContentSize)
	}
	if a.Size > 0 && int64(len(a.Content)) != 0 && int64(len(a.Content)) != a.Size {
		return fmt.Errorf("content length %d does not match size %d", len(a.Content), a.Size)
	}
	return nil
}

// --- argv helpers ---

func command(argv []string) (string, []string) {
	if len(argv) == 0 {
		return "", nil
	}
	base := path.Base(strings.ReplaceAll(argv[0], "\\", "/"))
	return base, argv[1:]
}

func shortFlag(args []string, flag byte) bool {
	for _, a := range args {
		if len(a) >= 2 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], rune(flag)) {
			return true
		}
	}
	return false
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// resolvePath normalizes a path independently of the host OS and follows
// symlinks when the target exists.
func resolvePath(p string) string {
	cleaned := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	if resolved, err := filepath.EvalSymlinks(filepath.FromSlash(cleaned)); err == nil {
		return filepath.ToSlash(resolved)
	}
	return cleaned
}

func actionPaths(a Action) []string {
	var out []string
	for _, arg := range a.Argv {
		if looksLikePath(arg) {
			out = append(out, resolvePath(arg))
		}
	}
	if a.Path != "" {
		out = append(out, resolvePath(a.Path))
	}
	return out
}

func looksLikePath(s string) bool {
	return path.IsAbs(s) || s == "." || s == ".." ||
		strings.HasPrefix(s, "../") || strings.Contains(s, "/")
}

func protectedRoot(p string) bool {
	switch p {
	case "/", "/etc", "/boot", "/usr", "/var", "/home":
		return true
	}
	return false
}

func denyRead(p string) bool {
	base := path.Base(p)
	return p == "/etc/shadow" ||
		strings.HasSuffix(base, ".pem") ||
		strings.HasPrefix(base, "id_") ||
		strings.HasSuffix(base, ".key") ||
		base == ".env" ||
		base == "vault.json"
}

func sensitiveWrite(p string) bool {
	return strings.HasPrefix(p, "/etc/ssh/") ||
		p == "/etc/passwd" || p == "/etc/shadow" || p == "/etc/group" ||
		p == "/etc/sudoers" || strings.HasPrefix(p, "/etc/sudoers.d/") ||
		path.Base(p) == "authorized_keys" ||
		strings.HasPrefix(p, "/etc/katya/") ||
		strings.HasPrefix(p, "/var/lib/katya/")
}
