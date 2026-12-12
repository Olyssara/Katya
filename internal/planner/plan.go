package planner

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
)

const (
	// SignatureContext is the domain-separation context for plan signatures.
	SignatureContext = "katya/plan/v1"
	// MaxTTL bounds how far in the future a plan may expire.
	MaxTTL = 24 * time.Hour
)

// Timeline anchors the incident.
type Timeline struct {
	FirstSeen int64 `json:"first_seen"`
}

// RestartMode is "now" or "scheduled".
type RestartMode string

const (
	// RestartNow restarts immediately after the fix.
	RestartNow RestartMode = "now"
	// RestartScheduled defers to a maintenance window.
	RestartScheduled RestartMode = "scheduled"
)

// Restart describes the restart step.
type Restart struct {
	Mode RestartMode `json:"mode"`
	At   int64       `json:"at,omitempty"`
}

// Command is one policy-evaluated action inside a step.
type Command struct {
	Tool    string   `json:"tool,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Path    string   `json:"path,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Size    int64    `json:"size,omitempty"`
	Content string   `json:"content,omitempty"` // exact bytes a file tool writes, bound by the plan hash
}

// Action converts a planned command into a policy request.
func (c Command) Action() policy.Action {
	return policy.Action{
		Tool: c.Tool, Argv: c.Argv, Path: c.Path, Unit: c.Unit,
		Size: c.Size, Content: []byte(c.Content),
	}
}

// Step is one verified unit of work.
type Step struct {
	N        int           `json:"n"`
	Tier     policy.Tier   `json:"tier"`
	Commands []Command     `json:"commands"`
	Verify   []Command     `json:"verify,omitempty"`
	Rollback string        `json:"rollback,omitempty"`
}

// Plan is the approval-bound proposal.
type Plan struct {
	Timeline        Timeline `json:"timeline"`
	RootCause       string   `json:"root_cause"`
	Evidence        []string `json:"evidence"`
	Steps           []Step   `json:"steps"`
	Restart         Restart  `json:"restart"`
	Risk            string   `json:"risk"`
	SuccessCriteria []string `json:"success_criteria"`
	ExpiresAt       int64    `json:"expires_at"`
}

// Schema is the JSON Schema for Plan. It is advertised to the model as the
// submit_plan tool parameters so a provider does not have to guess the shape.
// Keep it in sync with the structs above; Validate stays the authority.
const Schema = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["timeline", "root_cause", "evidence", "steps", "restart", "risk", "success_criteria", "expires_at"],
  "properties": {
    "timeline": {
      "type": "object",
      "additionalProperties": false,
      "required": ["first_seen"],
      "properties": {"first_seen": {"type": "integer", "description": "unix seconds, first occurrence of the incident"}}
    },
    "root_cause": {"type": "string"},
    "evidence": {"type": "array", "items": {"type": "string"}},
    "steps": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["n", "tier", "commands"],
        "properties": {
          "n": {"type": "integer"},
          "tier": {"type": "string", "enum": ["T1", "T2"]},
          "commands": {"type": "array", "items": {"$ref": "#/$defs/command"}},
          "verify": {"type": "array", "items": {"$ref": "#/$defs/command"}},
          "rollback": {"type": "string", "description": "required for every step"}
        }
      }
    },
    "restart": {
      "type": "object",
      "additionalProperties": false,
      "required": ["mode"],
      "properties": {
        "mode": {"type": "string", "enum": ["now", "scheduled"]},
        "at": {"type": "integer", "description": "unix seconds, required for scheduled"}
      }
    },
    "risk": {"type": "string"},
    "success_criteria": {"type": "array", "items": {"type": "string"}},
    "expires_at": {"type": "integer", "description": "unix seconds; later than the current time given in the prompt and at most 24 hours ahead"}
  },
  "$defs": {
    "command": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "tool": {"type": "string", "enum": ["ssh_exec", "restart_unit", "reload_unit", "write_file_with_backup"]},
        "argv": {"type": "array", "items": {"type": "string"}, "description": "for ssh_exec; argv[0] must be an absolute path"},
        "path": {"type": "string"},
        "unit": {"type": "string"},
        "size": {"type": "integer"},
        "content": {"type": "string", "description": "exact bytes for write_file_with_backup"}
      }
    }
  }
}`

// PlanActions returns every executable command as a canonical policy action,
// for policy.Context.PlanActions.
func (p Plan) PlanActions() []string {
	var out []string
	for _, step := range p.Steps {
		for _, cmd := range append(append([]Command{}, step.Commands...), step.Verify...) {
			out = append(out, policy.CanonicalAction(cmd.Action()))
		}
	}
	return out
}

// PlanUnits returns every unit referenced by the plan.
func (p Plan) PlanUnits() []string {
	var out []string
	for _, step := range p.Steps {
		for _, cmd := range append(append([]Command{}, step.Commands...), step.Verify...) {
			if cmd.Unit != "" && !contains(out, cmd.Unit) {
				out = append(out, cmd.Unit)
			}
		}
	}
	return out
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// Hash returns the SHA3-256 hex hash of the plan's canonical JSON.
func Hash(p Plan) (string, error) {
	canonical, err := CanonicalJSON(p)
	if err != nil {
		return "", err
	}
	sum := sha3.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// Submission is an approved-candidate plan with its canonical bytes.
type Submission struct {
	Hash      string
	Canonical []byte
}

// Submit validates the plan and returns its canonical encoding and hash.
func Submit(p Plan, engine *policy.Engine, ctx policy.Context, now time.Time) (Submission, error) {
	if err := Validate(p, engine, ctx, now); err != nil {
		return Submission{}, err
	}
	canonical, err := CanonicalJSON(p)
	if err != nil {
		return Submission{}, err
	}
	sum := sha3.Sum256(canonical)
	return Submission{Hash: hex.EncodeToString(sum[:]), Canonical: canonical}, nil
}

// Validate checks the plan schema and re-classifies every command. It rejects
// T3, unclassified commands and steps whose declared tier understates policy.
func Validate(p Plan, engine *policy.Engine, ctx policy.Context, now time.Time) error {
	if engine == nil {
		return fmt.Errorf("planner: nil policy engine")
	}
	if strings.TrimSpace(p.RootCause) == "" {
		return fmt.Errorf("planner: root_cause is required")
	}
	if p.Timeline.FirstSeen <= 0 {
		return fmt.Errorf("planner: timeline.first_seen is required")
	}
	if len(p.Evidence) == 0 {
		return fmt.Errorf("planner: at least one evidence item is required")
	}
	for i, e := range p.Evidence {
		if strings.TrimSpace(e) == "" {
			return fmt.Errorf("planner: evidence[%d] is empty", i)
		}
	}
	if p.ExpiresAt <= now.Unix() {
		return fmt.Errorf("planner: expires_at must be in the future")
	}
	if p.ExpiresAt > now.Add(MaxTTL).Unix() {
		return fmt.Errorf("planner: expires_at exceeds the %s maximum TTL", MaxTTL)
	}
	switch p.Restart.Mode {
	case RestartNow:
	case RestartScheduled:
		if p.Restart.At <= now.Unix() {
			return fmt.Errorf("planner: scheduled restart needs a future time")
		}
	default:
		return fmt.Errorf("planner: restart.mode must be %q or %q", RestartNow, RestartScheduled)
	}
	if len(p.SuccessCriteria) == 0 {
		return fmt.Errorf("planner: at least one success criterion is required")
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("planner: at least one step is required")
	}

	ctx.Now = now
	seen := make(map[int]bool, len(p.Steps))
	for i, step := range p.Steps {
		if step.N <= 0 {
			return fmt.Errorf("planner: steps[%d] has no valid number", i)
		}
		if seen[step.N] {
			return fmt.Errorf("planner: duplicate step number %d", step.N)
		}
		seen[step.N] = true
		if step.Tier > policy.TierT2 {
			return fmt.Errorf("planner: step %d is T3 and can never be planned", step.N)
		}
		if len(step.Commands) == 0 {
			return fmt.Errorf("planner: step %d has no commands", step.N)
		}
		if step.Tier >= policy.TierT1 && strings.TrimSpace(step.Rollback) == "" {
			return fmt.Errorf("planner: step %d is %s and needs a rollback", step.N, step.Tier)
		}
		for j, cmd := range step.Commands {
			if err := validateCommand(cmd); err != nil {
				return fmt.Errorf("planner: step %d command %d: %w", step.N, j, err)
			}
			tier, reason := engine.Classify(cmd.Action(), ctx)
			if tier == policy.TierT3 {
				return fmt.Errorf("planner: step %d command %d is forbidden: %s", step.N, j, reason)
			}
			if tier > step.Tier {
				return fmt.Errorf("planner: step %d command %d is %s but the step declares %s",
					step.N, j, tier, step.Tier)
			}
		}
	}
	return nil
}

// validateCommand keeps content only on file writes and requires it there.
func validateCommand(c Command) error {
	if c.Tool == "write_file_with_backup" {
		if c.Content == "" {
			return fmt.Errorf("write_file_with_backup requires content")
		}
		if int64(len(c.Content)) != c.Size {
			return fmt.Errorf("content length %d does not match size %d", len(c.Content), c.Size)
		}
		if c.Size > policy.MaxContentSize {
			return fmt.Errorf("content exceeds %d bytes", policy.MaxContentSize)
		}
		return nil
	}
	if c.Content != "" {
		return fmt.Errorf("content is only allowed for write_file_with_backup")
	}
	return nil
}

// Sign signs canonical plan bytes with the controller identity.
func Sign(canonical []byte, id *pqcrypto.Identity) ([]byte, error) {
	return id.SignDetached(SignatureContext, canonical)
}

// VerifySignature checks a plan signature against the pinned controller key.
func VerifySignature(pub pqcrypto.PublicIdentity, canonical, sig []byte) error {
	return pqcrypto.VerifyDetached(pub, SignatureContext, canonical, sig)
}
