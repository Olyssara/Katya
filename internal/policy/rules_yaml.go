package policy

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Admin rule files (policy.d/*.yaml) use the schema in
// docs/policy-engine.md §3. Admin rules may define T0-T2, never T3, and can
// only make matching more specific; T3 is checked before any rule.

type yamlDoc struct {
	Rules []yamlRule `yaml:"rules"`
}

type yamlRule struct {
	ID    string    `yaml:"id"`
	Tier  string    `yaml:"tier"`
	Tool  string    `yaml:"tool"`
	Argv  []string  `yaml:"argv"`
	Where yamlWhere `yaml:"where"`
}

type yamlWhere struct {
	Unit *struct {
		In string `yaml:"in"`
	} `yaml:"unit"`
	Path *struct {
		Glob string `yaml:"glob"`
	} `yaml:"path"`
	MaxBytes int64 `yaml:"max_bytes"`
}

// LoadRulesYAML parses and appends admin rules. Unknown fields, T3 rules and
// malformed patterns are rejected.
func (e *Engine) LoadRulesYAML(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc yamlDoc
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("policy: parse rules: %w", err)
	}
	if len(doc.Rules) == 0 {
		return fmt.Errorf("policy: no rules in document")
	}
	compiled := make([]rule, 0, len(doc.Rules))
	for i, yr := range doc.Rules {
		r, err := yr.compile()
		if err != nil {
			return fmt.Errorf("policy: rule %d: %w", i, err)
		}
		compiled = append(compiled, r)
	}
	e.rules = append(e.rules, compiled...)
	return nil
}

// LoadRulesDir loads every *.yaml in dir (sorted). A missing directory is not
// an error, so deployments without policy.d keep the built-in rules.
func (e *Engine) LoadRulesDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("policy: read %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yaml") || strings.HasSuffix(entry.Name(), ".yml")) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("policy: read %s: %w", name, err)
		}
		if err := e.LoadRulesYAML(data); err != nil {
			return fmt.Errorf("policy: %s: %w", name, err)
		}
	}
	return nil
}

func parseTier(s string) (Tier, error) {
	switch s {
	case "T0":
		return TierT0, nil
	case "T1":
		return TierT1, nil
	case "T2":
		return TierT2, nil
	case "T3":
		return TierT3, fmt.Errorf("admin rules cannot define T3")
	default:
		return TierT3, fmt.Errorf("unknown tier %q", s)
	}
}

func (yr yamlRule) compile() (rule, error) {
	if yr.ID == "" {
		return rule{}, fmt.Errorf("id is required")
	}
	tier, err := parseTier(yr.Tier)
	if err != nil {
		return rule{}, err
	}
	var matchers []func(Action, *Context) bool
	if len(yr.Argv) > 0 {
		m, err := argvMatcher(yr.Argv, yr.Where.Unit)
		if err != nil {
			return rule{}, err
		}
		matchers = append(matchers, m)
	}
	if yr.Tool != "" {
		m, err := toolMatcher(yr.Tool, yr.Where)
		if err != nil {
			return rule{}, err
		}
		matchers = append(matchers, m)
	}
	if len(matchers) == 0 {
		return rule{}, fmt.Errorf("rule needs argv or tool")
	}
	if yr.Where.Unit != nil && len(yr.Argv) == 0 {
		return rule{}, fmt.Errorf("where.unit requires an argv rule with {unit}")
	}
	return rule{id: yr.ID, tier: tier, match: func(a Action, c *Context) bool {
		for _, m := range matchers {
			if !m(a, c) {
				return false
			}
		}
		return true
	}}, nil
}

func argvMatcher(pattern []string, unitWhere *struct {
	In string `yaml:"in"`
}) (func(Action, *Context) bool, error) {
	placeholder := -1
	for i, p := range pattern {
		switch p {
		case "{unit}":
			if placeholder >= 0 {
				return nil, fmt.Errorf("only one {unit} placeholder is supported")
			}
			placeholder = i
		default:
			if strings.Contains(p, "{") || strings.Contains(p, "}") {
				return nil, fmt.Errorf("unknown placeholder in %q", p)
			}
		}
	}
	if unitWhere != nil {
		if placeholder < 0 {
			return nil, fmt.Errorf("where.unit requires a {unit} placeholder")
		}
		if unitWhere.In != "monitored_units" && unitWhere.In != "plan_units" {
			return nil, fmt.Errorf("where.unit.in must be monitored_units or plan_units")
		}
	}
	return func(a Action, c *Context) bool {
		if len(a.Argv) != len(pattern) {
			return false
		}
		var unit string
		for i, p := range pattern {
			if p == "{unit}" {
				unit = a.Argv[i]
				continue
			}
			if a.Argv[i] != p {
				return false
			}
		}
		if unit != "" {
			if !unitRE.MatchString(unit) {
				return false
			}
			if unitWhere != nil {
				list := c.MonitoredUnits
				if unitWhere.In == "plan_units" {
					list = c.PlanUnits
				}
				if !contains(list, unit) {
					return false
				}
			}
		}
		return true
	}, nil
}

func toolMatcher(tool string, where yamlWhere) (func(Action, *Context) bool, error) {
	if where.Path != nil {
		if _, err := path.Match(where.Path.Glob, "/probe"); err != nil {
			return nil, fmt.Errorf("invalid path glob %q: %w", where.Path.Glob, err)
		}
	}
	return func(a Action, _ *Context) bool {
		if a.Tool != tool {
			return false
		}
		if where.Path != nil {
			matched, err := path.Match(where.Path.Glob, resolvePath(a.Path))
			if err != nil || !matched {
				return false
			}
		}
		if where.MaxBytes > 0 && a.Size > where.MaxBytes {
			return false
		}
		return true
	}, nil
}
