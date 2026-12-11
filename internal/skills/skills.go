// Package skills loads SKILL.md runbooks. A skill is knowledge and procedure
// only: it can never grant permissions. See docs/agent.md §7.
package skills

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxSkillBytes = 256 << 10 // whole skill, including references
	maxRefBytes   = 64 << 10  // one reference file
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Summary is what the agent sees first (progressive disclosure).
type Summary struct {
	Name        string
	Description string
}

// Reference is an auxiliary file shipped with a skill.
type Reference struct {
	Name    string // slash path relative to the skill directory
	Content string
}

// Skill is a fully loaded runbook.
type Skill struct {
	Name        string
	Description string
	Services    []string
	Tags        []string
	Body        string
	References  []Reference
	Dir         string
}

// Loader reads skills from one root directory (built-in or admin-managed).
type Loader struct {
	root string
}

// NewLoader creates a loader for root.
func NewLoader(root string) *Loader {
	return &Loader{root: root}
}

// List returns name and description for every skill, sorted by name.
func (l *Loader) List() ([]Summary, error) {
	entries, err := os.ReadDir(l.root)
	if err != nil {
		return nil, fmt.Errorf("skills: read %s: %w", l.root, err)
	}
	var out []Summary
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(l.root, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
			continue
		}
		skill, err := l.loadDir(entry.Name(), true)
		if err != nil {
			return nil, err
		}
		out = append(out, Summary{Name: skill.Name, Description: skill.Description})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Load returns the full skill, including reference files.
func (l *Loader) Load(name string) (*Skill, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("skills: invalid skill name %q", name)
	}
	return l.loadDir(name, false)
}

// loadDir reads root/<name>. With metaOnly it stops after the frontmatter.
func (l *Loader) loadDir(name string, metaOnly bool) (*Skill, error) {
	dir := filepath.Join(l.root, name)
	// Defense in depth against traversal via the root or a symlinked dir.
	resolvedRoot, err := filepath.EvalSymlinks(l.root)
	if err != nil {
		return nil, fmt.Errorf("skills: resolve root: %w", err)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("skills: resolve %s: %w", name, err)
	}
	if resolvedDir != resolvedRoot && !strings.HasPrefix(resolvedDir, resolvedRoot+string(os.PathSeparator)) {
		return nil, fmt.Errorf("skills: %q escapes the skills root", name)
	}

	data, err := os.ReadFile(filepath.Join(resolvedDir, "SKILL.md"))
	if err != nil {
		return nil, fmt.Errorf("skills: read %s: %w", name, err)
	}
	skill, err := parse(name, string(data))
	if err != nil {
		return nil, fmt.Errorf("skills: %s: %w", name, err)
	}
	skill.Dir = resolvedDir
	if metaOnly {
		return skill, nil
	}

	var total int64
	err = filepath.WalkDir(resolvedDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil // reference files may live in subdirectories
		}
		rel, err := filepath.Rel(resolvedDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "SKILL.md" {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("skills: %s is not a regular file", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxRefBytes {
			return fmt.Errorf("skills: reference %s exceeds %d bytes", rel, maxRefBytes)
		}
		total += info.Size()
		if total > maxSkillBytes {
			return fmt.Errorf("skills: skill exceeds %d bytes", maxSkillBytes)
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		skill.References = append(skill.References, Reference{Name: rel, Content: string(content)})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("skills: read %s references: %w", name, err)
	}
	sort.Slice(skill.References, func(i, j int) bool { return skill.References[i].Name < skill.References[j].Name })
	return skill, nil
}

// parse reads the strict frontmatter subset used by skills. Unknown keys are
// rejected so a typo cannot silently change behavior.
func parse(dirName, content string) (*Skill, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return nil, fmt.Errorf("missing frontmatter")
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, fmt.Errorf("unterminated frontmatter")
	}

	skill := &Skill{Body: strings.TrimSpace(strings.Join(lines[end+1:], "\n"))}
	for _, line := range lines[1:end] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("frontmatter line %q is not key: value", line)
		}
		key = strings.TrimSpace(key)
		raw = strings.TrimSpace(raw)
		switch key {
		case "name":
			skill.Name = raw
		case "description":
			skill.Description = raw
		case "services":
			list, err := parseList(raw)
			if err != nil {
				return nil, fmt.Errorf("services: %w", err)
			}
			skill.Services = list
		case "tags":
			list, err := parseList(raw)
			if err != nil {
				return nil, fmt.Errorf("tags: %w", err)
			}
			skill.Tags = list
		default:
			return nil, fmt.Errorf("unknown frontmatter key %q", key)
		}
	}

	if skill.Name == "" || skill.Description == "" {
		return nil, fmt.Errorf("name and description are required")
	}
	if skill.Name != dirName {
		return nil, fmt.Errorf("name %q does not match directory %q", skill.Name, dirName)
	}
	if skill.Body == "" {
		return nil, fmt.Errorf("empty skill body")
	}
	for _, unit := range skill.Services {
		if !strings.HasSuffix(unit, ".service") && !strings.HasSuffix(unit, ".socket") && !strings.HasSuffix(unit, ".timer") {
			return nil, fmt.Errorf("service %q is not a unit name", unit)
		}
	}
	return skill, nil
}

// parseList accepts a JSON array of strings or a quoted/plain scalar.
func parseList(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
		return list, nil
	}
	if strings.HasPrefix(raw, `"`) {
		s, err := strconv.Unquote(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid quoted string: %w", err)
		}
		return []string{s}, nil
	}
	return []string{raw}, nil
}

// Path returns the on-disk directory of a loaded skill (slash form).
func (s *Skill) Path() string {
	return path.Clean(filepath.ToSlash(s.Dir))
}
