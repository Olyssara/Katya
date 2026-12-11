package web

import (
	"crypto/subtle"
	"errors"
	"io/fs"
	"net/http"

	"github.com/ClayzaAubert/Katya/internal/skills"
)

// SkillSource lists and loads skills from disk.
type SkillSource interface {
	List() ([]skills.Summary, error)
	Load(name string) (*skills.Skill, error)
}

type skillRow struct {
	Name        string
	Description string
	Enabled     bool
}

func (s *Server) enabledSkills(r *http.Request) (map[string]bool, error) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT name, enabled FROM skills`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	enabled := make(map[string]bool)
	for rows.Next() {
		var name string
		var on bool
		if err := rows.Scan(&name, &on); err != nil {
			return nil, err
		}
		enabled[name] = on
	}
	return enabled, rows.Err()
}

func (s *Server) skillRows(r *http.Request) ([]skillRow, error) {
	if s.skills == nil {
		return nil, nil
	}
	summaries, err := s.skills.List()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	enabled, err := s.enabledSkills(r)
	if err != nil {
		return nil, err
	}
	rows := make([]skillRow, 0, len(summaries))
	for _, summary := range summaries {
		on, ok := enabled[summary.Name]
		rows = append(rows, skillRow{
			Name:        summary.Name,
			Description: summary.Description,
			Enabled:     !ok || on, // skills are enabled until disabled
		})
	}
	return rows, nil
}

func (s *Server) handleSkills(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.skills == nil {
		http.Error(w, "skills are not configured", http.StatusServiceUnavailable)
		return
	}
	rows, err := s.skillRows(r)
	if err != nil {
		http.Error(w, "skills directory or database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, skillsPage(rows, sess.CSRF))
}

func (s *Server) handleToggleSkill(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.skills == nil {
		http.Error(w, "skills are not configured", http.StatusServiceUnavailable)
		return
	}
	name := r.PathValue("name")
	skill, err := s.skills.Load(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	enabled, err := s.enabledSkills(r)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	current := true // skills are enabled until a row says otherwise
	if on, ok := enabled[skill.Name]; ok {
		current = on
	}
	next := !current
	if _, err := s.db.ExecContext(r.Context(),
		`INSERT INTO skills(name, path, enabled) VALUES (?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET path = excluded.path, enabled = excluded.enabled`,
		skill.Name, skill.Path(), next); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/skills", http.StatusSeeOther)
}
