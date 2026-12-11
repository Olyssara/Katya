package web

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

type mcpRow struct {
	ID        int64
	Name      string
	Transport string
	Target    string
	Enabled   bool
}

func (s *Server) mcpRows(r *http.Request) ([]mcpRow, error) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT id, name, transport, target, enabled FROM mcp_servers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []mcpRow
	for rows.Next() {
		var row mcpRow
		if err := rows.Scan(&row.ID, &row.Name, &row.Transport, &row.Target, &row.Enabled); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *Server) renderMCP(w http.ResponseWriter, r *http.Request, sess *session, status int, errMsg string) {
	rows, err := s.mcpRows(r)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, status, mcpPage(rows, sess.CSRF, errMsg))
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderMCP(w, r, sess, http.StatusOK, "")
}

func (s *Server) handleCreateMCP(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	transport := r.FormValue("transport")
	target := strings.TrimSpace(r.FormValue("target"))
	token := r.FormValue("token")

	switch {
	case name == "" || target == "":
		s.renderMCP(w, r, sess, http.StatusBadRequest, "Name and target are required.")
		return
	case transport != "stdio" && transport != "http":
		s.renderMCP(w, r, sess, http.StatusBadRequest, "Transport must be stdio or http.")
		return
	case transport == "http":
		parsed, err := url.Parse(target)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			s.renderMCP(w, r, sess, http.StatusBadRequest, "HTTP target must be an absolute http(s) URL.")
			return
		}
	}

	var exists int
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM mcp_servers WHERE name = ?`, name).Scan(&exists); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if exists > 0 {
		s.renderMCP(w, r, sess, http.StatusConflict, "An MCP server with that name already exists.")
		return
	}

	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	var secretID any
	if token != "" {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO secrets(kind, envelope, key_version, created_at) VALUES ('mcp_env', ?, 1, ?)`,
			[]byte{}, s.now().Unix())
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		id, err := res.LastInsertId()
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		blob, err := secrets.SealSecret(s.mk, secrets.SecretID(id), secrets.SecretAAD(id), []byte(token))
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if _, err := tx.ExecContext(ctx, `UPDATE secrets SET envelope = ? WHERE id = ?`, blob, id); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		secretID = id
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO mcp_servers(name, transport, target, secret_id, tool_tiers_json, enabled)
		 VALUES (?, ?, ?, ?, '{}', 0)`,
		name, transport, target, secretID); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/mcp", http.StatusSeeOther)
}

func (s *Server) handleToggleMCP(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(),
		`UPDATE mcp_servers SET enabled = 1 - enabled WHERE id = ?`, id); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/mcp", http.StatusSeeOther)
}

func (s *Server) handleDeleteMCP(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()
	var secretID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT secret_id FROM mcp_servers WHERE id = ?`, id).Scan(&secretID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_servers WHERE id = ?`, id); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if secretID.Valid {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id = ?`, secretID.Int64); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/mcp", http.StatusSeeOther)
}
