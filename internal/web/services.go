package web

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var serviceUnitRE = regexp.MustCompile(`^[A-Za-z0-9@:._-]+\.(service|socket|timer)$`)

type serviceRow struct {
	ID          int64
	ServerID    int64
	ServerName  string
	Unit        string
	Monitored   bool
	AutoApprove bool
	MaxAttempts int
	CooldownSec int
}

type serverOption struct {
	ID   int64
	Name string
}

func (s *Server) serviceRows(r *http.Request) ([]serviceRow, error) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT sv.id, sv.server_id, srv.name, sv.unit, sv.monitored, sv.auto_approve, sv.max_attempts, sv.cooldown_sec
		 FROM services sv JOIN servers srv ON srv.id = sv.server_id
		 ORDER BY srv.name, sv.unit`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []serviceRow
	for rows.Next() {
		var row serviceRow
		if err := rows.Scan(&row.ID, &row.ServerID, &row.ServerName, &row.Unit,
			&row.Monitored, &row.AutoApprove, &row.MaxAttempts, &row.CooldownSec); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *Server) serverOptions(r *http.Request) ([]serverOption, error) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, name FROM servers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []serverOption
	for rows.Next() {
		var option serverOption
		if err := rows.Scan(&option.ID, &option.Name); err != nil {
			return nil, err
		}
		out = append(out, option)
	}
	return out, rows.Err()
}

func (s *Server) renderServices(w http.ResponseWriter, r *http.Request, sess *session, status int, errMsg string) {
	services, err := s.serviceRows(r)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	servers, err := s.serverOptions(r)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, status, servicesPage(services, servers, sess.CSRF, errMsg))
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderServices(w, r, sess, http.StatusOK, "")
}

func (s *Server) handleCreateService(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	serverID, err := strconv.ParseInt(r.FormValue("server_id"), 10, 64)
	if err != nil {
		s.renderServices(w, r, sess, http.StatusBadRequest, "Choose a server.")
		return
	}
	unit := strings.TrimSpace(r.FormValue("unit"))
	if !serviceUnitRE.MatchString(unit) {
		s.renderServices(w, r, sess, http.StatusBadRequest, "Unit must look like nginx.service.")
		return
	}
	var exists int
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM servers WHERE id = ?`, serverID).Scan(&exists); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if exists == 0 {
		s.renderServices(w, r, sess, http.StatusBadRequest, "Choose an existing server.")
		return
	}
	if _, err := s.db.ExecContext(r.Context(),
		`INSERT INTO services(server_id, unit) VALUES (?, ?)`, serverID, unit); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			s.renderServices(w, r, sess, http.StatusConflict, "That unit is already configured for the server.")
			return
		}
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/services", http.StatusSeeOther)
}

func (s *Server) handleToggleService(w http.ResponseWriter, r *http.Request, sess *session) {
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
		`UPDATE services SET monitored = 1 - monitored WHERE id = ?`, id); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/services", http.StatusSeeOther)
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var incidents int
	err = s.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM incidents WHERE service_id = ?`, id).Scan(&incidents)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if incidents > 0 {
		http.Error(w, "service has incidents; resolve or remove them first", http.StatusConflict)
		return
	}
	res, err := s.db.ExecContext(r.Context(), `DELETE FROM services WHERE id = ?`, id)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if changed, err := res.RowsAffected(); err != nil || changed != 1 {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
	}
	http.Redirect(w, r, "/services", http.StatusSeeOther)
}
