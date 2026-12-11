package web

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

var hostKeyRE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

type serverRow struct {
	ID         int64
	Name       string
	Host       string
	Port       int
	User       string
	AuthMethod string
	AccessMode string
	NodeStatus string
	NodeFP     string
}

// NodeShort is the fingerprint prefix shown in the table.
func (s serverRow) NodeShort() string {
	if len(s.NodeFP) <= 12 {
		return s.NodeFP
	}
	return s.NodeFP[:12] + "…"
}

type identityOption struct {
	ID          int64
	Fingerprint string
}

// Short is the fingerprint prefix shown in selectors.
func (i identityOption) Short() string {
	if len(i.Fingerprint) <= 12 {
		return i.Fingerprint
	}
	return i.Fingerprint[:12] + "…"
}

type serverForm struct {
	Name       string
	Host       string
	Port       string
	User       string
	AuthMethod string
	SudoMode   string
	AccessMode string
	HostKey    string
}

func formatInt(n int64) string { return strconv.FormatInt(n, 10) }

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request, sess *session) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT s.id, s.name, s.host, s.port, s.ssh_user, s.auth_method, s.access_mode,
		        COALESCE(s.node_status, 'none'), COALESCE(i.fingerprint, '')
		 FROM servers s
		 LEFT JOIN identities i ON i.id = s.node_identity_id
		 ORDER BY s.name`)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()
	var servers []serverRow
	for rows.Next() {
		var srv serverRow
		if err := rows.Scan(&srv.ID, &srv.Name, &srv.Host, &srv.Port, &srv.User,
			&srv.AuthMethod, &srv.AccessMode, &srv.NodeStatus, &srv.NodeFP); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		servers = append(servers, srv)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	identities, err := s.nodeIdentities(r)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, serversPage(servers, identities, sess.CSRF))
}

// nodeIdentities lists active node identities an admin may link.
func (s *Server) nodeIdentities(r *http.Request) ([]identityOption, error) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT id, fingerprint FROM identities WHERE role = 'node' AND status = 'active' ORDER BY fingerprint`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []identityOption
	for rows.Next() {
		var option identityOption
		if err := rows.Scan(&option.ID, &option.Fingerprint); err != nil {
			return nil, err
		}
		out = append(out, option)
	}
	return out, rows.Err()
}

// handleLinkNode sets or clears a server's node identity (identity_id 0).
func (s *Server) handleLinkNode(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	serverID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	identityID, err := strconv.ParseInt(r.FormValue("identity_id"), 10, 64)
	if err != nil || identityID < 0 {
		http.Error(w, "invalid identity", http.StatusBadRequest)
		return
	}
	var link any
	if identityID != 0 {
		var role, status string
		err := s.db.QueryRowContext(r.Context(),
			`SELECT role, status FROM identities WHERE id = ?`, identityID).Scan(&role, &status)
		if err != nil || role != "node" || status != "active" {
			http.Error(w, "invalid identity", http.StatusBadRequest)
			return
		}
		link = identityID
	}
	res, err := s.db.ExecContext(r.Context(),
		`UPDATE servers SET node_identity_id = ? WHERE id = ?`, link, serverID)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if changed, err := res.RowsAffected(); err != nil || changed != 1 {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/servers", http.StatusSeeOther)
}

func (s *Server) handleNewServer(w http.ResponseWriter, r *http.Request, sess *session) {
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	form := serverForm{Port: "22", AuthMethod: "key", SudoMode: "dedicated", AccessMode: "full"}
	render(r.Context(), w, http.StatusOK, serverFormPage(form, sess.CSRF, ""))
}

func (s *Server) handleCreateServer(w http.ResponseWriter, r *http.Request, sess *session) {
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

	form := serverForm{
		Name:       strings.TrimSpace(r.FormValue("name")),
		Host:       strings.TrimSpace(r.FormValue("host")),
		Port:       strings.TrimSpace(r.FormValue("port")),
		User:       strings.TrimSpace(r.FormValue("ssh_user")),
		AuthMethod: r.FormValue("auth_method"),
		SudoMode:   r.FormValue("sudo_mode"),
		AccessMode: r.FormValue("access_mode"),
		HostKey:    strings.TrimSpace(r.FormValue("host_key_fp")),
	}
	credential := r.FormValue("credential")
	defer func() { credential = "" }()

	fail := func(message string) {
		render(r.Context(), w, http.StatusBadRequest, serverFormPage(form, sess.CSRF, message))
	}

	port, err := strconv.Atoi(form.Port)
	switch {
	case form.Name == "" || form.Host == "" || form.User == "":
		fail("Name, host and SSH user are required.")
		return
	case err != nil || port < 1 || port > 65535:
		fail("Port must be between 1 and 65535.")
		return
	case form.AuthMethod != "key" && form.AuthMethod != "password":
		fail("Authentication must be a key or a password.")
		return
	case strings.TrimSpace(credential) == "":
		fail("The SSH credential is required.")
		return
	case form.SudoMode != "dedicated" && form.SudoMode != "root" && form.SudoMode != "sudo_password":
		fail("Invalid sudo mode.")
		return
	case form.AccessMode != "full" && form.AccessMode != "ssh_only" && form.AccessMode != "node_only":
		fail("Invalid access mode.")
		return
	case !hostKeyRE.MatchString(form.HostKey):
		fail("Host key must be the SHA256 fingerprint shown by ssh-keyscan | ssh-keygen -lf -.")
		return
	}
	if net.ParseIP(form.Host) == nil && strings.ContainsAny(form.Host, " \t/") {
		fail("Host must be a hostname or IP address.")
		return
	}

	var exists int
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM servers WHERE name = ?`, form.Name).Scan(&exists); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if exists > 0 {
		render(r.Context(), w, http.StatusConflict, serverFormPage(form, sess.CSRF, "A server with that name already exists."))
		return
	}

	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	kind := "ssh_key"
	if form.AuthMethod == "password" {
		kind = "ssh_password"
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO secrets(kind, envelope, key_version, created_at) VALUES (?, ?, 1, ?)`,
		kind, []byte{}, s.now().Unix())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	secretID, err := res.LastInsertId()
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	blob, err := secrets.SealSecret(s.mk, secrets.SecretID(secretID), secrets.SecretAAD(secretID), []byte(credential))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `UPDATE secrets SET envelope = ? WHERE id = ?`, blob, secretID); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO servers(name, host, port, ssh_user, auth_method, secret_id, sudo_mode, host_key_fp, access_mode, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		form.Name, form.Host, port, form.User, form.AuthMethod, secretID,
		form.SudoMode, form.HostKey, form.AccessMode, s.now().Unix()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			render(ctx, w, http.StatusConflict, serverFormPage(form, sess.CSRF, "A server with that name already exists."))
			return
		}
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/servers", http.StatusSeeOther)
}

func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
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
	err = tx.QueryRowContext(ctx, `SELECT secret_id FROM servers WHERE id = ?`, id).Scan(&secretID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id); err != nil {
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
	http.Redirect(w, r, "/servers", http.StatusSeeOther)
}
