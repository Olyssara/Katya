package web

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"
)

// Investigator runs an investigation and returns the new plan ID.
type Investigator interface {
	Investigate(ctx context.Context, incidentID string) (string, error)
}

type incidentRow struct {
	ID        string
	Unit      string
	Server    string
	State     string
	Severity  string
	FirstSeen int64
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request, sess *session) {
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT i.id, sv.unit, srv.name, i.state, i.severity, i.first_seen
		 FROM incidents i
		 JOIN services sv ON sv.id = i.service_id
		 JOIN servers srv ON srv.id = sv.server_id
		 ORDER BY i.last_seen DESC LIMIT 100`)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()
	var incidents []incidentRow
	for rows.Next() {
		var inc incidentRow
		if err := rows.Scan(&inc.ID, &inc.Unit, &inc.Server, &inc.State, &inc.Severity, &inc.FirstSeen); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		incidents = append(incidents, inc)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, incidentsPage(incidents, sess.CSRF))
}

func (s *Server) handleInvestigate(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.investigator == nil {
		http.Error(w, "investigation is not configured", http.StatusServiceUnavailable)
		return
	}
	incidentID := r.PathValue("id")
	planID, err := s.investigator.Investigate(r.Context(), incidentID)
	if err != nil {
		slog.Error("investigation failed", "incident", incidentID, "error", err)
		http.Error(w, "Investigation failed. Check the controller log for details.", http.StatusInternalServerError)
		return
	}
	if planID == "" {
		slog.Info("investigation found no action needed", "incident", incidentID)
		s.hub.Publish("plans", "no action needed for incident "+incidentID)
		http.Redirect(w, r, "/incidents", http.StatusSeeOther)
		return
	}
	s.hub.Publish("plans", "plan created: "+planID)
	http.Redirect(w, r, "/plans/"+planID, http.StatusSeeOther)
}
