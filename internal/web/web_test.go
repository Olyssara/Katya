package web

import (
	"context"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/store"
)

const testMigrations = "../../migrations"

func newTestServer(t *testing.T, opts ...Option) (*httptest.Server, *http.Client, *sql.DB) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "katya.db"), testMigrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mux := http.NewServeMux()
	New(db, opts...).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return srv, client, db
}

func get(t *testing.T, client *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp
}

func post(t *testing.T, client *http.Client, url string, form url.Values) *http.Response {
	t.Helper()
	resp, err := client.PostForm(url, form)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func TestSetupCreatesOwnerOnce(t *testing.T) {
	srv, client, _ := newTestServer(t)

	resp := get(t, client, srv.URL+"/login")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" {
		t.Fatalf("login without admins = %d %q, want redirect to /setup", resp.StatusCode, resp.Header.Get("Location"))
	}
	_ = body(t, resp)

	resp = get(t, client, srv.URL+"/setup")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup page = %d", resp.StatusCode)
	}
	_ = body(t, resp)

	resp = post(t, client, srv.URL+"/setup", url.Values{
		"username": {"admin"},
		"password": {"short"},
		"confirm":  {"short"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("short password = %d, want 400", resp.StatusCode)
	}
	_ = body(t, resp)

	resp = post(t, client, srv.URL+"/setup", url.Values{
		"username": {"admin"},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("setup = %d %q, want redirect to /login", resp.StatusCode, resp.Header.Get("Location"))
	}
	_ = body(t, resp)

	resp = post(t, client, srv.URL+"/setup", url.Values{
		"username": {"second"},
		"password": {"another long password"},
		"confirm":  {"another long password"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("second setup = %d %q, want redirect to /login", resp.StatusCode, resp.Header.Get("Location"))
	}
	_ = body(t, resp)
}

func TestLoginSessionAndLogout(t *testing.T) {
	srv, client, _ := newTestServer(t)
	post(t, client, srv.URL+"/setup", url.Values{
		"username": {"admin"},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})

	t.Run("anonymous overview redirects", func(t *testing.T) {
		resp := get(t, client, srv.URL+"/")
		_ = body(t, resp)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("anonymous = %d %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		resp := post(t, client, srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong password"}})
		text := body(t, resp)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(text, "Invalid username or password") {
			t.Fatalf("wrong password = %d %q", resp.StatusCode, text)
		}
	})
	t.Run("unknown user", func(t *testing.T) {
		resp := post(t, client, srv.URL+"/login", url.Values{"username": {"ghost"}, "password": {"whatever"}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown user = %d, want 401", resp.StatusCode)
		}
	})

	resp := post(t, client, srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie is missing or not hardened: %+v", sessionCookie)
	}

	resp = get(t, client, srv.URL+"/")
	overview := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(overview, "admin") || !strings.Contains(overview, "owner") {
		t.Fatalf("overview = %d %q", resp.StatusCode, overview)
	}
	csrf := extractCSRF(t, overview)

	resp = post(t, client, srv.URL+"/logout", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout with bad CSRF = %d, want 403", resp.StatusCode)
	}

	resp = post(t, client, srv.URL+"/logout", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout = %d, want 303", resp.StatusCode)
	}
	resp = get(t, client, srv.URL+"/")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("overview after logout = %d, want redirect", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv, client, _ := newTestServer(t)
	post(t, client, srv.URL+"/setup", url.Values{
		"username": {"admin"},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})
	for i := 0; i < maxLoginFailures; i++ {
		resp := post(t, client, srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong"}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, resp.StatusCode)
		}
	}
	resp := post(t, client, srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after %d failures = %d, want 429 even with the right password", maxLoginFailures, resp.StatusCode)
	}
}

func TestCrossOriginPostRefused(t *testing.T) {
	srv, _, _ := newTestServer(t)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/setup", strings.NewReader("username=a"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", resp.StatusCode)
	}
}

func loginAsAdmin(t *testing.T, srv *httptest.Server, client *http.Client) {
	t.Helper()
	resp := post(t, client, srv.URL+"/setup", url.Values{
		"username": {"admin"},
		"password": {"correct horse battery"},
		"confirm":  {"correct horse battery"},
	})
	_ = body(t, resp)
	resp = post(t, client, srv.URL+"/login", url.Values{
		"username": {"admin"},
		"password": {"correct horse battery"},
	})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login = %d, want 303", resp.StatusCode)
	}
}

// seedPendingPlan inserts the minimum rows a plan needs (server, service,
// incident, plan) and returns the plan ID and its hash.
var seedCounter int

func seedIncident(t *testing.T, db *sql.DB) (incidentID string, serviceID int64) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().Unix()
	seedCounter++
	suffix := seedCounter

	res, err := db.ExecContext(ctx,
		`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, created_at)
		 VALUES (?, 'example.invalid', 'katya', 'key', 'dedicated', ?)`, fmt.Sprintf("s%d", suffix), now)
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}
	serverID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	res, err = db.ExecContext(ctx,
		`INSERT INTO services(server_id, unit) VALUES (?, 'nginx.service')`, serverID)
	if err != nil {
		t.Fatalf("insert service: %v", err)
	}
	serviceID, err = res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	incidentID = fmt.Sprintf("01JINCIDENT%d", suffix)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO incidents(id, service_id, fingerprint, severity, state, first_seen, last_seen)
		 VALUES (?, ?, ?, 'high', 'PLAN_READY', ?, ?)`, incidentID, serviceID, fmt.Sprintf("fp%d", suffix), now, now); err != nil {
		t.Fatalf("insert incident: %v", err)
	}
	return incidentID, serviceID
}

func seedPendingPlan(t *testing.T, db *sql.DB, expiresAt int64) (string, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().Unix()
	incidentID, _ := seedIncident(t, db)
	planID := fmt.Sprintf("01JPLAN%d", seedCounter)

	body := `{"root_cause":"bad vhost","steps":[]}`
	sum := sha3.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	if _, err := db.ExecContext(ctx,
		`INSERT INTO plans(id, incident_id, version, body_json, hash, signature, status, expires_at, created_at)
		 VALUES (?, ?, 1, ?, ?, ?, 'pending', ?, ?)`,
		planID, incidentID, body, hash, []byte{1}, expiresAt, now); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	return planID, hash
}

func seedPlanBody(t *testing.T, db *sql.DB, body, status string) (planID, hash string) {
	t.Helper()
	incidentID, _ := seedIncident(t, db)
	seedCounter++
	planID = fmt.Sprintf("01JPLAN%d", seedCounter)
	sum := sha3.Sum256([]byte(body))
	hash = hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	if _, err := db.Exec(
		`INSERT INTO plans(id, incident_id, version, body_json, hash, signature, status, expires_at, created_at)
		 VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)`,
		planID, incidentID, body, hash, []byte{1}, status, now+3600, now); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	return planID, hash
}

func t2PlanBody(t *testing.T) string {
	t.Helper()
	plan := planner.Plan{
		Timeline:  planner.Timeline{FirstSeen: time.Now().Add(-time.Hour).Unix()},
		RootCause: "package issue",
		Evidence:  []string{"apt failed"},
		Steps: []planner.Step{{
			N: 1, Tier: policy.TierT2,
			Commands: []planner.Command{{Argv: []string{"/usr/bin/apt-get", "install", "-y", "nginx"}}},
			Rollback: "remove the package",
		}},
		Restart:         planner.Restart{Mode: planner.RestartNow},
		Risk:            "package change",
		SuccessCriteria: []string{"nginx active"},
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// sessionCSRF reads the CSRF token from the overview page's logout form.
func sessionCSRF(t *testing.T, srv *httptest.Server, client *http.Client) string {
	t.Helper()
	resp := get(t, client, srv.URL+"/")
	return extractCSRF(t, body(t, resp))
}

func TestPlanApprovalIsHashBoundAndSigned(t *testing.T) {
	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srv, client, db := newTestServer(t, WithIdentity(identity))
	loginAsAdmin(t, srv, client)
	planID, hash := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())

	resp := get(t, client, srv.URL+"/plans")
	list := body(t, resp)
	if !strings.Contains(list, planID) || !strings.Contains(list, hash[:8]) {
		t.Fatalf("plan list missing the plan: %q", list)
	}

	resp = get(t, client, srv.URL+"/plans/"+planID)
	page := body(t, resp)
	if !strings.Contains(page, hash[:8]) {
		t.Fatalf("plan page missing hash prefix: %q", page)
	}
	if !strings.Contains(page, "data-live-append") {
		t.Fatalf("plan page has no live terminal: %q", page)
	}
	csrf := extractCSRF(t, page)

	resp = post(t, client, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {csrf}, "note": {"reviewed"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve = %d, want 303", resp.StatusCode)
	}

	var (
		gotHash, decision, note, via, actor string
		sig                                []byte
		ts                                 int64
	)
	if err := db.QueryRow(
		`SELECT plan_hash, decision, note, via, actor, signature, ts FROM approvals WHERE plan_id = ?`, planID,
	).Scan(&gotHash, &decision, &note, &via, &actor, &sig, &ts); err != nil {
		t.Fatalf("read approval: %v", err)
	}
	if gotHash != hash || decision != "approve_note" || note != "reviewed" || via != "web" || actor != "admin" {
		t.Fatalf("approval = %s %s %s %s %s", gotHash, decision, note, via, actor)
	}
	rec := approvals.Record{PlanID: planID, PlanHash: gotHash, Decision: decision, Note: note, Via: via, Actor: actor, TS: ts}
	if err := approvals.Verify(identity.Public(), rec, sig); err != nil {
		t.Fatalf("approval signature does not verify: %v", err)
	}

	var status string
	if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "approved" {
		t.Fatalf("plan status = %q, want approved", status)
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second approval = %d, want 409", resp.StatusCode)
	}
}

func TestPlanApprovalRefusals(t *testing.T) {
	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srv, client, db := newTestServer(t, WithIdentity(identity))
	loginAsAdmin(t, srv, client)

	csrf := sessionCSRF(t, srv, client)

	t.Run("expired plan", func(t *testing.T) {
		planID, _ := seedPendingPlan(t, db, time.Now().Add(-time.Minute).Unix())
		resp := post(t, client, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {csrf}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("expired approve = %d, want 409", resp.StatusCode)
		}
		var approvals int
		if err := db.QueryRow(`SELECT COUNT(*) FROM approvals WHERE plan_id = ?`, planID).Scan(&approvals); err != nil {
			t.Fatal(err)
		}
		if approvals != 0 {
			t.Fatal("expired plan must not be recorded")
		}
	})

	t.Run("tampered body", func(t *testing.T) {
		planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())
		if _, err := db.Exec(`UPDATE plans SET body_json = '{"root_cause":"changed"}' WHERE id = ?`, planID); err != nil {
			t.Fatal(err)
		}
		resp := post(t, client, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {csrf}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("tampered approve = %d, want 409", resp.StatusCode)
		}
	})

	t.Run("no identity configured", func(t *testing.T) {
		srv2, client2, db2 := newTestServer(t)
		loginAsAdmin(t, srv2, client2)
		planID, _ := seedPendingPlan(t, db2, time.Now().Add(time.Hour).Unix())
		csrf2 := sessionCSRF(t, srv2, client2)
		resp := post(t, client2, srv2.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {csrf2}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("approve without identity = %d, want 503", resp.StatusCode)
		}
	})
}

func TestPlanReject(t *testing.T) {
	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srv, client, db := newTestServer(t, WithIdentity(identity))
	loginAsAdmin(t, srv, client)
	planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())

	resp := get(t, client, srv.URL+"/plans/"+planID)
	csrf := extractCSRF(t, body(t, resp))
	resp = post(t, client, srv.URL+"/plans/"+planID+"/reject", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject = %d, want 303", resp.StatusCode)
	}
	var status, decision string
	if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT decision FROM approvals WHERE plan_id = ?`, planID).Scan(&decision); err != nil {
		t.Fatal(err)
	}
	if status != "rejected" || decision != "reject" {
		t.Fatalf("status = %q, decision = %q", status, decision)
	}
}

func newIsolatedClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func createAdmin(t *testing.T, db *sql.DB, username, role string) {
	t.Helper()
	hash, err := secrets.HashPassword([]byte("another long password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO admins(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)`,
		username, hash, role, time.Now().Unix()); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
}

func loginAs(t *testing.T, srv *httptest.Server, client *http.Client, username string) {
	t.Helper()
	resp := post(t, client, srv.URL+"/login", url.Values{
		"username": {username},
		"password": {"another long password"},
	})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %s = %d, want 303", username, resp.StatusCode)
	}
}

func TestRoleEnforcement(t *testing.T) {
	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mk := testMasterKey(t)
	srv, owner, db := newTestServer(t, WithMasterKey(mk), WithIdentity(identity))
	loginAsAdmin(t, srv, owner)

	createAdmin(t, db, "operator1", "operator")
	createAdmin(t, db, "viewer1", "viewer")
	operator := newIsolatedClient(t)
	loginAs(t, srv, operator, "operator1")
	viewer := newIsolatedClient(t)
	loginAs(t, srv, viewer, "viewer1")

	planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())

	resp := get(t, viewer, srv.URL+"/plans")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer read = %d, want 200", resp.StatusCode)
	}
	viewerCSRF := sessionCSRF(t, srv, viewer)
	resp = post(t, viewer, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {viewerCSRF}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer approve = %d, want 403", resp.StatusCode)
	}
	resp = get(t, viewer, srv.URL+"/settings")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer settings = %d, want 403", resp.StatusCode)
	}

	opCSRF := sessionCSRF(t, srv, operator)
	resp = post(t, operator, srv.URL+"/plans/"+planID+"/approve", url.Values{"csrf": {opCSRF}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("operator approve = %d, want 303", resp.StatusCode)
	}
	resp = post(t, operator, srv.URL+"/servers", serverFormValues(opCSRF))
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("operator server create = %d, want 403", resp.StatusCode)
	}
}

func TestPlansFragment(t *testing.T) {
	srv, client, db := newTestServer(t)
	anonymous := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp := get(t, anonymous, srv.URL+"/fragments/plans")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("anonymous fragment = %d, want redirect", resp.StatusCode)
	}

	loginAsAdmin(t, srv, client)
	planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())
	resp = get(t, client, srv.URL+"/fragments/plans")
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, planID) {
		t.Fatalf("fragment = %d %q", resp.StatusCode, page)
	}
	if strings.Contains(page, "<html") || strings.Contains(page, "<body") {
		t.Fatal("the fragment must not include the page layout")
	}
}

func TestStaticAssetsAreServed(t *testing.T) {
	srv, _, _ := newTestServer(t)
	client := &http.Client{}
	for _, asset := range []string{"/static/htmx.min.js", "/static/live.js", "/static/style.css"} {
		resp := get(t, client, srv.URL+asset)
		content := body(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d, want 200", asset, resp.StatusCode)
		}
		if asset == "/static/style.css" {
			for _, want := range []string{":root", "--accent: #e11d48;", ".dark"} {
				if !strings.Contains(content, want) {
					t.Fatalf("style.css is missing %q", want)
				}
			}
		}
	}
}

type fakeInvestigator struct {
	calls  []string
	planID string
	err    error
}

func (f *fakeInvestigator) Investigate(_ context.Context, incidentID string) (string, error) {
	f.calls = append(f.calls, incidentID)
	return f.planID, f.err
}

func TestIncidentInvestigateRoute(t *testing.T) {
	inv := &fakeInvestigator{planID: "01JPLANX"}
	srv, client, db := newTestServer(t, WithInvestigator(inv))
	loginAsAdmin(t, srv, client)
	incidentID, _ := seedIncident(t, db)
	csrf := sessionCSRF(t, srv, client)

	resp := get(t, client, srv.URL+"/incidents")
	page := body(t, resp)
	if !strings.Contains(page, incidentID) || !strings.Contains(page, "Investigate") {
		t.Fatalf("incidents page missing the incident: %q", page)
	}

	resp = post(t, client, srv.URL+"/incidents/"+incidentID+"/investigate", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}
	if len(inv.calls) != 0 {
		t.Fatal("investigator ran despite a bad CSRF token")
	}

	resp = post(t, client, srv.URL+"/incidents/"+incidentID+"/investigate", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/plans/01JPLANX" {
		t.Fatalf("investigate = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(inv.calls) != 1 || inv.calls[0] != incidentID {
		t.Fatalf("investigator calls = %v", inv.calls)
	}
}

func TestIncidentInvestigateNoAction(t *testing.T) {
	inv := &fakeInvestigator{}
	srv, client, db := newTestServer(t, WithInvestigator(inv))
	loginAsAdmin(t, srv, client)
	incidentID, _ := seedIncident(t, db)
	csrf := sessionCSRF(t, srv, client)
	resp := post(t, client, srv.URL+"/incidents/"+incidentID+"/investigate", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/incidents" {
		t.Fatalf("no-action investigate = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestIncidentInvestigateUnavailable(t *testing.T) {
	srv, client, db := newTestServer(t)
	loginAsAdmin(t, srv, client)
	incidentID, _ := seedIncident(t, db)
	csrf := sessionCSRF(t, srv, client)
	resp := post(t, client, srv.URL+"/incidents/"+incidentID+"/investigate", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("investigate without service = %d, want 503", resp.StatusCode)
	}
}

func TestIncidentInvestigateFailure(t *testing.T) {
	inv := &fakeInvestigator{err: fmt.Errorf("llm down")}
	srv, client, db := newTestServer(t, WithInvestigator(inv))
	loginAsAdmin(t, srv, client)
	incidentID, _ := seedIncident(t, db)
	csrf := sessionCSRF(t, srv, client)
	resp := post(t, client, srv.URL+"/incidents/"+incidentID+"/investigate", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("failed investigation = %d, want 500", resp.StatusCode)
	}
}

type fakePlanExecutor struct {
	calls         []string
	stepApprovals map[int]bool
	state         string
	reason        string
	err           error
}

func (f *fakePlanExecutor) Execute(_ context.Context, planID string, stepApprovals map[int]bool) (string, string, error) {
	f.calls = append(f.calls, planID)
	f.stepApprovals = stepApprovals
	return f.state, f.reason, f.err
}

func TestPlanExecuteRoute(t *testing.T) {
	ex := &fakePlanExecutor{state: "done", reason: "all steps verified"}
	srv, client, db := newTestServer(t, WithPlanExecutor(ex))
	loginAsAdmin(t, srv, client)
	planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())
	if _, err := db.Exec(`UPDATE plans SET status = 'approved' WHERE id = ?`, planID); err != nil {
		t.Fatal(err)
	}
	csrf := sessionCSRF(t, srv, client)

	resp := get(t, client, srv.URL+"/plans/"+planID)
	page := body(t, resp)
	if !strings.Contains(page, "Execute approved plan") {
		t.Fatalf("approved plan page has no execute button: %q", page)
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}
	if len(ex.calls) != 0 {
		t.Fatal("executor ran despite a bad CSRF token")
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}})
	page = body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "done") || !strings.Contains(page, "all steps verified") {
		t.Fatalf("execute = %d %q", resp.StatusCode, page)
	}
	if len(ex.calls) != 1 || ex.calls[0] != planID {
		t.Fatalf("executor calls = %v", ex.calls)
	}
}

func TestPlanExecuteUnavailableAndFailure(t *testing.T) {
	t.Run("not configured", func(t *testing.T) {
		srv, client, db := newTestServer(t)
		loginAsAdmin(t, srv, client)
		planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())
		if _, err := db.Exec(`UPDATE plans SET status = 'approved' WHERE id = ?`, planID); err != nil {
			t.Fatal(err)
		}
		csrf := sessionCSRF(t, srv, client)
		resp := post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("execute without executor = %d, want 503", resp.StatusCode)
		}
	})
	t.Run("executor error", func(t *testing.T) {
		ex := &fakePlanExecutor{err: fmt.Errorf("ssh failed")}
		srv, client, db := newTestServer(t, WithPlanExecutor(ex))
		loginAsAdmin(t, srv, client)
		planID, _ := seedPendingPlan(t, db, time.Now().Add(time.Hour).Unix())
		if _, err := db.Exec(`UPDATE plans SET status = 'approved' WHERE id = ?`, planID); err != nil {
			t.Fatal(err)
		}
		csrf := sessionCSRF(t, srv, client)
		resp := post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("failed execute = %d, want 500", resp.StatusCode)
		}
	})
}

func TestPlanExecuteT2Confirmation(t *testing.T) {
	mk := testMasterKey(t)
	ex := &fakePlanExecutor{state: "done"}
	srv, client, db := newTestServer(t, WithMasterKey(mk), WithPlanExecutor(ex))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)
	planID, _ := seedPlanBody(t, db, t2PlanBody(t), "approved")

	resp := get(t, client, srv.URL+"/plans/"+planID)
	page := body(t, resp)
	if !strings.Contains(page, "T2 steps") {
		t.Fatalf("no T2 warning on the plan page: %q", page)
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("execute without confirmation = %d, want 400", resp.StatusCode)
	}
	if len(ex.calls) != 0 {
		t.Fatal("executor ran without T2 confirmation")
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}, "confirm_t2": {"yes"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed execute = %d, want 200", resp.StatusCode)
	}
	if len(ex.calls) != 1 || !ex.stepApprovals[1] {
		t.Fatalf("step approvals = %v", ex.stepApprovals)
	}
}

func TestPlanExecuteT2WithTOTP(t *testing.T) {
	mk := testMasterKey(t)
	ex := &fakePlanExecutor{state: "done"}
	srv, client, db := newTestServer(t, WithMasterKey(mk), WithPlanExecutor(ex))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	secret := []byte("12345678901234567890")
	defer clear(secret)
	var adminID int64
	if err := db.QueryRow(`SELECT id FROM admins WHERE username = 'admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	sealed, err := secrets.SealSecret(mk, totpID(adminID), totpAAD(adminID), secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE admins SET totp_secret_enc = ? WHERE id = ?`, sealed, adminID); err != nil {
		t.Fatal(err)
	}

	planID, _ := seedPlanBody(t, db, t2PlanBody(t), "approved")
	right := totpCode(secret, time.Now())
	wrong := right[:5] + string(byte('0'+(right[5]-'0'+1)%10))

	resp := post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}, "code": {wrong}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong code = %d, want 400", resp.StatusCode)
	}
	if len(ex.calls) != 0 {
		t.Fatal("executor ran with a wrong TOTP")
	}

	resp = post(t, client, srv.URL+"/plans/"+planID+"/execute", url.Values{"csrf": {csrf}, "code": {right}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TOTP execute = %d, want 200", resp.StatusCode)
	}
	if len(ex.calls) != 1 || !ex.stepApprovals[1] {
		t.Fatalf("step approvals = %v", ex.stepApprovals)
	}
}

func extractCSRF(t *testing.T, page string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(page, marker)
	if i < 0 {
		t.Fatal("csrf input not found")
	}
	rest := page[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatal("malformed csrf input")
	}
	return rest[:j]
}
