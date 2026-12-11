package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/skills"
)

func writeTestSkills(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"alpha", "beta"} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		content := "---\nname: " + name + "\ndescription: The " + name + " skill.\n---\n\n# " + name + "\n\nDo the thing.\n"
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSkillsPageAndToggle(t *testing.T) {
	root := writeTestSkills(t)
	srv, client, db := newTestServer(t, WithSkills(skills.NewLoader(root)))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := get(t, client, srv.URL+"/skills")
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "alpha") || !strings.Contains(page, "beta") {
		t.Fatalf("skills page = %d %q", resp.StatusCode, page)
	}
	if strings.Count(page, "enabled") != 2 {
		t.Fatalf("skills should start enabled: %q", page)
	}

	resp = post(t, client, srv.URL+"/skills/alpha/toggle", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("toggle = %d, want 303", resp.StatusCode)
	}
	var enabled bool
	if err := db.QueryRow(`SELECT enabled FROM skills WHERE name = 'alpha'`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("alpha should be disabled after one toggle")
	}

	resp = get(t, client, srv.URL+"/skills")
	page = body(t, resp)
	if !strings.Contains(page, "disabled") {
		t.Fatalf("disabled state not rendered: %q", page)
	}

	resp = post(t, client, srv.URL+"/skills/alpha/toggle", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if err := db.QueryRow(`SELECT enabled FROM skills WHERE name = 'alpha'`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("alpha should be enabled again after a second toggle")
	}
}

func TestSkillsPageRejections(t *testing.T) {
	root := writeTestSkills(t)
	srv, client, _ := newTestServer(t, WithSkills(skills.NewLoader(root)))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := post(t, client, srv.URL+"/skills/unknown/toggle", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown skill = %d, want 404", resp.StatusCode)
	}
	resp = post(t, client, srv.URL+"/skills/alpha/toggle", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}

	t.Run("not configured", func(t *testing.T) {
		srv2, client2, _ := newTestServer(t)
		loginAsAdmin(t, srv2, client2)
		resp := get(t, client2, srv2.URL+"/skills")
		_ = body(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
	})
	t.Run("missing directory is empty", func(t *testing.T) {
		srv3, client3, _ := newTestServer(t, WithSkills(skills.NewLoader(filepath.Join(t.TempDir(), "missing"))))
		loginAsAdmin(t, srv3, client3)
		resp := get(t, client3, srv3.URL+"/skills")
		page := body(t, resp)
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, "No skills found") {
			t.Fatalf("page = %d %q", resp.StatusCode, page)
		}
	})
}
