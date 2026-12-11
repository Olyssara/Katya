package web

import (
	"bufio"
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/store"
)

func TestEventHubPublishSubscribe(t *testing.T) {
	hub := NewEventHub()
	ch, unsubscribe := hub.Subscribe("plans", 0)
	defer unsubscribe()

	ev := hub.Publish("plans", "hello\nworld")
	got := <-ch
	if got.ID != ev.ID || got.Topic != "plans" || got.Data != "hello\nworld" {
		t.Fatalf("event = %+v, want %+v", got, ev)
	}
	unsubscribe()
	if _, ok := <-ch; ok {
		t.Fatal("channel must be closed after unsubscribe")
	}
}

func TestPublishValidatesTopics(t *testing.T) {
	server := New(nil)
	ch, unsubscribe := server.hub.Subscribe("plans", 0)
	defer unsubscribe()
	server.Publish("plans", "hello")
	if ev := <-ch; ev.Data != "hello" {
		t.Fatalf("event = %+v", ev)
	}
	server.Publish("../not-a-topic", "ignored")
	select {
	case ev := <-ch:
		t.Fatalf("invalid topic was published: %+v", ev)
	default:
	}
}

func TestEventHubReplayFromLastID(t *testing.T) {
	hub := NewEventHub()
	first := hub.Publish("plans", "one")
	second := hub.Publish("plans", "two")

	ch, unsubscribe := hub.Subscribe("plans", first.ID)
	defer unsubscribe()
	got := <-ch
	if got.ID != second.ID {
		t.Fatalf("replayed %+v, want only %+v", got, second)
	}
}

func TestEventHubSlowSubscriberIsDropped(t *testing.T) {
	hub := NewEventHub()
	ch, _ := hub.Subscribe("plans", 0)
	for i := 0; i < defaultQueueSize+2; i++ {
		hub.Publish("plans", "x")
	}
	count := 0
	for range ch {
		count++
	}
	if count != defaultQueueSize {
		t.Fatalf("received %d events, want %d before the drop", count, defaultQueueSize)
	}
}

func TestEventHubBufferKeepsNewest(t *testing.T) {
	hub := NewEventHub()
	for i := 0; i < defaultBufferSize+5; i++ {
		hub.Publish("plans", "e")
	}
	// Resume from just before the tail: the oldest buffered events are gone.
	ch, unsubscribe := hub.Subscribe("plans", hub.next-3)
	defer unsubscribe()
	count := 0
	for {
		select {
		case <-ch:
			count++
			continue
		default:
		}
		break
	}
	if count != 3 {
		t.Fatalf("replayed %d events, want 3", count)
	}
}

func loginForSSE(t *testing.T, ts *httptest.Server, client *http.Client) {
	t.Helper()
	form := url.Values{"username": {"admin"}, "password": {"correct horse battery"}, "confirm": {"correct horse battery"}}
	resp, err := client.PostForm(ts.URL+"/setup", form)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	_ = resp.Body.Close()
	form = url.Values{"username": {"admin"}, "password": {"correct horse battery"}}
	resp, err = client.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	_ = resp.Body.Close()
}

func TestEventsStreamsUpdates(t *testing.T) {
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "katya.db"), testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	server := New(db)
	mux := http.NewServeMux()
	server.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	loginForSSE(t, ts, client)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/events?topic=plans", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type = %q", ct)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, ": connected") {
		t.Fatalf("first line = %q, %v", line, err)
	}
	if _, err := reader.ReadString('\n'); err != nil { // blank line ending the comment block
		t.Fatalf("read blank line: %v", err)
	}

	server.hub.Publish("plans", "ping\npong")

	deadline := time.Now().Add(5 * time.Second)
	var dataLines []string
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read event: %v", err)
		}
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "data: ") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
	if strings.Join(dataLines, "|") != "ping|pong" {
		t.Fatalf("streamed data = %v, want ping|pong (one data line per newline)", dataLines)
	}
	cancel()
}

func TestEventsRejects(t *testing.T) {
	srv, client, _ := newTestServer(t)
	loginAsAdmin(t, srv, client)

	resp := get(t, client, srv.URL+"/events?topic=../../etc")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid topic = %d, want 400", resp.StatusCode)
	}

	anonymous := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := anonymous.Get(srv.URL + "/events?topic=plans")
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("anonymous stream = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
