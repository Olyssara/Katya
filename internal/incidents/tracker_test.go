package incidents

import (
	"sync"
	"testing"
	"time"
)

func TestFingerprint(t *testing.T) {
	a := Fingerprint("nginx.service", "failed", "exit 1")
	b := Fingerprint("nginx.service", "failed", "exit 1")
	if a != b {
		t.Fatal("fingerprint must be deterministic")
	}
	if Fingerprint("nginx.service", "failed", "exit 2") == a {
		t.Fatal("different signatures must change the fingerprint")
	}
	// NUL separation: ("a","bc") and ("ab","c") must not collide.
	if Fingerprint("a", "bc", "d") == Fingerprint("ab", "c", "d") {
		t.Fatal("field boundaries must be unambiguous")
	}
	if len(a) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", a)
	}
}

func TestObserveMergesWithinCooldown(t *testing.T) {
	start := time.Unix(1765000000, 0)
	now := start
	tracker := New(Options{
		Cooldown: 10 * time.Minute,
		Now:      func() time.Time { return now },
	})
	ev := Event{Unit: "nginx.service", Kind: "failed", Signature: "exit 1", Severity: "high", Summary: "crashed"}

	first := tracker.Observe(ev)
	if first.Count != 1 || first.Merged {
		t.Fatalf("first record = %+v, want a new incident", first)
	}

	now = start.Add(5 * time.Minute)
	second := tracker.Observe(ev)
	if second.Count != 2 || !second.Merged {
		t.Fatalf("second record = %+v, want merged count 2", second)
	}
	if !second.FirstSeen.Equal(start) {
		t.Fatalf("FirstSeen moved: %v", second.FirstSeen)
	}

	// After the cooldown, the same fingerprint starts a fresh incident.
	now = start.Add(20 * time.Minute)
	third := tracker.Observe(ev)
	if third.Count != 1 || third.Merged {
		t.Fatalf("third record = %+v, want a fresh incident after cooldown", third)
	}
}

func TestObserveSeparatesDifferentFingerprints(t *testing.T) {
	tracker := New(Options{})
	at := time.Unix(1765000000, 0)
	a := tracker.Observe(Event{Unit: "nginx.service", Kind: "failed", Signature: "exit 1", At: at})
	b := tracker.Observe(Event{Unit: "postgres.service", Kind: "failed", Signature: "exit 1", At: at})
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("different units must not merge")
	}
	if b.Count != 1 {
		t.Fatalf("second unit count = %d, want 1", b.Count)
	}
}

func TestCircuitBreaker(t *testing.T) {
	tracker := New(Options{MaxFailures: 3})
	const unit = "nginx.service"
	if !tracker.Allow(unit) {
		t.Fatal("breaker must start closed")
	}
	for i := 1; i <= 2; i++ {
		tracker.RecordFailure(unit)
		if !tracker.Allow(unit) {
			t.Fatalf("breaker opened after %d failures, want 3", i)
		}
	}
	tracker.RecordFailure(unit)
	if tracker.Allow(unit) {
		t.Fatal("breaker must open at the failure limit")
	}
	tracker.RecordFailure(unit)
	if !tracker.Open(unit) {
		t.Fatal("extra failures must keep the breaker open")
	}
	tracker.Reset(unit)
	if !tracker.Allow(unit) || tracker.Open(unit) {
		t.Fatal("admin reset must close the breaker")
	}
}

func TestTrackerIsConcurrencySafe(t *testing.T) {
	tracker := New(Options{Cooldown: time.Hour})
	at := time.Unix(1765000000, 0)
	const workers = 20
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tracker.Observe(Event{Unit: "nginx.service", Kind: "failed", Signature: "exit 1", At: at})
		}()
	}
	wg.Wait()
	rec := tracker.Observe(Event{Unit: "nginx.service", Kind: "failed", Signature: "exit 1", At: at})
	if rec.Count != workers+1 {
		t.Fatalf("count = %d, want %d", rec.Count, workers+1)
	}
}
