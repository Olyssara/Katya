// Package incidents merges duplicate failure reports and protects against
// runaway repair loops with a per-service circuit breaker.
// Fingerprints follow docs/protocol.md §6.1.
package incidents

import (
	"crypto/sha3"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const (
	defaultCooldown    = 10 * time.Minute
	defaultMaxFailures = 5
)

// Event is one failure report from the node (or SSH polling).
type Event struct {
	Unit      string
	Kind      string // failed | restart_loop | log_pattern | health_fail | resource
	Signature string // already normalized by the reporter
	Severity  string
	Summary   string
	At        time.Time
}

// Record is the merged incident state.
type Record struct {
	Fingerprint string
	Unit        string
	Kind        string
	Severity    string
	Summary     string
	Count       int
	FirstSeen   time.Time
	LastSeen    time.Time
	Merged      bool
}

// Options tunes the tracker.
type Options struct {
	Cooldown    time.Duration
	MaxFailures int
	Now         func() time.Time // test seam
}

// Tracker deduplicates incidents and holds the circuit breaker.
type Tracker struct {
	mu       sync.Mutex
	cooldown time.Duration
	max      int
	now      func() time.Time
	records  map[string]*Record
	failures map[string]int
	open     map[string]bool
}

// New creates a tracker.
func New(opts Options) *Tracker {
	t := &Tracker{
		cooldown: opts.Cooldown,
		max:      opts.MaxFailures,
		now:      opts.Now,
		records:  make(map[string]*Record),
		failures: make(map[string]int),
		open:     make(map[string]bool),
	}
	if t.cooldown <= 0 {
		t.cooldown = defaultCooldown
	}
	if t.max <= 0 {
		t.max = defaultMaxFailures
	}
	if t.now == nil {
		t.now = time.Now
	}
	return t
}

// Fingerprint is SHA3-256 over NUL-separated fields, so different field
// splits can never collide.
func Fingerprint(unit, kind, normalized string) string {
	sum := sha3.Sum256([]byte(strings.Join([]string{unit, kind, normalized}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// Observe merges an event into an existing incident inside the cooldown or
// starts a new one. It returns a copy, safe to use after the lock is released.
func (t *Tracker) Observe(ev Event) Record {
	t.mu.Lock()
	defer t.mu.Unlock()

	if ev.At.IsZero() {
		ev.At = t.now()
	}
	fp := Fingerprint(ev.Unit, ev.Kind, ev.Signature)
	rec, ok := t.records[fp]
	if ok && ev.At.Sub(rec.LastSeen) < t.cooldown {
		rec.Count++
		if ev.At.After(rec.LastSeen) {
			rec.LastSeen = ev.At
		}
		rec.Severity = ev.Severity
		rec.Summary = ev.Summary
		rec.Merged = true
		return *rec
	}
	t.records[fp] = &Record{
		Fingerprint: fp,
		Unit:        ev.Unit,
		Kind:        ev.Kind,
		Severity:    ev.Severity,
		Summary:     ev.Summary,
		Count:       1,
		FirstSeen:   ev.At,
		LastSeen:    ev.At,
	}
	return *t.records[fp]
}

// Allow reports whether the agent may act on the unit. An open breaker
// requires an admin Reset.
func (t *Tracker) Allow(unit string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.open[unit]
}

// RecordFailure counts a failed repair attempt and opens the breaker at the
// limit.
func (t *Tracker) RecordFailure(unit string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failures[unit]++
	if t.failures[unit] >= t.max {
		t.open[unit] = true
	}
}

// Open reports whether the breaker is open for the unit.
func (t *Tracker) Open(unit string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.open[unit]
}

// Reset clears the breaker and failure count after admin review.
func (t *Tracker) Reset(unit string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.open, unit)
	delete(t.failures, unit)
}
