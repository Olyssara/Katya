package node

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	defaultBufferEvents = 50000
	defaultBufferBytes  = 64 << 20
	bufferPrefix        = "evt-"
	bufferSuffix        = ".json"
)

// EventBuffer is a bounded, disk-backed queue of unsent node messages. It
// survives controller outages: events are appended while disconnected and
// drained in order when the link returns. The oldest events are dropped first
// when a bound is exceeded.
type EventBuffer struct {
	dir       string
	maxEvents int
	maxBytes  int64

	mu   sync.Mutex
	next int64
}

// OpenBuffer opens (creating if needed) a buffer in dir.
func OpenBuffer(dir string, maxEvents int, maxBytes int64) (*EventBuffer, error) {
	if dir == "" {
		return nil, fmt.Errorf("node: buffer directory is required")
	}
	if maxEvents <= 0 {
		maxEvents = defaultBufferEvents
	}
	if maxBytes <= 0 {
		maxBytes = defaultBufferBytes
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("node: create buffer dir: %w", err)
	}
	b := &EventBuffer{dir: dir, maxEvents: maxEvents, maxBytes: maxBytes}
	names, err := b.names()
	if err != nil {
		return nil, err
	}
	if len(names) > 0 {
		if seq, err := parseSequence(names[len(names)-1]); err == nil {
			b.next = seq
		}
	}
	return b, nil
}

func (b *EventBuffer) names() ([]string, error) {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return nil, fmt.Errorf("node: read buffer: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), bufferPrefix) || !strings.HasSuffix(entry.Name(), bufferSuffix) {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

func parseSequence(name string) (int64, error) {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(name, bufferPrefix), bufferSuffix)
	return strconv.ParseInt(trimmed, 10, 64)
}

// Append persists one event and enforces the bounds.
func (b *EventBuffer) Append(payload []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	name := fmt.Sprintf("%s%020d%s", bufferPrefix, b.next, bufferSuffix)
	tmp := filepath.Join(b.dir, name+".tmp")
	final := filepath.Join(b.dir, name)
	if err := os.WriteFile(tmp, payload, 0600); err != nil {
		return fmt.Errorf("node: write buffer event: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("node: commit buffer event: %w", err)
	}
	return b.enforceBounds()
}

func (b *EventBuffer) enforceBounds() error {
	names, err := b.names()
	if err != nil {
		return err
	}
	var total int64
	sizes := make([]int64, len(names))
	for i, name := range names {
		info, err := os.Stat(filepath.Join(b.dir, name))
		if err != nil {
			return fmt.Errorf("node: stat buffer event: %w", err)
		}
		sizes[i] = info.Size()
		total += info.Size()
	}
	// Keep the newest event even if it alone exceeds maxBytes.
	for i := 0; i < len(names); i++ {
		if len(names)-i <= b.maxEvents && total <= b.maxBytes {
			break
		}
		if err := os.Remove(filepath.Join(b.dir, names[i])); err != nil {
			return fmt.Errorf("node: drop buffered event: %w", err)
		}
		total -= sizes[i]
	}
	return nil
}

// Drain sends buffered events in order. An event is removed only after send
// succeeds, so a failure keeps it (and everything after it) for a retry.
func (b *EventBuffer) Drain(ctx context.Context, send func(ctx context.Context, payload []byte) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	names, err := b.names()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, err := os.ReadFile(filepath.Join(b.dir, name))
		if err != nil {
			return fmt.Errorf("node: read buffered event: %w", err)
		}
		if err := send(ctx, payload); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(b.dir, name)); err != nil {
			return fmt.Errorf("node: remove sent event: %w", err)
		}
	}
	return nil
}

// Len returns the number of buffered events.
func (b *EventBuffer) Len() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	names, err := b.names()
	if err != nil {
		return 0, err
	}
	return len(names), nil
}
