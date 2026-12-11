package node

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestEventBufferBoundsAndDrain(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBuffer(dir, 4, 1<<20)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 1; i <= 6; i++ {
		if err := b.Append([]byte(fmt.Sprintf("event-%d", i))); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	n, err := b.Len()
	if err != nil || n != 4 {
		t.Fatalf("Len = %d, %v; want 4 (oldest dropped)", n, err)
	}

	var got []string
	if err := b.Drain(context.Background(), func(_ context.Context, payload []byte) error {
		got = append(got, string(payload))
		return nil
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	want := []string{"event-3", "event-4", "event-5", "event-6"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("drained %v, want %v", got, want)
	}
	if n, _ := b.Len(); n != 0 {
		t.Fatalf("Len after drain = %d, want 0", n)
	}
}

func TestEventBufferRetriesAfterSendFailure(t *testing.T) {
	b, err := OpenBuffer(t.TempDir(), 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{"a", "b", "c"} {
		if err := b.Append([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	sent := 0
	err = b.Drain(context.Background(), func(_ context.Context, _ []byte) error {
		if sent == 1 {
			return fmt.Errorf("link down")
		}
		sent++
		return nil
	})
	if err == nil {
		t.Fatal("expected the send error to propagate")
	}
	if n, _ := b.Len(); n != 2 {
		t.Fatalf("Len = %d, want 2 (sent event removed, failed and later kept)", n)
	}
	var got []string
	if err := b.Drain(context.Background(), func(_ context.Context, payload []byte) error {
		got = append(got, string(payload))
		return nil
	}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if strings.Join(got, ",") != "b,c" {
		t.Fatalf("retry sent %v", got)
	}
}

func TestEventBufferPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBuffer(dir, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Append([]byte("before")); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenBuffer(dir, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Append([]byte("after")); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := reopened.Drain(context.Background(), func(_ context.Context, payload []byte) error {
		got = append(got, string(payload))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "before,after" {
		t.Fatalf("got %v, want order preserved", got)
	}
}

func TestEventBufferByteBound(t *testing.T) {
	b, err := OpenBuffer(t.TempDir(), 1000, 50)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := b.Append([]byte(strings.Repeat("x", 20))); err != nil {
			t.Fatal(err)
		}
	}
	n, err := b.Len()
	if err != nil {
		t.Fatal(err)
	}
	if n > 2 {
		t.Fatalf("Len = %d, want at most 2 under a 50-byte bound", n)
	}
	if n == 0 {
		t.Fatal("the newest event must always be kept")
	}
}

func TestEventBufferCancellation(t *testing.T) {
	b, err := OpenBuffer(t.TempDir(), 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Drain(ctx, func(context.Context, []byte) error { return nil }); err == nil {
		t.Fatal("expected a cancelled context to stop the drain")
	}
	if n, _ := b.Len(); n != 1 {
		t.Fatalf("Len = %d, want the event kept", n)
	}
	if _, err := OpenBuffer("", 0, 0); err == nil {
		t.Fatal("expected an empty directory to be rejected")
	}
}
