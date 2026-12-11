package web

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	defaultBufferSize = 64
	defaultQueueSize  = 16
)

// Event is one published dashboard update.
type Event struct {
	ID    uint64
	Topic string
	Data  string
}

type topicState struct {
	buffer []Event
	subs   map[chan Event]struct{}
}

// EventHub fans events out to SSE subscribers. Buffers keep the last events
// per topic so a reconnecting client can resume with Last-Event-ID.
type EventHub struct {
	mu         sync.Mutex
	next       uint64
	topics     map[string]*topicState
	bufferSize int
	queueSize  int
}

// NewEventHub creates a hub with bounded per-topic buffers and per-client queues.
func NewEventHub() *EventHub {
	return &EventHub{
		topics:     make(map[string]*topicState),
		bufferSize: defaultBufferSize,
		queueSize:  defaultQueueSize,
	}
}

func (h *EventHub) topic(name string) *topicState {
	st, ok := h.topics[name]
	if !ok {
		st = &topicState{subs: make(map[chan Event]struct{})}
		h.topics[name] = st
	}
	return st
}

// Publish records an event and delivers it to subscribers. A subscriber whose
// queue is full is dropped rather than blocking the publisher.
func (h *EventHub) Publish(topic, data string) Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next++
	ev := Event{ID: h.next, Topic: topic, Data: data}
	st := h.topic(topic)
	st.buffer = append(st.buffer, ev)
	if len(st.buffer) > h.bufferSize {
		st.buffer = st.buffer[len(st.buffer)-h.bufferSize:]
	}
	for ch := range st.subs {
		select {
		case ch <- ev:
		default:
			delete(st.subs, ch)
			close(ch)
		}
	}
	return ev
}

// Subscribe returns a channel of events after lastID plus an unsubscribe
// function. The channel is closed when the subscription is dropped.
func (h *EventHub) Subscribe(topic string, lastID uint64) (<-chan Event, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.topic(topic)
	ch := make(chan Event, h.queueSize)
	var replay []Event
	for _, ev := range st.buffer {
		if ev.ID > lastID {
			replay = append(replay, ev)
		}
	}
	if len(replay) > h.queueSize {
		replay = replay[len(replay)-h.queueSize:] // keep the newest
	}
	for _, ev := range replay {
		ch <- ev
	}
	st.subs[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := st.subs[ch]; ok {
			delete(st.subs, ch)
			close(ch)
		}
	}
}

var topicRE = regexp.MustCompile(`^(plans|server:[0-9]{1,19}|incident:[A-Za-z0-9_-]{1,64}|plan:[A-Za-z0-9_-]{1,64})$`)

// Publish sends an event on an allowlisted topic; any other topic is ignored.
func (s *Server) Publish(topic, data string) {
	if s.hub == nil || !topicRE.MatchString(topic) {
		return
	}
	s.hub.Publish(topic, data)
}

// SendEvent publishes and discards the result (controller Publisher interface).
func (h *EventHub) SendEvent(topic, data string) {
	h.Publish(topic, data)
}

// handleEvents streams server-sent events for one topic. Reconnecting clients
// resume with Last-Event-ID from the in-memory buffer (not the DB yet).
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, _ *session) {
	topic := r.URL.Query().Get("topic")
	if !topicRE.MatchString(topic) {
		http.Error(w, "invalid topic", http.StatusBadRequest)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	var lastID uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		lastID, _ = strconv.ParseUint(v, 10, 64)
	}
	events, unsubscribe := s.hub.Subscribe(topic, lastID)
	defer unsubscribe()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(w, "id: %d\nevent: update\n", ev.ID)
			for _, line := range strings.Split(ev.Data, "\n") {
				_, _ = fmt.Fprintf(w, "data: %s\n", strings.TrimSuffix(line, "\r"))
			}
			_, _ = fmt.Fprint(w, "\n")
			flusher.Flush()
		}
	}
}
