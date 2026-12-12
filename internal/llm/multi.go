package llm

import (
	"context"
	"fmt"
	"sync"
)

// Provider is one OpenAI-compatible endpoint and model.
type Provider struct {
	Name    string `json:"name"`
	BaseURL string `json:"base_url"`
	Model   string `json:"model"`
	APIKey  string `json:"api_key"`
}

// MultiClient tries providers in order, starting with the last one that
// worked. A response from any provider is returned; only when every provider
// fails does Chat return an error.
type MultiClient struct {
	clients []Client
	names   []string

	mu   sync.Mutex
	last int
}

// NewMulti builds a MultiClient. Providers with an empty base URL or model
// are skipped; an empty result makes Chat fail clearly.
func NewMulti(providers []Provider) *MultiClient {
	m := &MultiClient{}
	for _, p := range providers {
		if p.BaseURL == "" || p.Model == "" {
			continue
		}
		m.clients = append(m.clients, &HTTPClient{BaseURL: p.BaseURL, Model: p.Model, APIKey: p.APIKey})
		name := p.Name
		if name == "" {
			name = p.Model
		}
		m.names = append(m.names, name)
	}
	return m
}

// Len reports how many providers are configured.
func (m *MultiClient) Len() int { return len(m.clients) }

// KeyHint shows whether a provider has a key without revealing it.
func (p Provider) KeyHint() string {
	if p.APIKey != "" {
		return "[configured]"
	}
	return "none"
}

// Chat implements Client.
func (m *MultiClient) Chat(ctx context.Context, req Request) (Response, error) {
	if len(m.clients) == 0 {
		return Response{}, fmt.Errorf("llm: no provider is configured")
	}
	m.mu.Lock()
	start := m.last
	m.mu.Unlock()

	var errs []error
	for offset := 0; offset < len(m.clients); offset++ {
		index := (start + offset) % len(m.clients)
		resp, err := m.clients[index].Chat(ctx, req)
		if err == nil {
			m.mu.Lock()
			m.last = index
			m.mu.Unlock()
			return resp, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", m.names[index], err))
		if ctx.Err() != nil {
			break
		}
	}
	return Response{}, fmt.Errorf("llm: every provider failed: %w", joinErrors(errs))
}

func joinErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	combined := errs[0]
	for _, err := range errs[1:] {
		combined = fmt.Errorf("%v; %w", combined, err)
	}
	return combined
}
