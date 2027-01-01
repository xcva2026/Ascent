// Package lowhunt is a dependency-free client for the lowhunt console API.
//
//	client := lowhunt.New("http://127.0.0.1:8808").WithToken("...")
//	id, _ := client.Start(ctx, []string{"https://example.com"}, nil)
//	snap, _ := client.Wait(ctx, id, 2*time.Minute)
//	for _, r := range snap.Results { fmt.Println(r.Counts) }
//
// Only the standard library is used: the API is small, and a generated client
// would be more code than this file.
package lowhunt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// APIError is returned for any non-2xx answer.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%d: %s", e.Status, e.Message) }

// Client talks to one console instance.
type Client struct {
	Base    string
	Token   string
	HTTP    *http.Client
	Retries int
	Backoff time.Duration
	// ClientID is sent as X-Lowhunt-Client so the console can tell callers apart.
	ClientID string
}

// New returns a client with a sensible timeout and a polite retry policy: three
// attempts, exponential backoff, and only for statuses that mean "try again".
func New(base string) *Client {
	return &Client{
		Base:     strings.TrimRight(base, "/"),
		HTTP:     &http.Client{Timeout: 30 * time.Second},
		Retries:  3,
		Backoff:  500 * time.Millisecond,
		ClientID: "go/1.0.0b2",
	}
}

// WithToken sets the console token (required beyond loopback).
func (c *Client) WithToken(token string) *Client { c.Token = token; return c }

// retryable reports whether a status is worth another attempt.
func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var raw []byte
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return err
		}
		raw = encoded
	}

	attempts := c.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		err := c.doOnce(ctx, method, path, raw, out)
		if err == nil {
			return nil
		}
		lastErr = err
		apiErr, isAPI := err.(*APIError)
		transient := !isAPI || retryable(apiErr.Status)
		if !transient || attempt+1 == attempts {
			break
		}
		// Backoff outside any lock; a sleeping retry must not hold a slot.
		delay := c.Backoff << attempt
		if delay <= 0 {
			delay = time.Millisecond
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return lastErr
}

func (c *Client) doOnce(ctx context.Context, method, path string, raw []byte, out any) error {
	var reader io.Reader
	if raw != nil {
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.ClientID != "" {
		req.Header.Set("X-Lowhunt-Client", c.ClientID)
	}
	if c.Token != "" {
		req.Header.Set("X-Lowhunt-Token", c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var payload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &payload)
		msg := payload.Error
		if msg == "" {
			msg = strings.TrimSpace(string(respBody))
		}
		return &APIError{Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

// Meta is the tool version and defaults.
type Meta struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Checks  int    `json:"checks"`
}

// Check is one catalogue entry.
type Check struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Tags     []string `json:"tags"`
	Summary  string   `json:"summary"`
}

// Finding is one reported issue.
type Finding struct {
	ID         string `json:"id"`
	Check      string `json:"check"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Title      string `json:"title"`
	URL        string `json:"url"`
}

// Result is one scanned target.
type Result struct {
	Target struct {
		URL string `json:"url"`
	} `json:"target"`
	Counts   map[string]int `json:"counts"`
	Grade    string         `json:"grade"`
	Score    float64        `json:"score"`
	Tech     []string       `json:"tech"`
	Findings []Finding      `json:"findings"`
}

// Snapshot is the poll response.
type Snapshot struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	Error   string   `json:"error"`
	Results []Result `json:"results"`
	Reports []string `json:"reports"`
}

// HistoryRow is one stored run (summary only).
type HistoryRow struct {
	ID      string         `json:"id"`
	Created string         `json:"created"`
	Status  string         `json:"status"`
	Targets []string       `json:"targets"`
	Counts  map[string]int `json:"counts"`
	Risk    float64        `json:"risk_score"`
}

// Meta fetches version information.
func (c *Client) Meta(ctx context.Context) (Meta, error) {
	var out Meta
	err := c.do(ctx, http.MethodGet, "/api/v1/meta", nil, &out)
	return out, err
}

// Checks fetches the catalogue.
func (c *Client) Checks(ctx context.Context) ([]Check, error) {
	var out struct {
		Checks []Check `json:"checks"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/checks", nil, &out)
	return out.Checks, err
}

// Start launches a scan and returns its id.
func (c *Client) Start(ctx context.Context, targets []string, options map[string]any) (string, error) {
	if options == nil {
		options = map[string]any{}
	}
	payload := map[string]any{"targets": strings.Join(targets, "\n"), "options": options}
	var out struct {
		ID string `json:"id"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/jobs", payload, &out)
	return out.ID, err
}

// Job fetches a snapshot with events after since.
// JobWait is the long-poll form of Job: it returns as soon as the console has
// news, the job ends, or waitSeconds elapse (the server caps the wait itself).
func (c *Client) JobWait(ctx context.Context, id string, since int, waitSeconds float64) (Snapshot, error) {
	var out Snapshot
	path := fmt.Sprintf("/api/v1/jobs/%s?since=%d&wait=%g", id, since, waitSeconds)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) Job(ctx context.Context, id string, since int) (Snapshot, error) {
	var out Snapshot
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/jobs/%s?since=%d", id, since), nil, &out)
	return out, err
}

// Wait polls until the job finishes or the timeout expires.
func (c *Client) Wait(ctx context.Context, id string, timeout time.Duration) (Snapshot, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap, err := c.Job(ctx, id, 0)
		if err != nil {
			return snap, err
		}
		switch snap.Status {
		case "done", "error", "cancelled":
			return snap, nil
		}
		select {
		case <-ctx.Done():
			return snap, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return Snapshot{}, fmt.Errorf("job %s did not finish in %s", id, timeout)
}

// Events returns the incremental events for a job. Poll with a moving cursor.
func (c *Client) Events(ctx context.Context, id string, since int) ([]map[string]any, error) {
	var payload struct {
		Events []map[string]any `json:"events"`
	}
	path := fmt.Sprintf("/api/v1/jobs/%s?since=%d", id, since)
	if err := c.do(ctx, http.MethodGet, path, nil, &payload); err != nil {
		return nil, err
	}
	return payload.Events, nil
}

// Cancel asks the server to stop a running job.
func (c *Client) Cancel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/jobs/"+id+"/cancel", map[string]any{}, nil)
}

// History lists stored runs.
func (c *Client) History(ctx context.Context) ([]HistoryRow, error) {
	var out struct {
		History []HistoryRow `json:"history"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/history", nil, &out)
	return out.History, err
}

// Diff compares two stored runs.
func (c *Client) Diff(ctx context.Context, baseline, current string) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/api/v1/diff",
		map[string]string{"baseline": baseline, "current": current}, &out)
	return out, err
}
