package lowhunt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T) (*httptest.Server, *bool) {
	t.Helper()
	sawToken := new(bool)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/meta", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Lowhunt-Token") == "secret" {
			*sawToken = true
		}
		json.NewEncoder(w).Encode(map[string]any{"tool": "lowhunt", "version": "2.1.0", "checks": 65})
	})
	mux.HandleFunc("/api/v1/checks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"checks": []map[string]any{
			{"id": "LH-1", "name": "one", "severity": "low", "tags": []string{"x"}},
		}})
	})
	mux.HandleFunc("/api/v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["targets"] != "https://example.com" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "bad targets"})
			return
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]string{"id": "job1"})
	})
	mux.HandleFunc("/api/v1/jobs/job1", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"id": "job1", "status": "done",
			"results": []map[string]any{{
				"target":   map[string]string{"url": "https://example.com"},
				"counts":   map[string]int{"high": 1},
				"grade":    "C",
				"findings": []map[string]any{{"check": "LH-1", "severity": "high"}},
			}},
		})
	})
	mux.HandleFunc("/api/v1/history", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"history": []map[string]any{
			{"id": "job1", "targets": []string{"https://example.com"}, "counts": map[string]int{"high": 1}},
		}})
	})
	mux.HandleFunc("/api/v1/missing", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		json.NewEncoder(w).Encode(map[string]string{"error": "unknown"})
	})
	return httptest.NewServer(mux), sawToken
}

func TestRoundTrip(t *testing.T) {
	srv, sawToken := server(t)
	defer srv.Close()
	ctx := context.Background()
	c := New(srv.URL).WithToken("secret")

	meta, err := c.Meta(ctx)
	if err != nil {
		t.Fatalf("meta: %v", err)
	}
	if meta.Checks != 65 || meta.Version != "2.1.0" {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if !*sawToken {
		t.Fatal("token header not sent")
	}

	checks, err := c.Checks(ctx)
	if err != nil || len(checks) != 1 || checks[0].ID != "LH-1" {
		t.Fatalf("checks: %v %+v", err, checks)
	}

	id, err := c.Start(ctx, []string{"https://example.com"}, map[string]any{"max_pages": 5})
	if err != nil || id != "job1" {
		t.Fatalf("start: %v %q", err, id)
	}

	snap, err := c.Wait(ctx, id, 5*time.Second)
	if err != nil || snap.Status != "done" {
		t.Fatalf("wait: %v %+v", err, snap)
	}
	if len(snap.Results) != 1 || len(snap.Results[0].Findings) != 1 {
		t.Fatalf("results not parsed: %+v", snap.Results)
	}

	rows, err := c.History(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != "job1" {
		t.Fatalf("history: %v %+v", err, rows)
	}
}

func TestErrorsCarryStatusAndMessage(t *testing.T) {
	srv, _ := server(t)
	defer srv.Close()
	c := New(srv.URL)
	err := c.do(context.Background(), http.MethodGet, "/api/v1/missing", nil, nil)
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected APIError, got %T %v", err, err)
	}
	if apiErr.Status != 404 || !strings.Contains(apiErr.Message, "unknown") {
		t.Fatalf("bad error: %+v", apiErr)
	}
}

func TestStartRejectsEmptyTargets(t *testing.T) {
	srv, _ := server(t)
	defer srv.Close()
	c := New(srv.URL)
	if _, err := c.Start(context.Background(), []string{""}, nil); err == nil {
		t.Fatal("expected an error for an empty target list")
	}
}
