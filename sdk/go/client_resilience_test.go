package lowhunt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetriesTransientFailure(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if atomic.LoadInt32(&hits) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporary"}`))
			return
		}
		if r.Header.Get("X-Lowhunt-Client") == "" {
			t.Error("client header missing")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tool":"lowhunt","version":"2.4.0","events":[{"n":1}]}`))
	}))
	defer srv.Close()

	client := New(srv.URL)
	client.Backoff = time.Millisecond
	meta, err := client.Meta(context.Background())
	if err != nil {
		t.Fatalf("meta failed: %v", err)
	}
	if meta.Tool != "lowhunt" {
		t.Fatalf("unexpected payload: %+v", meta)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("expected 2 calls, got %d", got)
	}
	events, err := client.Events(context.Background(), "job1", 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("events: %v %v", events, err)
	}
}

func TestNoRetryOn404(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"unknown job"}`))
	}))
	defer srv.Close()

	client := New(srv.URL)
	client.Backoff = time.Millisecond
	_, err := client.Job(context.Background(), "nope", 0)
	if err == nil {
		t.Fatal("expected an error")
	}
	if apiErr, ok := err.(*APIError); !ok || apiErr.Status != 404 {
		t.Fatalf("expected APIError 404, got %T", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("404 must not be retried, got %d calls", got)
	}
}
