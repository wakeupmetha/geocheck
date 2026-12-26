package netx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A DoH server that accepts and never answers must cost a fraction of the
// request budget, leaving the system resolver time to do the job.
func TestStalledDoHFallsBackInTime(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	const budget = time.Second
	s, err := New(context.Background(), Options{DoH: "off", Timeout: budget})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.resolver.dohURL = srv.URL

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if addrs, err := s.resolver.Lookup(ctx, "localhost", V4); err != nil || len(addrs) == 0 {
		t.Fatalf("no fallback answer: %v, %v", addrs, err)
	}

	// The same server given explicitly is rejected at startup.
	s.resolver.requestC = srv.URL
	s.resolver.dohURL = ""
	s.resolver.warmup(context.Background())
	if got := s.resolver.Active(); got != "" {
		t.Fatalf("stalled resolver %q was accepted", got)
	}
}
