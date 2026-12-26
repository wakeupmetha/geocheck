package netx

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDoErrorHidesURL(t *testing.T) {
	s, err := New(context.Background(), Options{DoH: "off", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Port 1 on loopback: refused without leaving the machine.
	_, err = s.Do(context.Background(), V4, Request{URL: "http://127.0.0.1:1/v3/203.0.113.7?key=SECRET"})
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if msg := err.Error(); strings.Contains(msg, "SECRET") || strings.Contains(msg, "203.0.113.7") {
		t.Fatalf("the URL leaked into %q", msg)
	}
}
