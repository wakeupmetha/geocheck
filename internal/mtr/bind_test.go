package mtr

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/remnawave/geocheck/internal/netx"
)

// A trace has to leave through the interface it was given, so the engine must
// really bind to it: a missing one is an error, not something to ignore.
func TestEngineBindsToInterface(t *testing.T) {
	if netx.BindToDevice("x") == nil {
		t.Skip("no per-socket interface binding on this platform")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	loopback := ""
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback != 0 {
			loopback = i.Name
		}
	}
	dst := netip.MustParseAddr("127.0.0.1")
	e, err := newEngine(netx.V4, netip.Addr{}, loopback)
	if err != nil {
		t.Skipf("no ICMP socket here: %v", err)
	}
	defer func() { _ = e.Close() }()
	if r, _, err := e.probe(context.Background(), dst, 5, 2*time.Second); err != nil || !r.final {
		t.Fatalf("loopback did not answer through %s: %+v, %v", loopback, r, err)
	}

	if e, err := newEngine(netx.V4, netip.Addr{}, "no-such-if0"); err == nil {
		_ = e.Close()
		t.Fatal("a missing interface was accepted")
	}
}
