package render

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/remnawave/geocheck/internal/access"
	"github.com/remnawave/geocheck/internal/geo"
	"github.com/remnawave/geocheck/internal/reputation"
)

func TestMaskText(t *testing.T) {
	public := netip.MustParseAddr("203.0.113.7")
	hide := func(a netip.Addr) bool { return a == public }
	for in, want := range map[string]string{
		"session exits 203.0.113.7.":  "session exits 203.0.x.x.",
		"dial tcp 203.0.113.7:443: x": "dial tcp 203.0.x.x:443: x",
		"203.0.113.70 at 12:30:45":    "203.0.113.70 at 12:30:45",
	} {
		if got := maskText(in, hide); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	all := func(netip.Addr) bool { return true }
	if got := maskText("saw [2001:db8:1:2::7]:443", all); strings.Contains(got, "1:2::7") {
		t.Errorf("IPv6 left in %q", got)
	}
}

// Neither output may contain the address, wherever a check put it.
func TestMaskHidesPublicAddress(t *testing.T) {
	const ip = "203.0.113.7"
	r := Report{
		Identity:   geo.Identity{IPv4: netip.MustParseAddr(ip)},
		Interface:  ip,
		Proxy:      ip + ":1080",
		Reputation: &reputation.Info{Range: "203.0.113.0/24", Hostname: "host-203-0-113-7.example"},
		Access: []access.Result{
			{Detail: "token issued to 198.51.100.9, session exits " + ip},
			{Err: errors.New("dial " + ip + "->x: refused")},
		},
	}
	quota := Report{Identity: r.Identity, ReputationErr: reputation.ErrQuotaExceeded}
	Mask(&r, nil)
	Mask(&quota, nil)
	if !errors.Is(quota.ReputationErr, reputation.ErrQuotaExceeded) {
		t.Error("masking broke errors.Is")
	}

	var text, doc bytes.Buffer
	(&Output{W: &text, Theme: Theme{}, Width: 100}).Print(r)
	if err := JSON(&doc, r, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"0.113", "0-113", "198.51.100"} {
		if strings.Contains(text.String(), leak) || strings.Contains(doc.String(), leak) {
			t.Errorf("%q is still in the output", leak)
		}
	}
}
