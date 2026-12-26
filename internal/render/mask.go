package render

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/remnawave/geocheck/internal/detect"
	"github.com/remnawave/geocheck/internal/geo"
)

// ipToken finds candidates only; netip decides what is really an address.
var ipToken = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f:.]+|\d{1,3}(?:\.\d{1,3}){3}`)

// maskText masks every address in s that hide accepts.
func maskText(s string, hide func(netip.Addr) bool) string {
	return ipToken.ReplaceAllStringFunc(s, func(tok string) string {
		text := strings.TrimRight(tok, ".") // the full stop ending a sentence
		a, err := netip.ParseAddr(text)
		if err != nil || !hide(a.Unmap()) {
			return tok
		}
		return maskAddr(a.Unmap(), true) + tok[len(text):]
	})
}

// maskedError rewrites the text of an error and keeps it matchable by errors.Is.
type maskedError struct {
	error
	text string
}

func (e maskedError) Error() string { return e.text }
func (e maskedError) Unwrap() error { return e.error }

// Mask removes the public address from everything a report can print, in place.
// The identity header is masked where it is drawn, by MaskIP. Trace hops are
// left alone: they are other people's routers, and the point of the trace.
func Mask(r *Report, findings []detect.Finding) {
	r.MaskIP = true
	public := func(a netip.Addr) bool {
		return a == r.Identity.IPv4.Unmap() || a == r.Identity.IPv6.Unmap()
	}
	// A check's detail names an address only to say which exit a service saw,
	// and with split routing that is another address of the same person.
	anyAddr := func(netip.Addr) bool { return true }
	mask := func(err error) error {
		if err == nil {
			return nil
		}
		return maskedError{err, maskText(err.Error(), public)}
	}

	r.Interface = maskText(r.Interface, anyAddr)
	// The proxy is often the very exit the services saw.
	r.Proxy = maskText(r.Proxy, public)

	r.ReputationErr = mask(r.ReputationErr)
	if r.Reputation != nil {
		info := *r.Reputation
		// The range is most of the address, and reverse names often spell it out.
		info.Range, info.Hostname = "", ""
		info.Warning = maskText(info.Warning, public)
		r.Reputation = &info
	}

	for i := range findings {
		findings[i].Title = maskText(findings[i].Title, public)
		findings[i].Detail = maskText(findings[i].Detail, public)
	}
	for i := range r.Geo {
		for _, o := range []*geo.Outcome{&r.Geo[i].V4, &r.Geo[i].V6} {
			o.Value, o.Err = maskText(o.Value, public), mask(o.Err)
		}
	}
	for i := range r.Portal {
		p := &r.Portal[i]
		p.Redirect, p.Body = maskText(p.Redirect, public), maskText(p.Body, public)
		p.Detail, p.Err = maskText(p.Detail, public), mask(p.Err)
	}
	for i := range r.Access {
		r.Access[i].Detail, r.Access[i].Err = maskText(r.Access[i].Detail, anyAddr), mask(r.Access[i].Err)
	}
	for i := range r.AI {
		r.AI[i].Detail, r.AI[i].Err = maskText(r.AI[i].Detail, anyAddr), mask(r.AI[i].Err)
	}
	for _, tr := range r.Trace {
		if tr == nil {
			continue
		}
		tr.Err = mask(tr.Err)
		for i := range tr.Verdict.Notes {
			tr.Verdict.Notes[i] = maskText(tr.Verdict.Notes[i], public)
		}
	}
}
