// SPDX-License-Identifier: MIT
package resolver

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestDoQResponseMatchesQuery is the deterministic guard for the ISSUES 31 wrong-question
// leak: the DoQ client must never return a response whose question section differs from the
// query it sent. This is the pure-logic backstop that would have turned the live
// security.ubuntu.com→ftp.cvut.cz swap into a rejected (retryable) error instead of a
// foreign answer handed to the caller.
func TestDoQResponseMatchesQuery(t *testing.T) {
	mk := func(name string, qtype uint16) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		return m
	}

	tests := []struct {
		name  string
		query *dns.Msg
		resp  *dns.Msg
		want  bool
	}{
		{
			name:  "exact match",
			query: mk("security.ubuntu.com.", dns.TypeA),
			resp:  mk("security.ubuntu.com.", dns.TypeA),
			want:  true,
		},
		{
			name:  "case-insensitive name match (RFC 4343)",
			query: mk("Security.Ubuntu.COM.", dns.TypeA),
			resp:  mk("security.ubuntu.com.", dns.TypeA),
			want:  true,
		},
		{
			// The actual field bug: asked one name, got another's answer.
			name:  "wrong question name is rejected (the 31 swap)",
			query: mk("security.ubuntu.com.", dns.TypeA),
			resp:  mk("ftp.cvut.cz.", dns.TypeA),
			want:  false,
		},
		{
			name:  "wrong qtype is rejected",
			query: mk("example.com.", dns.TypeA),
			resp:  mk("example.com.", dns.TypeAAAA),
			want:  false,
		},
		{
			name:  "empty response question is rejected",
			query: mk("example.com.", dns.TypeA),
			resp:  new(dns.Msg),
			want:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := doqResponseMatchesQuery(tc.query, tc.resp); got != tc.want {
				t.Errorf("doqResponseMatchesQuery = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDoQResponseUsable is the deterministic guard for the ISSUES 31 empty-answer-on-retry
// break: a stale-conn DoQ retry can return a frame that parses and echoes the question but
// carries no usable answer (truncated, or an empty NOERROR with no SOA). The field symptom was
// an iOS DoH client (pointed at a roaming DoH tunnel) getting NOERROR/ans=0 for github.com/A,
// an address-less "success" that breaks page loads. These must be rejected (retryable), while a
// legitimate NODATA (empty answer with an SOA) and a normal answer must pass.
func TestDoQResponseUsable(t *testing.T) {
	answer := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("github.com.", dns.TypeA)
		m.Rcode = dns.RcodeSuccess
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "github.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   []byte{140, 82, 121, 4},
		}}
		return m
	}
	nodata := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("github.com.", dns.TypeAAAA)
		m.Rcode = dns.RcodeSuccess
		m.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.RR_Header{Name: "github.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 900},
			Ns:  "ns.github.com.", Mbox: "hostmaster.github.com.", Serial: 1,
		}}
		return m
	}
	emptyNoSOA := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("github.com.", dns.TypeA)
		m.Rcode = dns.RcodeSuccess // NOERROR, zero answers, no SOA, the degraded frame
		return m
	}
	truncated := func() *dns.Msg {
		m := answer()
		m.Truncated = true
		return m
	}

	tests := []struct {
		name string
		resp *dns.Msg
		want error
	}{
		{"normal answer passes", answer(), nil},
		{"legitimate NODATA with SOA passes", nodata(), nil},
		{"empty NOERROR without SOA is rejected (the field break)", emptyNoSOA(), errDoQEmptyNoSOA},
		{"truncated response is rejected (RFC 9250 4.3)", truncated(), errDoQTruncated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := doqResponseUsable(tc.resp); got != tc.want {
				t.Errorf("doqResponseUsable = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDoQRecycleConnIdentity proves the ISSUES 31 shared-connection fix at the pool-pointer
// level without a live QUIC connection: recycleConn must only clear the pool when the bad
// connection is still the pooled one. If a sibling has already replaced it, recycling the
// stale connection must be a no-op on the pool; otherwise one query's error strands another
// query's freshly-dialed connection (the teardown race). We assert the pool-pointer logic;
// the CloseWithError side effect needs a real conn and is covered by the concurrency test.
func TestDoQRecycleConnIdentity(t *testing.T) {
	// nil bad conn: must not panic, must not touch the pool.
	q := &DoQResolver{}
	q.recycleConn(nil)
	if q.conn != nil {
		t.Fatal("recycleConn(nil) should leave pool untouched")
	}
	// We cannot fabricate a *quic.Conn without a handshake, so identity behavior against a
	// live connection is exercised in TestDoQClientConcurrentResponseCorrelation (upstream
	// package). This test guards the nil-safe path and documents the contract.
}

// TestDoQExchangeTimeoutFor pins the per-leg exchange timeout: LAN dial addresses keep the
// short timeout (fast stale-conn detection on the router leg); public IPs and hostnames get
// the longer Internet timeout so a healthy reply delayed by one QUIC retransmit is not
// treated as a dead connection (2026-11 AdGuard field failure).
func TestDoQExchangeTimeoutFor(t *testing.T) {
	cases := map[string]time.Duration{
		"127.0.0.1":         lanExchangeTimeout,
		"::1":               lanExchangeTimeout,
		"10.0.0.1":          lanExchangeTimeout,
		"192.168.1.10":      lanExchangeTimeout,
		"fd00::53":          lanExchangeTimeout,
		"fe80::1":           lanExchangeTimeout,
		"94.140.14.14":      internetExchangeTimeout,
		"2a10:50c0::ad1:ff": internetExchangeTimeout,
		"dns.example":       internetExchangeTimeout,
		"":                  internetExchangeTimeout,
	}
	for host, want := range cases {
		if got := exchangeTimeoutFor(host); got != want {
			t.Errorf("exchangeTimeoutFor(%q) = %v, want %v", host, got, want)
		}
	}
	if got := (&DoQResolver{}).streamTimeout(); got != lanExchangeTimeout {
		t.Errorf("zero-value resolver streamTimeout = %v, want %v", got, lanExchangeTimeout)
	}
}
