// SPDX-License-Identifier: MIT
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/rcvd-dns/rcvd/internal/config"
	"github.com/rcvd-dns/rcvd/internal/resolver"
	"github.com/rcvd-dns/rcvd/internal/statistics"
)

// delayResolver answers like echoQuestionResolver, but sleeps for names that start with "slow."
// (longer than the client's LAN exchange timeout) or "medium." (shorter).
type delayResolver struct{}

func (delayResolver) Resolve(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if len(msg.Question) == 1 {
		name := msg.Question[0].Name
		var d time.Duration
		switch {
		case strings.HasPrefix(name, "slow."):
			d = 3 * time.Second
		case strings.HasPrefix(name, "medium."):
			d = 1500 * time.Millisecond
		}
		if d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	return echoQuestionResolver{}.Resolve(ctx, msg)
}

func (delayResolver) Close() error { return nil }

// TestDoQSlowStreamDoesNotResetSiblings reproduces the 2026-11 field failure: one slow
// upstream reply trips the per-stream exchange timeout, and rcvd closed the shared pooled
// connection, failing every sibling query in flight on it ("Application error 0x0 (local):
// connection reset"). Each sibling failure counted toward the upstream's DOWN threshold.
//
// The siblings here are healthy: they are answered in 1.5s, inside the 2s LAN exchange
// timeout. They must complete on their first attempt; a sibling that needed the retry path
// (DoQIdleRetries) was torn down by the slow stream's recycle.
func TestDoQSlowStreamDoesNotResetSiblings(t *testing.T) {
	certPEM, keyPEM, err := generateSelfSignedCert([]string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("generate self-signed cert: %v", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	pin := config.SPKIPin(leaf)

	const addr = "127.0.0.1:18856"
	l, err := NewDOQListener(addr, &tls.Config{Certificates: []tls.Certificate{cert}}, delayResolver{}, nil, nil, nil, testLoggerDoQ())
	if err != nil {
		t.Fatalf("create DoQ listener: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); l.Close() }()
	go l.Serve(ctx)
	time.Sleep(300 * time.Millisecond)

	stats := &statistics.Stats{}
	client := resolver.NewDoQResolver("localhost", "127.0.0.1", 18856, pin, stats)
	defer client.Close()

	ask := func(name string) error {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		q.Id = 0
		qCtx, qCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer qCancel()
		_, err := client.Resolve(qCtx, q)
		return err
	}

	// Pool a connection first so every query below shares it.
	if err := ask("warm.example.com."); err != nil {
		t.Fatalf("warm-up query failed: %v", err)
	}

	// t=0: the slow query starts; its stream times out at t=2s.
	// t=1s: the siblings start; they are in flight at t=2s and answered at t=2.5s.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = ask("slow.example.com.") // outcome irrelevant; it exists to trip the timeout
	}()
	time.Sleep(1 * time.Second)

	const siblings = 4
	var sibErrs atomic.Int64
	for i := 0; i < siblings; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := ask("medium." + string(rune('a'+i)) + ".example.com."); err != nil {
				sibErrs.Add(1)
				t.Errorf("sibling %d failed: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	// The slow query itself takes the retry path once (Resolve retries at most once).
	// Anything above that is a sibling torn down.
	retries := atomic.LoadInt64(&stats.DoQIdleRetries)
	if retries > 1 {
		t.Fatalf("slow stream reset its siblings: DoQIdleRetries = %d, want <= 1 (only the slow query)", retries)
	}
}
