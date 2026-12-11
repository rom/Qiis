package scanner

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// rateLimiter is a simple global token-bucket limiter. A rate <= 0 disables
// limiting.
type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
	enabled  bool
}

func newRateLimiter(perSec float64) *rateLimiter {
	if perSec <= 0 {
		return &rateLimiter{enabled: false}
	}
	return &rateLimiter{
		enabled:  true,
		interval: time.Duration(float64(time.Second) / perSec),
	}
}

func (l *rateLimiter) wait(ctx context.Context) {
	if l == nil || !l.enabled {
		return
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()

	if wait <= 0 {
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// perHostGate bounds concurrency per host. A limit <= 0 disables it.
type perHostGate struct {
	limit int
	mu    sync.Mutex
	gates map[string]chan struct{}
}

func newPerHostGate(limit int) *perHostGate {
	return &perHostGate{limit: limit, gates: map[string]chan struct{}{}}
}

func (g *perHostGate) chanFor(host string) chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	ch, ok := g.gates[host]
	if !ok {
		ch = make(chan struct{}, g.limit)
		g.gates[host] = ch
	}
	return ch
}

func (g *perHostGate) acquire(host string) {
	if g.limit <= 0 {
		return
	}
	g.chanFor(host) <- struct{}{}
}

func (g *perHostGate) release(host string) {
	if g.limit <= 0 {
		return
	}
	select {
	case <-g.chanFor(host):
	default:
	}
}

func jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(max)))
}
