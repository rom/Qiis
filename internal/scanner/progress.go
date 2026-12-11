package scanner

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// progress renders a live single-line scan progress indicator to a writer
// (normally stderr). It is safe for concurrent updates from worker goroutines.
type progress struct {
	w       io.Writer
	enabled bool

	total    int64
	done     int64
	open     int64
	httpResp int64
	iis      int64
	aspnet   int64
	findings int64
	kev      int64

	mu    sync.Mutex
	start time.Time
	last  time.Time
}

func newProgress(w io.Writer, total int, enabled bool) *progress {
	return &progress{
		w:       w,
		enabled: enabled && w != nil && total > 0,
		total:   int64(total),
		start:   time.Now(),
	}
}

// completed records one finished job and its headline facts, then renders
// (throttled) so the line keeps moving without flooding the terminal.
func (p *progress) completed(sr ServiceResult) {
	if p == nil || !p.enabled {
		return
	}
	atomic.AddInt64(&p.done, 1)
	if sr.Reachable {
		atomic.AddInt64(&p.open, 1)
	}
	if sr.HTTP {
		atomic.AddInt64(&p.httpResp, 1)
	}
	if sr.IIS != nil {
		if sr.IIS.IsIIS {
			atomic.AddInt64(&p.iis, 1)
		}
		if sr.IIS.ASPNet {
			atomic.AddInt64(&p.aspnet, 1)
		}
		for _, f := range sr.IIS.Vulns {
			atomic.AddInt64(&p.findings, 1)
			if f.KEV {
				atomic.AddInt64(&p.kev, 1)
			}
		}
	}
	p.render(false)
}

func (p *progress) render(final bool) {
	if p == nil || !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if !final && now.Sub(p.last) < 100*time.Millisecond {
		return
	}
	p.last = now

	done := atomic.LoadInt64(&p.done)
	pct := 0
	if p.total > 0 {
		pct = int(done * 100 / p.total)
	}
	elapsed := now.Sub(p.start).Seconds()
	rate := 0.0
	if elapsed > 0 {
		rate = float64(done) / elapsed
	}
	line := fmt.Sprintf("\r[%3d%%] %d/%d scanned  open:%d  http:%d  IIS:%d  ASP.NET:%d  findings:%d  KEV:%d  %.0f/s   ",
		pct, done, p.total,
		atomic.LoadInt64(&p.open), atomic.LoadInt64(&p.httpResp),
		atomic.LoadInt64(&p.iis), atomic.LoadInt64(&p.aspnet),
		atomic.LoadInt64(&p.findings), atomic.LoadInt64(&p.kev), rate)
	fmt.Fprint(p.w, line)
	if final {
		fmt.Fprint(p.w, "\n")
	}
}

// finish prints the final progress line with a trailing newline.
func (p *progress) finish() { p.render(true) }
