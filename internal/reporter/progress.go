package reporter

import (
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/Aycan214/padlockgo/internal/analyze"
	"github.com/Aycan214/padlockgo/internal/i18n"
)

// progress knows which servers are being looked at and since when.
type progress struct {
	mu   sync.Mutex
	text string // what to say while no server is open
	open []waiting
	step analyze.Step
	busy bool // it is not over yet
}

type waiting struct {
	host  string
	since time.Time
}

func (p *progress) note(s analyze.Step) {
	switch p.step = s; s.Stage {
	case "discover":
		p.text, p.busy = i18n.Tf("Looking up hosts of %s in the public logs…", s.Host), true
	case "start":
		p.open, p.busy = append(p.open, waiting{s.Host, time.Now()}), true
	case "check":
		if i := slices.IndexFunc(p.open, func(w waiting) bool { return w.host == s.Host }); i >= 0 {
			p.open = slices.Delete(p.open, i, i+1)
		}
		p.text, p.busy = i18n.Tf("Checked %d of %d: %s", s.Done, s.Total, s.Host), len(p.open) > 0
	default:
		p.text, p.busy = "", false
	}
}

// line says what is going on and names up to n servers.
func (p *progress) line(n int) string {
	if len(p.open) == 0 {
		return p.text
	}
	var hosts []string
	for _, w := range p.open {
		hosts = append(hosts, w.host)
	}
	return i18n.Tf("Checked %d of %d, waiting for %s (%d s)", p.step.Done, p.step.Total, listed(hosts, n), int(time.Since(p.open[0].since).Seconds()))
}

// ProgressLine shows one changing line on a terminal while the check runs.
func ProgressLine(w io.Writer) (func(analyze.Step), func()) { return progressLine(w, time.Second) }

func progressLine(w io.Writer, every time.Duration) (func(analyze.Step), func()) {
	draw := func(p *progress) { fmt.Fprintf(w, "\r\x1b[K%s", Truncate(p.line(1), 76)) }
	step, stop := watch(every, draw, draw)
	return step, func() {
		stop()
		fmt.Fprint(w, "\r\x1b[K")
	}
}

// ProgressLog writes a line every ten seconds, for logs and pipes: a run that
// is over sooner says nothing.
func ProgressLog(w io.Writer) (func(analyze.Step), func()) { return progressLog(w, 10*time.Second) }

func progressLog(w io.Writer, every time.Duration) (func(analyze.Step), func()) {
	return watch(every, func(*progress) {}, func(p *progress) {
		if p.busy {
			fmt.Fprintln(w, p.line(3))
		}
	})
}

// watch calls onStep after every step and onTick from time to time, one at a
// time, until stop is called.
func watch(every time.Duration, onStep, onTick func(*progress)) (step func(analyze.Step), stop func()) {
	p := &progress{}
	quit, over := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				p.mu.Lock()
				onTick(p)
				p.mu.Unlock()
			case <-quit:
				return
			}
		}
	}()
	return func(s analyze.Step) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.note(s)
			onStep(p)
		}, func() {
			close(quit)
			<-over
		}
}
