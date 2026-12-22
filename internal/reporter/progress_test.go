package reporter

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/analyze"
)

// buffer is a file that two goroutines write to.
type buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func until(t *testing.T, out *buffer, want string) {
	t.Helper()
	for range 200 {
		if strings.Contains(out.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no %q in %q", want, out.String())
}

// In a log nothing moves, so it says from time to time what takes so long.
func TestProgressLog(t *testing.T) {
	var out buffer
	step, stop := progressLog(&out, 20*time.Millisecond)
	step(analyze.Step{Stage: "start", Host: "slow.example", Total: 3})
	step(analyze.Step{Stage: "start", Host: "quick.example", Total: 3})
	until(t, &out, "Checked 0 of 3, waiting for slow.example, quick.example (0 s)\n")
	step(analyze.Step{Stage: "check", Host: "quick.example", Done: 1, Total: 3})
	until(t, &out, "Checked 1 of 3, waiting for slow.example (0 s)\n")
	step(analyze.Step{Stage: "check", Host: "slow.example", Done: 2, Total: 3})
	stop()
	end := out.String()
	time.Sleep(60 * time.Millisecond)
	if out.String() != end || strings.Contains(end, "\x1b") {
		t.Errorf("%q", out.String())
	}
}

// A quick run leaves no trace in the log.
func TestProgressLogStaysQuiet(t *testing.T) {
	var out buffer
	step, stop := ProgressLog(&out)
	step(analyze.Step{Stage: "start", Host: "a.example", Total: 1})
	step(analyze.Step{Stage: "check", Host: "a.example", Done: 1, Total: 1})
	step(analyze.Step{Stage: "done"})
	stop()
	if out.String() != "" {
		t.Errorf("%q", out.String())
	}
}

// On a terminal one line changes, also while a single server is slow.
func TestProgressLine(t *testing.T) {
	var out buffer
	step, stop := progressLine(&out, 20*time.Millisecond)
	step(analyze.Step{Stage: "discover", Host: "example.com"})
	until(t, &out, "Looking up hosts of example.com")
	step(analyze.Step{Stage: "start", Host: "slow.example", Total: 1})
	first := len(out.String())
	time.Sleep(100 * time.Millisecond)
	if !strings.Contains(out.String()[first:], "waiting for slow.example") {
		t.Errorf("the line stands still: %q", out.String())
	}
	stop()
	if !strings.HasSuffix(out.String(), "\r\x1b[K") || strings.Contains(out.String(), "\n") {
		t.Errorf("%q", out.String())
	}
}
