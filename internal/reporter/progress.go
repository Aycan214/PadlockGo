package reporter

import (
	"fmt"
	"io"

	"github.com/Aycan214/padlockgo/internal/analyze"
	"github.com/Aycan214/padlockgo/internal/i18n"
)

// ProgressLine shows one changing line while the check runs.
func ProgressLine(w io.Writer) (func(analyze.Step), func()) {
	return func(s analyze.Step) {
			text := ""
			switch s.Stage {
			case "discover":
				text = i18n.Tf("Looking up hosts of %s in the public logs…", s.Host)
			case "check":
				text = i18n.Tf("Checked %d of %d: %s", s.Done, s.Total, s.Host)
			}
			fmt.Fprintf(w, "\r\x1b[K%s", Truncate(text, 76))
		}, func() {
			fmt.Fprint(w, "\r\x1b[K")
		}
}
