package reporter

import (
	"fmt"
	"html"

	"github.com/Aycan214/padlockgo/internal/scanner"
)

// RenderBadge returns a shields.io-style SVG badge with the readiness score,
// for a README or a status page.
func RenderBadge(rep *scanner.Report) []byte {
	r := scanner.ComputeReadiness(rep)
	value, color := fmt.Sprintf("%d · %s", r.Score, verdictWord(r.Verdict)), "#9f9f9f"
	switch r.Verdict {
	case scanner.VerdictReady:
		color = "#2e9d5b"
	case scanner.VerdictNeedsWork:
		color = "#d39b1e"
	case scanner.VerdictNotReady:
		color = "#cf3d33"
	default:
		value = "incomplete"
	}
	const label = "tls"
	lw, vw := textWidth(label)+20, textWidth(value)+20
	w := lw + vw
	return []byte(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
<title>%s: %s (PadlockGo)</title>
<linearGradient id="s" x2="0" y2="100%%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="%d" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="%d" height="20" fill="#555"/><rect x="%d" width="%d" height="20" fill="%s"/><rect width="%d" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="%d" y="15" fill="#010101" fill-opacity=".3">%s</text><text x="%d" y="14">%s</text>
<text x="%d" y="15" fill="#010101" fill-opacity=".3">%s</text><text x="%d" y="14">%s</text>
</g></svg>
`, w, label, html.EscapeString(value), label, html.EscapeString(value),
		w, lw, lw, vw, color, w,
		lw/2, label, lw/2, label,
		lw+vw/2, html.EscapeString(value), lw+vw/2, html.EscapeString(value)))
}

func verdictWord(v scanner.Verdict) string {
	switch v {
	case scanner.VerdictReady:
		return "ready"
	case scanner.VerdictNeedsWork:
		return "needs work"
	case scanner.VerdictNotReady:
		return "not ready"
	}
	return "incomplete"
}

// textWidth approximates the width of 11px Verdana text.
func textWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r == ' ' || r == '·' || r == 'i' || r == 'l' || r == 't' || r == 'f' || r == 'j' || r == 'r':
			w += 4
		case r >= '0' && r <= '9':
			w += 7
		case r == 'm' || r == 'w':
			w += 10
		default:
			w += 7
		}
	}
	return w
}
