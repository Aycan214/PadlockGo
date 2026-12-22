package reporter

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/version"
)

// html/template escapes everything taken from a server, so a hostile
// one cannot inject script into the report.
var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"t":          i18n.T,
	"tf":         i18n.Tf,
	"why":        AcceptedWhy,
	"join":       func(s []string) string { return strings.Join(s, ", ") },
	"day":        dayText,
	"where":      where,
	"reviewNote": func() string { return i18n.T(reviewNote) },
}).Parse(htmlTemplate))

var htmlFilterScriptHash = func() string {
	sum := sha256.Sum256([]byte(htmlFilterScript))
	return base64.StdEncoding.EncodeToString(sum[:])
}()

type htmlSeverity struct {
	Key   string
	Label string
	Class string
	Count int
}

type htmlFinding struct {
	scanner.Finding
	Index       int
	Label       string
	Class       string
	SeverityKey string
	CategoryKey string
	ShowNew     bool
}

type htmlData struct {
	Target        string
	Version       string
	GeneratedAt   string
	Duration      string
	Checks        []scanner.CheckResult
	Severities    []htmlSeverity
	Findings      []htmlFinding
	TopPriorities []htmlFinding
	Total         int
	IssueCount    int
	InfoCount     int
	Gate          scanner.GateResult
	Limits        []scanner.Limit
	DataAge       string
	Sources       string
	Notes         []string
	Missing       []Missing
	MissingCount  int
	Servers       []Server
	ManyHosts     bool // say in every closed row which server it is about
	Days          []Day
	Clean         bool
	Accepted      []scanner.Accepted
	ShowGate      bool
	Interrupted   bool
	Disclaimer    string
	Readiness     htmlReadiness
	Scope         string
	Lang          string
	ScriptHash    string
	FilterScript  template.JS
}

type htmlCategory struct {
	Key      string
	Label    string
	Score    int
	Findings int
	Tone     string
}

type htmlReadiness struct {
	Score       int
	ScoreTone   string
	Verdict     string
	VerdictTone string
	Reason      string
	Categories  []htmlCategory
}

func newHTMLReadiness(r scanner.Readiness) htmlReadiness {
	out := htmlReadiness{Score: r.Score, ScoreTone: scoreTone(r.Score), Verdict: r.Verdict.Label(), VerdictTone: verdictTone(r.Verdict), Reason: r.Reason}
	for _, c := range r.Categories {
		out.Categories = append(out.Categories, htmlCategory{
			Key:      string(c.Category),
			Label:    c.Label,
			Score:    c.Score,
			Findings: c.Findings,
			Tone:     scoreTone(c.Score),
		})
	}
	return out
}

func severityClass(s scanner.Severity) string { return "sev-" + s.String() }

// RenderHTML builds a standalone interactive dark-mode HTML report.
func RenderHTML(rep *scanner.Report, gates scanner.Gates) ([]byte, error) {
	counts := rep.Counts()
	infoCount := counts[scanner.SeverityInfo]
	total := counts.Total()
	data := htmlData{
		Target:       rep.Target,
		Version:      version.String(),
		GeneratedAt:  rep.FinishedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
		Duration:     FormatDuration(rep.Duration()),
		Checks:       rep.Checks,
		Total:        total,
		IssueCount:   total - infoCount,
		InfoCount:    infoCount,
		Gate:         gates.Severity,
		ShowGate:     gates.Severity.Enabled || rep.Interrupted,
		Limits:       gates.Limits,
		DataAge:      DataText(rep),
		Sources:      SourcesText(rep),
		Notes:        rep.Notes,
		Missing:      NotChecked(rep),
		MissingCount: len(rep.Coverage.NotChecked),
		Servers:      Servers(rep),
		Days:         Calendar(rep),
		Accepted:     rep.Accepted,
		Clean:        scanner.ComputeReadiness(rep).Verdict == scanner.VerdictReady,
		Interrupted:  rep.Interrupted,
		Disclaimer:   i18n.T(Disclaimer),
		Readiness:    newHTMLReadiness(scanner.ComputeReadiness(rep)),
		Scope:        ScopeText(rep),
		Lang:         i18n.Lang(),
		ScriptHash:   htmlFilterScriptHash,
		FilterScript: template.JS(htmlFilterScript), //nolint:gosec // static script, locked by CSP sha256 hash
	}
	for _, s := range scanner.AllSeverities {
		data.Severities = append(data.Severities, htmlSeverity{Key: s.String(), Label: s.Label(), Class: severityClass(s), Count: counts[s]})
	}
	for i, f := range rep.Findings {
		data.Findings = append(data.Findings, htmlFinding{
			Finding:     f,
			Index:       i,
			Label:       f.Severity.Label(),
			Class:       severityClass(f.Severity),
			SeverityKey: f.Severity.String(),
			CategoryKey: string(f.Category),
			ShowNew:     rep.BaselineApplied && f.New,
		})
	}
	for _, f := range rep.Findings {
		data.ManyHosts = data.ManyHosts || where(f) != where(rep.Findings[0])
	}
	data.TopPriorities = pickTopPriorities(data.Findings, 5)
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// pickTopPriorities selects up to limit highest-impact non-info findings with
// unique rule IDs. Critical/high issues always come first; among medium/low it
// keeps at most 2 per category on the first pass so the executive summary
// surfaces different kinds of issues.
func pickTopPriorities(findings []htmlFinding, limit int) []htmlFinding {
	var out []htmlFinding
	seenRule := map[string]bool{}
	catCount := map[string]int{}
	add := func(f htmlFinding) {
		seenRule[f.RuleID] = true
		catCount[f.CategoryKey]++
		out = append(out, f)
	}
	for _, f := range findings {
		if len(out) >= limit {
			return out
		}
		if f.Severity == scanner.SeverityInfo || seenRule[f.RuleID] {
			continue
		}
		if f.Severity < scanner.SeverityHigh && catCount[f.CategoryKey] >= 2 {
			continue
		}
		add(f)
	}
	for _, f := range findings {
		if len(out) >= limit {
			break
		}
		if f.Severity == scanner.SeverityInfo || seenRule[f.RuleID] {
			continue
		}
		add(f)
	}
	return out
}

const htmlFilterScript = `(function(){
  var cat = 'all', sev = 'all', hideInfo = false, q = '';
  var cards = Array.prototype.slice.call(document.querySelectorAll('details.finding'));
  var catBtns = Array.prototype.slice.call(document.querySelectorAll('[data-cat-btn]'));
  var sevBtns = Array.prototype.slice.call(document.querySelectorAll('[data-sev-btn]'));
  var sevCards = Array.prototype.slice.call(document.querySelectorAll('[data-filter-sev]'));
  var catRows = Array.prototype.slice.call(document.querySelectorAll('[data-filter-cat]'));
  var searchEl = document.getElementById('finding-search');
  var infoToggle = document.getElementById('toggle-info');
  var countEl = document.getElementById('visible-count');
  var emptyEl = document.getElementById('empty-filter');
  var resetBtn = document.getElementById('reset-filters');
  var expandBtn = document.getElementById('expand-all');
  var collapseBtn = document.getElementById('collapse-all');
  var findingsCard = document.getElementById('findings-section');

  function apply() {
    var shown = 0;
    var needle = q.trim().toLowerCase();
    for (var i = 0; i < cards.length; i++) {
      var el = cards[i];
      var ec = el.getAttribute('data-cat');
      var es = el.getAttribute('data-sev');
      var ok = (cat === 'all' || ec === cat) &&
               (sev === 'all' || es === sev) &&
               (!hideInfo || sev === 'info' || es !== 'info') &&
               (!needle || el.textContent.toLowerCase().indexOf(needle) !== -1);
      el.hidden = !ok;
      if (ok) shown++;
    }
    if (countEl) countEl.textContent = shown + ' / ' + cards.length;
    if (emptyEl) emptyEl.hidden = shown > 0 || cards.length === 0;
    catBtns.forEach(function(b){ b.classList.toggle('active', b.getAttribute('data-cat-btn') === cat); });
    sevBtns.forEach(function(b){ b.classList.toggle('active', b.getAttribute('data-sev-btn') === sev); });
    sevCards.forEach(function(c){ c.classList.toggle('active', c.getAttribute('data-filter-sev') === sev); });
    catRows.forEach(function(r){ r.classList.toggle('active', r.getAttribute('data-filter-cat') === cat); });
    if (infoToggle) infoToggle.classList.toggle('active', hideInfo);
  }

  catBtns.forEach(function(b){
    b.addEventListener('click', function(){ cat = b.getAttribute('data-cat-btn'); apply(); });
  });
  catRows.forEach(function(r){
    r.addEventListener('click', function(){
      var next = r.getAttribute('data-filter-cat');
      cat = (cat === next) ? 'all' : next;
      apply();
      if (findingsCard) findingsCard.scrollIntoView({behavior:'smooth', block:'start'});
    });
  });
  sevBtns.forEach(function(b){
    b.addEventListener('click', function(){ sev = b.getAttribute('data-sev-btn'); apply(); });
  });
  sevCards.forEach(function(c){
    c.addEventListener('click', function(){
      var next = c.getAttribute('data-filter-sev');
      sev = (sev === next) ? 'all' : next;
      apply();
      if (findingsCard) findingsCard.scrollIntoView({behavior:'smooth', block:'start'});
    });
  });
  if (infoToggle) infoToggle.addEventListener('click', function(){ hideInfo = !hideInfo; apply(); });
  if (searchEl) searchEl.addEventListener('input', function(){ q = searchEl.value; apply(); });
  if (resetBtn) resetBtn.addEventListener('click', function(){
    cat = 'all'; sev = 'all'; hideInfo = false; q = '';
    if (searchEl) searchEl.value = '';
    apply();
  });
  if (expandBtn) expandBtn.addEventListener('click', function(){
    cards.forEach(function(el){ if (!el.hidden) el.open = true; });
  });
  if (collapseBtn) collapseBtn.addEventListener('click', function(){
    cards.forEach(function(el){ el.open = false; });
  });
  var jumpBtns = Array.prototype.slice.call(document.querySelectorAll('[data-jump-finding]'));
  jumpBtns.forEach(function(btn){
    btn.addEventListener('click', function(){
      var id = btn.getAttribute('data-jump-finding');
      var target = document.getElementById(id);
      if (!target) return;
      if (target.hidden) {
        cat = 'all'; sev = 'all'; hideInfo = false; q = '';
        if (searchEl) searchEl.value = '';
        apply();
      }
      target.open = true;
      target.scrollIntoView({behavior:'smooth', block:'center'});
    });
  });
  Array.prototype.slice.call(document.querySelectorAll('[data-copy]')).forEach(function(btn){
    btn.addEventListener('click', function(){
      var pre = btn.parentNode.querySelector('pre');
      var done = function(){ var old = btn.textContent; btn.textContent = '✓'; setTimeout(function(){ btn.textContent = old; }, 1200); };
      var select = function(){
        var r = document.createRange(); r.selectNodeContents(pre);
        var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
        if (document.execCommand('copy')) done();
      };
      if (navigator.clipboard) navigator.clipboard.writeText(pre.textContent).then(done, select); else select();
    });
  });
  apply();
})();`

const htmlTemplate = `<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{{.ScriptHash}}'">
<meta name="robots" content="noindex, nofollow">
<title>{{t "PadlockGo TLS report"}}</title>
<style>
  :root { --bg:#0B0D0C; --surface:#131614; --surface2:#1A1E1B; --border:#2A2E2B; --text:#ECEAE6; --muted:#8A8F94;
          --brand:#DE8B4B; --green:#6B8E7A; --amber:#C89B54; --red:#C85A48; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif; line-height:1.55; padding:32px 20px; }
  .container { max-width:1040px; margin:0 auto; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:24px; margin-bottom:18px; }
  .brand { display:inline-block; background:var(--brand); color:var(--bg); font-weight:800; font-size:12px; letter-spacing:.08em; padding:3px 10px; border-radius:6px; margin-right:10px; }
  .target { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:15px; word-break:break-all; }
  .meta { color:var(--muted); font-size:13px; margin-top:8px; }
  .gate { border-radius:12px; padding:14px 20px; margin-bottom:18px; font-weight:600; }
  .gate.pass { background:rgba(107,142,122,.12); border:1px solid var(--green); }
  .gate.fail { background:rgba(200,90,72,.12); border:1px solid var(--red); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:18px; }
  .sev-card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:16px; cursor:pointer; transition:border-color .15s, background .15s, transform .1s; user-select:none; }
  .sev-card:hover { border-color:var(--brand); background:var(--surface2); }
  .sev-card.active { border-color:var(--brand); box-shadow:0 0 0 1px var(--brand); background:var(--surface2); }
  .sev-card .n { font-size:28px; font-weight:700; font-variant-numeric:tabular-nums; }
  .sev-card .l { font-size:12px; color:var(--muted); letter-spacing:.06em; text-transform:uppercase; }
  .pill { display:inline-block; font-size:11px; font-weight:700; letter-spacing:.05em; padding:2px 8px; border-radius:6px; text-transform:uppercase; }
  .sev-critical { color:#fff; background:var(--red); }
  .sev-high { color:var(--red); border:1px solid var(--red); }
  .sev-medium { color:var(--bg); background:var(--brand); }
  .sev-low { color:var(--bg); background:var(--amber); }
  .sev-info { color:var(--text); background:var(--surface2); border:1px solid var(--border); }
  .sev-card .n.sev-critical, .sev-card .n.sev-high { background:none; border:none; color:var(--red); }
  .sev-card .n.sev-medium { background:none; color:var(--brand); }
  .sev-card .n.sev-low { background:none; color:var(--amber); }
  .sev-card .n.sev-info { background:none; border:none; color:var(--muted); }
  h2 { font-size:14px; color:var(--brand); text-transform:uppercase; letter-spacing:.06em; margin-bottom:14px; }
  .section-head { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:14px; }
  .section-head h2 { margin-bottom:0; }
  .section-sub { color:var(--muted); font-size:13px; font-weight:500; text-transform:none; letter-spacing:0; margin-left:8px; }
  .toolbar { display:flex; flex-direction:column; gap:10px; padding:14px; background:var(--surface2); border:1px solid var(--border); border-radius:10px; margin-bottom:16px; }
  .filter-row { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
  .fbtn { background:var(--surface); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:5px 11px; font-size:12px; font-weight:600; cursor:pointer; transition:border-color .15s, background .15s, color .15s; }
  .fbtn:hover { border-color:var(--brand); }
  .fbtn.active { background:var(--brand); color:var(--bg); border-color:var(--brand); }
  .fbtn .cnt { opacity:.75; margin-left:4px; font-variant-numeric:tabular-nums; }
  .search-row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  .search { flex:1; min-width:200px; background:var(--surface); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; font-size:13px; outline:none; }
  .search:focus { border-color:var(--brand); }
  .count-badge { color:var(--muted); font-size:12px; font-variant-numeric:tabular-nums; margin-left:auto; }
  details.finding { border-top:1px solid var(--border); padding:13px 0; }
  details.finding:first-of-type { border-top:none; }
  details.finding[hidden] { display:none; }
  summary { cursor:pointer; list-style:none; display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  summary::-webkit-details-marker { display:none; }
  .chev { color:var(--muted); font-size:11px; transition:transform .15s; width:12px; display:inline-block; }
  details[open] > summary .chev { transform:rotate(90deg); color:var(--brand); }
  .title { font-weight:600; font-size:14.5px; }
  .rule .host { color:var(--text); }
  .rule { color:var(--muted); font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; margin-left:auto; }
  .new { color:var(--brand); font-size:11px; font-weight:700; }
  .new.verify { color:#d97706; }
  .body { padding:12px 0 4px 22px; font-size:14px; }
  .kv-grid { display:grid; grid-template-columns:1fr; gap:8px; margin-bottom:10px; }
  .kv { background:var(--surface2); border:1px solid var(--border); border-radius:8px; padding:9px 12px; }
  .fix-box { background:rgba(107,142,122,.10); border:1px solid rgba(107,142,122,.35); border-left:3px solid var(--green); border-radius:8px; padding:10px 12px; margin-top:10px; }
  .body p { margin:6px 0; }
  .label { color:var(--muted); font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:.06em; display:block; margin-bottom:3px; }
  .fix-box .label { color:var(--green); }
  code, .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px; background:var(--surface2); padding:2px 6px; border-radius:4px; word-break:break-all; }
  .kv .mono { background:none; padding:0; display:block; }
  .empty-box { text-align:center; padding:24px; color:var(--muted); font-size:14px; }
  .prio-list { list-style:none; display:flex; flex-direction:column; gap:8px; margin-top:10px; }
  .prio-item { display:flex; align-items:center; gap:10px; flex-wrap:wrap; width:100%; text-align:left; background:var(--surface2); color:var(--text); border:1px solid var(--border); border-left:3px solid var(--brand); border-radius:9px; padding:10px 12px; cursor:pointer; font-size:13.5px; transition:border-color .15s, background .15s; }
  .prio-item:hover { border-color:var(--brand); background:#202521; }
  .prio-item .prio-title { font-weight:600; }
  .prio-item .prio-meta { color:var(--muted); font-size:12px; margin-left:auto; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:12px; text-transform:uppercase; }
  .ok { color:var(--green); } .err { color:var(--red); } .muted { color:var(--muted); }
  details.mig { padding:8px 0; border-top:1px solid var(--border); } details.mig:first-of-type { border-top:none; }
  .stmt { margin:10px 0 0 22px; } pre.mono { white-space:pre-wrap; padding:9px 12px; border:1px solid var(--border); border-radius:8px; }
  .sql { position:relative; margin-top:10px; } .sql pre.mono { background:var(--bg); padding-right:80px; } .copy { position:absolute; top:7px; right:7px; }
  .lock { font-size:12.5px; color:var(--muted); margin-top:6px; } .lk { display:inline-block; font-weight:700; font-size:11px; padding:1px 7px; border-radius:5px; border:1px solid var(--border); }
  .lk-all { color:var(--red); border-color:var(--red); } .lk-write { color:var(--amber); border-color:var(--amber); } .lk-ok { color:var(--green); border-color:var(--green); }
  footer { color:var(--muted); font-size:12px; margin-top:24px; }
  .ready { display:grid; grid-template-columns:minmax(170px,220px) 1fr; gap:26px; align-items:center; }
  @media (max-width:640px) { .ready { grid-template-columns:1fr; } .rule { margin-left:0; } }
  .score { font-size:64px; font-weight:800; line-height:1; font-variant-numeric:tabular-nums; }
  .score small { font-size:18px; color:var(--muted); font-weight:600; }
  .verdict { display:inline-block; margin-top:10px; font-weight:800; font-size:12px; letter-spacing:.08em; padding:4px 10px; border-radius:6px; color:var(--bg); }
  .reason { color:var(--text); font-size:13px; margin-top:10px; }
  .cat { display:grid; grid-template-columns:140px 1fr 40px; gap:12px; align-items:center; font-size:14px; margin:4px 0; padding:6px 8px; border-radius:8px; cursor:pointer; transition:background .15s; }
  .cat:hover { background:var(--surface2); }
  .cat.active { background:var(--surface2); outline:1px solid var(--brand); }
  .cat .n { text-align:right; font-weight:700; font-variant-numeric:tabular-nums; }
  .cat .sub { grid-column:2 / 4; color:var(--muted); font-size:12px; margin-top:-6px; }
  .cat-hint { color:var(--muted); font-size:11.5px; margin-top:6px; padding-left:8px; }
  .track { height:8px; background:var(--surface2); border-radius:4px; overflow:hidden; }
  .fill { height:100%; border-radius:4px; }
  .t-good { color:var(--green); } .t-warn { color:var(--amber); } .t-bad { color:var(--red); } .t-muted { color:var(--muted); }
  .b-good { background:var(--green); } .b-warn { background:var(--amber); } .b-bad { background:var(--red); } .b-muted { background:var(--muted); }
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <span class="brand">PadlockGo</span><span class="target">{{.Target}}</span>
    <div class="meta">{{t "Generated"}} {{.GeneratedAt}} • {{t "Duration"}} {{.Duration}} • {{.Scope}} • {{.DataAge}} • PadlockGo {{.Version}}</div>
    {{if .Sources}}<div class="meta">{{.Sources}}</div>{{end}}
    {{range .Notes}}<div class="meta">{{.}}</div>{{end}}
  </div>

  <div class="card ready">
    <div>
      <div class="label">{{t "Readiness"}}</div>
      <div class="score t-{{.Readiness.ScoreTone}}">{{.Readiness.Score}}<small>/100</small></div>
      <span class="verdict b-{{.Readiness.VerdictTone}}">{{.Readiness.Verdict}}</span>
      <div class="reason">{{.Readiness.Reason}}</div>
    </div>
    <div>
      {{range .Readiness.Categories}}
      <div class="cat" data-filter-cat="{{.Key}}" title="{{t "Click to filter findings by this category"}}">
        <span>{{.Label}}</span>
        <div class="track"><div class="fill b-{{.Tone}}" style="width: {{.Score}}%"></div></div>
        <span class="n t-{{.Tone}}">{{.Score}}</span>
        <span class="sub">{{if .Findings}}{{tf "%d finding(s)" .Findings}}{{else}}{{t "no issues"}}{{end}}</span>
      </div>
      {{end}}
      <div class="cat-hint">{{t "Tip: Click any category or severity card to filter the findings below."}}</div>
    </div>
  </div>

  {{if .ShowGate}}
  <div class="gate {{if .Gate.Passed}}pass{{else}}fail{{end}}">
    {{if .Gate.Passed}}{{t "PASS"}}{{else}}{{t "FAIL"}}{{end}}{{if .Gate.Enabled}} (--fail-on {{.Gate.Threshold}}){{end}}: {{.Gate.Reason}}
  </div>
  {{end}}
  {{range .Limits}}
  <div class="gate {{if .Passed}}pass{{else}}fail{{end}}">{{if .Passed}}{{t "PASS"}}{{else}}{{t "FAIL"}}{{end}} (--{{.Name}} {{.Limit}}): {{.Actual}}</div>
  {{end}}
  {{if .Days}}
  <div class="card">
    <h2>{{t "What breaks, and when"}}</h2>
    <div style="overflow-x:auto"><table>
      <thead><tr><th>{{t "Date"}}</th><th>{{t "Where"}}</th><th>{{t "Who sees an error"}}</th><th>{{t "Why"}}</th></tr></thead>
      <tbody>{{range .Days}}<tr><td class="{{if .Passed}}err{{end}}" style="white-space:nowrap"><b>{{day .}}</b></td><td>{{join .Where}}</td><td>{{.Who}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody>
    </table></div>
  </div>
  {{end}}
  {{if .Missing}}
  <div class="card">
    <h2>{{t "Not checked"}} ({{.MissingCount}})</h2>
    <ul style="list-style:none; margin-top:10px">{{range .Missing}}<li style="margin:10px 0"><b>{{join .Where}}</b><br>{{.Reason}}. <span class="muted">{{.Fix}}</span></li>{{end}}</ul>
  </div>
  {{end}}

  <div class="grid">
    {{range .Severities}}<div class="sev-card" data-filter-sev="{{.Key}}" title="{{t "Click to filter by severity"}}"><div class="n {{.Class}}">{{.Count}}</div><div class="l">{{.Label}}</div></div>{{end}}
  </div>

  {{if .TopPriorities}}
  <div class="card">
    <h2>{{t "Start here — top priorities"}}</h2>
    <p class="muted" style="font-size:13px">{{t "Highest-impact issues to fix first. Click any item to jump to its details and fix."}}</p>
    <ul class="prio-list">
      {{range .TopPriorities}}
      <li>
        <button type="button" class="prio-item" data-jump-finding="f-{{.Index}}">
          <span class="pill {{.Class}}">{{.Label}}</span>
          <span class="prio-title">{{.Title}}</span>
          <span class="prio-meta">{{.Category.Label}} · {{.RuleID}}</span>
        </button>
      </li>
      {{end}}
    </ul>
  </div>
  {{end}}


  <div class="card" id="findings-section">
    <div class="section-head">
      <h2>{{t "Findings"}} <span class="section-sub">{{tf "%d issue(s)" .IssueCount}} · {{tf "%d info" .InfoCount}}</span></h2>
      <div style="display:flex; gap:6px; align-items:center">
        <button type="button" class="fbtn" id="expand-all">{{t "Expand all"}}</button>
        <button type="button" class="fbtn" id="collapse-all">{{t "Collapse all"}}</button>
      </div>
    </div>
    {{if not .Findings}}
      <p class="{{if .Clean}}ok{{else}}muted{{end}}">{{if .Clean}}{{t "No issues found."}}{{else}}{{t "No issues found in what was checked."}}{{end}}</p>
    {{else}}
    <div class="toolbar">
      <div class="filter-row">
        <button type="button" class="fbtn active" data-cat-btn="all">{{t "All"}}<span class="cnt">{{.Total}}</span></button>
        {{range .Readiness.Categories}}{{if .Findings}}
        <button type="button" class="fbtn" data-cat-btn="{{.Key}}">{{.Label}}<span class="cnt">{{.Findings}}</span></button>
        {{end}}{{end}}
      </div>
      <div class="search-row">
        <input type="search" id="finding-search" class="search" placeholder="{{t "Search findings by title, host or rule..."}}" aria-label="{{t "Search findings"}}">
        <button type="button" class="fbtn active" data-sev-btn="all">{{t "All severities"}}</button>
        {{range .Severities}}{{if .Count}}
        <button type="button" class="fbtn" data-sev-btn="{{.Key}}">{{.Label}}<span class="cnt">{{.Count}}</span></button>
        {{end}}{{end}}
        {{if .InfoCount}}
        <button type="button" class="fbtn" id="toggle-info">{{t "Hide info"}}</button>
        {{end}}
        <span class="count-badge" id="visible-count">{{.Total}} / {{.Total}}</span>
      </div>
    </div>
    <div id="empty-filter" class="empty-box" hidden>
      <p>{{t "No findings match the selected filters."}}</p>
      <button type="button" class="fbtn" id="reset-filters" style="margin-top:10px">{{t "Reset filters"}}</button>
    </div>
    {{range .Findings}}
    <details class="finding" id="f-{{.Index}}" data-cat="{{.CategoryKey}}" data-sev="{{.SeverityKey}}">
      <summary>
        <span class="chev">▸</span>
        <span class="pill {{.Class}}">{{.Label}}</span>
        <span class="title">{{.Title}}</span>
        {{if .ShowNew}}<span class="new">{{t "NEW"}}</span>{{end}}
        {{if .NeedsReview}}<span class="new verify">{{t "VERIFY"}}</span>{{end}}
        <span class="rule">{{if $.ManyHosts}}<span class="host">{{where .Finding}}</span> · {{end}}{{.RuleID}} · {{.Category.Label}}</span>
      </summary>
      <div class="body">
        <div class="kv-grid">
          <div class="kv"><span class="label">{{t "Location"}}</span><span class="mono">{{where .Finding}}</span></div>
          {{if .Evidence}}<div class="kv"><span class="label">{{t "Evidence"}}</span><span class="mono">{{.Evidence}}</span></div>{{end}}
        </div>
        {{if .NeedsReview}}<p><span class="label">{{t "Verify first"}}</span>{{reviewNote}}</p>{{end}}
        <p><span class="label">{{t "Why it matters"}}</span>{{.Description}}</p>
        <div class="fix-box"><span class="label">{{t "How to fix"}}</span><p style="margin:0">{{.Remediation}}</p></div>
        {{if .References}}<p class="muted" style="margin-top:8px; font-size:12px">{{range .References}}<a href="{{.}}" rel="noopener noreferrer" style="color:var(--muted)">{{.}}</a> {{end}}</p>{{end}}
      </div>
    </details>
    {{end}}
    {{end}}
  </div>

  {{if .Accepted}}
  <div class="card">
    <h2>{{t "Accepted findings"}} ({{len .Accepted}})</h2>
    <ul style="list-style:none">{{range .Accepted}}<li style="margin:8px 0"><span class="pill sev-{{.Severity}}">{{.Severity.Label}}</span> {{.Title}} <span class="mono">{{.Location}}</span><br><span class="muted">{{why .}}</span></li>{{end}}</ul>
  </div>
  {{end}}

  <div class="card">
    <h2>{{t "Checks"}}</h2>
    <div style="overflow-x:auto"><table>
      <thead><tr><th>{{t "Check"}}</th><th>{{t "Status"}}</th><th>{{t "Findings"}}</th></tr></thead>
      <tbody>
      {{range .Checks}}
        <tr>
          <td>{{.Name}} <span class="rule">{{.ID}}</span></td>
          <td>{{if eq .Status "ok"}}<span class="ok">{{t "ok"}}</span>{{else if eq .Status "error"}}<span class="err">{{t "error"}}</span> <span class="muted">{{.Error}}</span>{{else if eq .Status "n/a"}}<span class="ok">✓ {{t "nothing to check"}}</span> <span class="muted">{{.Note}}</span>{{else if eq .Status "skipped"}}<span class="err">{{t "could not run"}}</span> <span class="muted">{{.Note}}</span>{{else}}<span class="muted">{{.Status}}{{if .Note}}: {{.Note}}{{end}}</span>{{end}}</td>
          <td>{{.Findings}}</td>
        </tr>
      {{end}}
      </tbody>
    </table></div>
  </div>

  {{if .Servers}}
  <div class="card">
    <h2>{{t "Servers"}} ({{len .Servers}})</h2>
    {{range .Servers}}
    <details class="mig"><summary><span class="chev">▸</span> {{if .Issues}}<span class="pill sev-{{.Worst}}">{{.Worst.Label}}</span>{{else}}<span class="ok">✓</span>{{end}} <span class="title">{{.Name}}</span> <span class="rule">{{.Versions}}{{if .Certificate}}{{if .Versions}} · {{end}}{{.Key}} · {{.Expires}}{{end}}</span></summary>
      <div class="body"><div class="kv-grid">
        {{if .Certificate}}<div class="kv"><span class="label">{{t "Certificate"}}</span>{{.Certificate.Subject}}<br><span class="muted">{{.Issuer}} · {{.Certificate.NotBefore.Format "2006-01-02"}} – {{.Certificate.NotAfter.Format "2006-01-02"}}</span></div>{{end}}
        {{if .Stores}}<div class="kv"><span class="label">{{t "Trusted by"}}</span>{{range .Stores}}<div>{{if .Trusted}}<span class="ok">✓</span>{{else}}<span class="err">✗</span>{{end}} {{.Name}}{{if .Until}} {{tf "until %s" .Until}}{{end}}{{if .Reason}} <span class="muted">({{.Reason}})</span>{{end}}</div>{{end}}</div>{{end}}
        {{if .Chain}}<div class="kv"><span class="label">{{t "Chain"}}</span>{{range .Chain}}<div class="mono">{{.}}</div>{{end}}</div>{{end}}
        {{if .Ciphers}}<div class="kv"><span class="label">{{t "Ciphers"}}</span><span class="mono">{{join .Ciphers}}</span></div>{{end}}
        {{if .Groups}}<div class="kv"><span class="label">{{t "Key exchange groups"}}</span><span class="mono">{{join .Groups}}</span></div>{{end}}
        {{if .HSTS}}<div class="kv"><span class="label">HSTS</span><span class="mono">{{.HSTS}}</span></div>{{end}}
        {{if .Addresses}}<div class="kv"><span class="label">{{t "Addresses"}}</span><span class="mono">{{join .Addresses}}</span></div>{{end}}
      </div>
      {{if .Clients}}<details class="mig"><summary><span class="chev">▸</span> {{tf "%d of %d clients can connect" .Connected (len .Clients)}}</summary>
        <div class="body"><p class="muted" style="font-size:13px">{{t "Worked out from the versions, ciphers and curves above, without another connection. Whether a client also trusts the certificate is a separate question. Windows stands for programs that use its own TLS, such as Outlook and .NET; Android for its apps."}}</p>
        <div style="overflow-x:auto"><table>
          <thead><tr><th>{{t "Client"}}</th><th>{{t "Year"}}</th><th>{{t "Connects"}}</th></tr></thead>
          <tbody>{{range .Clients}}<tr><td>{{.Name}}</td><td>{{.Year}}</td><td>{{if eq .Connects "yes"}}<span class="ok">✓</span> {{.Version}}{{else if eq .Connects "no"}}<span class="err">✗</span> {{.Reason}}{{else}}? <span class="muted">{{.Reason}}</span>{{end}}</td></tr>{{end}}</tbody>
        </table></div></div>
      </details>{{end}}
      </div>
    </details>
    {{end}}
  </div>
  {{end}}

  <footer>{{.Disclaimer}}</footer>
</div>
<script>{{.FilterScript}}</script>
</body>
</html>
`
