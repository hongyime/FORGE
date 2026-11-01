package report

import (
	"bytes"
	"html/template"
)

type htmlFinding struct {
	ID          string
	Title       string
	Severity    string
	SeverityKey string
	Asset       string
	Summary     string
	Evidence    string
	Remediation string
	Technique   string
}

type htmlReport struct {
	Title           string
	TaskID          string
	Operator        string
	GeneratedAt     string
	Total           int
	Counts          []severityCount
	Findings        []htmlFinding
	NeedsValidation []htmlFinding
	Evidence        []EvidenceFile
}

// RenderHTML renders the shared Report model as a standalone HTML document:
// inline CSS, no JavaScript, no external assets.
func RenderHTML(doc *Report) ([]byte, error) {
	if doc == nil {
		doc = &Report{}
	}
	view := htmlReport{
		Title:       reportTitle(doc),
		TaskID:      doc.TaskID,
		Operator:    doc.Operator,
		GeneratedAt: doc.GeneratedAt,
		Total:       len(doc.Findings),
		Counts:      severityBuckets(doc),
		Evidence:    orderedEvidence(doc.Evidence),
	}
	main, needsValidation := splitByVerdict(orderedFindings(doc.Findings))
	for _, f := range main {
		view.Findings = append(view.Findings, htmlFindingRow(f))
	}
	for _, f := range needsValidation {
		view.NeedsValidation = append(view.NeedsValidation, htmlFindingRow(f))
	}

	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, view); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func htmlFindingRow(f Finding) htmlFinding {
	return htmlFinding{
		ID:          f.ID,
		Title:       nz(f.Title, "Untitled finding"),
		Severity:    severityBadge(f.Severity),
		SeverityKey: severityKey(f.Severity),
		Asset:       f.Asset,
		Summary:     f.Summary,
		Evidence:    f.Evidence,
		Remediation: f.Remediation,
		Technique:   f.Technique,
	}
}

var htmlTemplate = template.Must(template.New("report").Parse(htmlSource))

const htmlSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root { color-scheme: light; }
body { margin: 0; background: #f6f7f9; color: #1b1f24; font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
header.cover { background: #10151b; color: #f6f7f9; padding: 28px 32px; border-radius: 8px; }
header.cover h1 { margin: 0 0 12px; font-size: 27px; }
header.cover dl { margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; font-size: 14px; }
header.cover dt { color: #9aa6b2; }
header.cover dd { margin: 0; }
section { margin-top: 28px; }
h2 { font-size: 20px; border-bottom: 2px solid #d7dce2; padding-bottom: 6px; }
h3 { font-size: 17px; margin: 0 0 10px; }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e3e7ec; vertical-align: top; }
th { background: #eef1f5; font-size: 13px; text-transform: uppercase; letter-spacing: .03em; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
article.finding { background: #fff; border: 1px solid #e3e7ec; border-left: 4px solid #6b7280; border-radius: 6px; padding: 16px 18px; margin-bottom: 16px; }
article.finding.sev-critical { border-left-color: #7f1d1d; }
article.finding.sev-high { border-left-color: #b91c1c; }
article.finding.sev-medium { border-left-color: #b45309; }
article.finding.sev-low { border-left-color: #0369a1; }
article.finding.sev-info { border-left-color: #4b5563; }
article.finding.sev-other { border-left-color: #6b7280; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: .04em; vertical-align: 2px; }
.badge-critical { background: #7f1d1d; color: #fff; }
.badge-high { background: #b91c1c; color: #fff; }
.badge-medium { background: #b45309; color: #fff; }
.badge-low { background: #0369a1; color: #fff; }
.badge-info { background: #4b5563; color: #fff; }
.badge-other { background: #6b7280; color: #fff; }
dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 10px 0 14px; font-size: 14px; }
dl.meta dt { color: #5b6672; }
dl.meta dd { margin: 0; word-break: break-word; }
pre.evidence { background: #0f172a; color: #e2e8f0; padding: 12px 14px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font: 13px/1.45 Consolas, "Courier New", monospace; }
.remediation { background: #eef7ee; border: 1px solid #cfe3cf; border-radius: 6px; padding: 12px 14px; margin-top: 12px; }
.remediation h4 { margin: 0 0 6px; font-size: 14px; text-transform: uppercase; letter-spacing: .03em; color: #245c2b; }
.remediation p { margin: 0; white-space: pre-wrap; }
.empty { color: #5b6672; font-style: italic; }
footer { margin-top: 36px; font-size: 12px; color: #6b7280; }
</style>
</head>
<body>
<main>
<header class="cover">
<h1>{{.Title}}</h1>
<dl>
{{if .TaskID}}<dt>Task</dt><dd>{{.TaskID}}</dd>{{end}}
{{if .Operator}}<dt>Operator</dt><dd>{{.Operator}}</dd>{{end}}
{{if .GeneratedAt}}<dt>Generated</dt><dd>{{.GeneratedAt}}</dd>{{end}}
</dl>
</header>

<section id="summary">
<h2>Executive Summary</h2>
<p>Total findings: <strong>{{.Total}}</strong></p>
<table>
<thead><tr><th>Severity</th><th>Count</th></tr></thead>
<tbody>
{{range .Counts}}<tr><td>{{.Label}}</td><td class="num">{{.Count}}</td></tr>
{{end}}</tbody>
</table>
</section>

<section id="findings">
<h2>Findings</h2>
{{if .Findings}}
{{range .Findings}}<article class="finding sev-{{.SeverityKey}}">
<h3><span class="badge badge-{{.SeverityKey}}">{{.Severity}}</span> {{.Title}}</h3>
<dl class="meta">
{{if .ID}}<dt>ID</dt><dd>{{.ID}}</dd>{{end}}
{{if .Asset}}<dt>Affected asset</dt><dd>{{.Asset}}</dd>{{end}}
{{if .Technique}}<dt>ATT&amp;CK technique</dt><dd>{{.Technique}}</dd>{{end}}
</dl>
{{if .Summary}}<p>{{.Summary}}</p>{{end}}
{{if .Evidence}}<pre class="evidence">{{.Evidence}}</pre>{{end}}
{{if .Remediation}}<div class="remediation"><h4>Remediation</h4><p>{{.Remediation}}</p></div>{{end}}
</article>
{{end}}
{{else}}<p class="empty">No findings were confirmed in this engagement.</p>
{{end}}
</section>

{{if .NeedsValidation}}
<section id="needs-validation">
<h2>Needs Validation</h2>
<p class="empty">These findings are recorded but not yet confirmed; they do not satisfy the objective.</p>
{{range .NeedsValidation}}<article class="finding sev-{{.SeverityKey}}">
<h3><span class="badge badge-{{.SeverityKey}}">{{.Severity}}</span> {{.Title}}</h3>
<dl class="meta">
{{if .Asset}}<dt>Affected asset</dt><dd>{{.Asset}}</dd>{{end}}
</dl>
{{if .Summary}}<p>{{.Summary}}</p>{{end}}
</article>
{{end}}
</section>
{{end}}

<section id="appendix">
<h2>Evidence Appendix</h2>
{{if .Evidence}}
<table>
<thead><tr><th>File</th><th>Size (bytes)</th><th>SHA-256</th></tr></thead>
<tbody>
{{range .Evidence}}<tr><td><a href="{{.Path}}">{{.Path}}</a></td><td class="num">{{.Size}}</td><td><code>{{.SHA256}}</code></td></tr>
{{end}}</tbody>
</table>
{{else}}<p class="empty">No evidence files were recorded.</p>
{{end}}
</section>

<footer>Generated by FORGE{{if .GeneratedAt}} on {{.GeneratedAt}}{{end}}.</footer>
</main>
</body>
</html>
`
