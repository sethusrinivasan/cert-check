#!/usr/bin/env python3
"""Generate the root samples dashboard (samples/report.html) from per-source
JSON reports and manifests, including one-click copyable vendor reports."""

from datetime import datetime, timezone
import html
import json
from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low")


def load_manifest(root: Path, name: str) -> dict:
    path = root / "rds-global-manifest.json" if name == "rds-global" else root / name / "manifest.json"
    if path.is_file():
        return json.loads(path.read_text())
    return {}


def build_vendor_report(name: str, report: dict, manifest: dict) -> str:
    """Build a vendor-ready plain-text/Markdown security report for one trust store."""
    status = report.get("status", {})
    metrics = report.get("metrics", {})
    certs = report.get("certificates", [])
    summaries = report.get("finding_summary", [])

    source_url = report.get("source", manifest.get("source_url", "unknown"))
    source_kind = report.get("source_kind", "unknown")
    captured_at = report.get("source_captured_at", "unknown")
    generated_at = report.get("generated_at", "unknown")
    manifest_date = manifest.get("generated_at_utc", "unknown")
    bundle_sha256 = manifest.get("sha256", "n/a")
    artifact_name = manifest.get("source_artifact", manifest.get("normalized_file", "n/a"))
    normalization = manifest.get("normalization", "")

    sev_occ = metrics.get("severity_occurrences", {})
    sev_certs = metrics.get("affected_certificates_by_severity", {})
    compliant = metrics.get("certificates", {}).get("compliant_count", 0)

    lines = [
        f"# Certificate & Trust-Store Security Assessment: {name}",
        "",
        "## 1. Source Provenance & Scan Metadata",
        f"- **Target / Corpus:** `{name}` (`{source_kind}`)",
        f"- **Upstream Source URL:** {source_url}",
        f"- **Source Artifact / Normalized File:** `{artifact_name}` (bundle SHA-256: `{bundle_sha256}`)",
    ]
    if normalization:
        lines.append(f"- **Collection / Normalization Note:** {normalization}")
    lines.extend([
        f"- **Upstream Snapshot Date (Manifest UTC):** {manifest_date}",
        f"- **Database Capture Timestamp (UTC):** {captured_at}",
        f"- **Report Generated Timestamp (UTC):** {generated_at}",
        f"- **Certificates Scanned:** {status.get('scanned', 0)} (Compliant: {compliant}, Total Findings: {status.get('findings', 0)})",
        (
            f"- **Severity Breakdown (Occurrences / Affected Certs):** "
            f"Critical={sev_occ.get('critical', 0)} ({sev_certs.get('critical', 0)}), "
            f"High={sev_occ.get('high', 0)} ({sev_certs.get('high', 0)}), "
            f"Medium={sev_occ.get('medium', 0)} ({sev_certs.get('medium', 0)}), "
            f"Low={sev_occ.get('low', 0)} ({sev_certs.get('low', 0)})"
        ),
        "",
        "## 2. Executive Issue Summary",
    ])

    if not summaries:
        lines.append("No security or policy findings were detected in this bundle.")
    else:
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        ordered = sorted(summaries, key=lambda item: (sev_rank.get(item.get("severity", "").lower(), 9), item.get("code", "")))
        for item in ordered:
            lines.append(
                f"- **[{item.get('severity', '').upper()}] `{item.get('code', '')}`** — "
                f"{item.get('occurrence_count', 0)} occurrence(s) across "
                f"{item.get('affected_certificate_count', 0)} certificate(s): "
                f"{item.get('message', '')} "
                f"(Remediation: {item.get('remediation', '')})"
            )

    critical_items = [item for item in summaries if item.get("severity", "").lower() == "critical"]
    lines.extend(["", "## 3. Critical Findings — Technical Details, Affected Certificates & References"])
    if not critical_items:
        lines.append("No Critical findings were detected in this bundle.")
    else:
        for item in critical_items:
            code = item.get("code", "")
            lines.extend([
                "",
                f"### Critical Rule: `{code}`",
                f"- **Summary:** {item.get('message', '')}",
                f"- **Technical Background & Classification Basis:** {item.get('classification_basis', '')}",
                f"- **Recommended Remediation:** {item.get('remediation', '')}",
                "- **Authoritative References & Evidence:**",
            ])
            for ev in item.get("evidence", []):
                lines.append(f"  - {ev}")
            if code == "blocked_certificate":
                lines.append("  - Distrust Advisories: CVE-2026-111943 / AWS-2026-150 / RHSB-2026-012 (eMudhra/emSign); browser & root-program distrust notices for Entrust and AC Camerfirma.")

            affected = [
                cert for cert in certs
                if any(f.get("code") == code and f.get("severity", "").lower() == "critical" for f in cert.get("findings", []))
            ]
            lines.append(f"- **Affected Certificates ({len(affected)}):**")
            for cert in affected:
                finding_msg = next(
                    (f.get("message", "") for f in cert.get("findings", []) if f.get("code") == code),
                    "",
                )
                lines.extend([
                    f"  - **Subject:** `{cert.get('subject', '')}`",
                    f"    - **Issuer:** `{cert.get('issuer', '')}`",
                    f"    - **Cert SHA-256:** `{cert.get('fingerprint_sha256', '')}`",
                    f"    - **SPKI SHA-256:** `{cert.get('spki_fingerprint_sha256', '')}`",
                    f"    - **Serial:** `{cert.get('serial_number', '')}` | **Validity:** `{cert.get('not_before', '')}` to `{cert.get('not_after', '')}`",
                    f"    - **Key / Signature:** `{cert.get('key_algorithm_name', '')}` / `{cert.get('signature_algorithm_name', '')}`",
                    f"    - **Observed Detail:** {finding_msg}",
                ])

    lines.extend([
        "",
        "---",
        "Generated by cert-check (https://github.com/cert-check) from verified static bundle artifacts.",
    ])
    return "\n".join(lines)


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "samples"
    rows = []
    vendor_reports = {}
    totals = {severity: 0 for severity in SEVERITIES}
    report_paths = sorted(root.glob("*/report.json"))
    if (root / "rds-global-report.json").is_file():
        report_paths.append(root / "rds-global-report.json")
    for report_path in report_paths:
        report = json.loads(report_path.read_text())
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in report.get("finding_summary", []):
            severity = finding.get("severity", "").lower()
            if severity in counts:
                counts[severity] += finding.get("occurrence_count", 0)
                totals[severity] += finding.get("occurrence_count", 0)
        name = "rds-global" if report_path.name == "rds-global-report.json" else report_path.parent.name
        link = "rds-global-report.html" if name == "rds-global" else f"{name}/report.html"
        md_rel = "rds-global-vendor-report.md" if name == "rds-global" else f"{name}/vendor-report.md"
        manifest = load_manifest(root, name)
        vendor_md = build_vendor_report(name, report, manifest)
        (root / md_rel).write_text(vendor_md + "\n")
        vendor_reports[name] = vendor_md
        rows.append((name, link, md_rel, report, counts))

    def esc(value: object) -> str:
        return html.escape(str(value), quote=True)

    summary_rows = "".join(
        f"<tr><td class=\"{severity}\">{severity.upper()}</td>"
        f"<td data-sort=\"{totals[severity]}\">{totals[severity]}</td></tr>"
        for severity in SEVERITIES
    )
    source_rows = "".join(
        "<tr>"
        f"<td><a href=\"{esc(link)}\">{esc(name)}</a></td>"
        f"<td>{esc(report.get('source_kind', ''))}</td>"
        f"<td><a href=\"{esc(report.get('source', ''))}\" target=\"_blank\" rel=\"noopener noreferrer\">"
        f"{esc(report.get('source', ''))}</a></td>"
        f"<td>{esc(report.get('source_captured_at', ''))}</td>"
        f"<td>{esc(report.get('generated_at', ''))}</td>"
        f"<td>{report.get('status', {}).get('scanned', 0)}</td>"
        + "".join(
            f"<td class=\"{severity}\" data-sort=\"{counts[severity]}\">{counts[severity]}</td>"
            for severity in SEVERITIES
        )
        + f"<td class=\"actions\">"
        f"<button type=\"button\" class=\"btn\" onclick=\"copyVendorReport('{esc(name)}', this)\">Copy vendor report</button> "
        f"<button type=\"button\" class=\"btn btn-secondary\" onclick=\"previewVendorReport('{esc(name)}')\">Preview</button> "
        f"<a class=\"btn btn-secondary\" href=\"{esc(md_rel)}\">Markdown</a>"
        f"</td>"
        + "</tr>"
        for name, link, md_rel, report, counts in rows
    )
    # Escape `</` inside JSON script block so HTML parser never closes `<script>` early.
    vendor_json = json.dumps(vendor_reports).replace("</", "<\\/")
    generated_now = datetime.now(timezone.utc).isoformat()
    html_text = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>cert-check sample corpus dashboard</title>
<style>
:root{{--bg:#f6f8fa;--panel:#fff;--line:#d0d7de;--ink:#1f2328;--muted:#656d76;
--critical:#cf222e;--high:#bc4c00;--medium:#9a6700;--low:#0969da;--accent:#0969da}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}}main{{max-width:1600px;
margin:auto;padding:24px}}h1{{margin:0 0 4px}}.muted{{color:var(--muted)}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:18px;margin:18px 0}}table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border-bottom:1px solid var(--line);padding:9px 8px;text-align:left;
vertical-align:top}}th{{background:#f6f8fa;position:sticky;top:0;cursor:pointer;
white-space:nowrap}}tr:hover{{background:#f6f8fa}}.table-wrap{{overflow:auto;
max-height:720px;border:1px solid var(--line);border-radius:6px}}
.critical{{color:var(--critical);font-weight:600}}.high{{color:var(--high);
font-weight:600}}.medium{{color:var(--medium);font-weight:600}}.low{{color:var(--low);
font-weight:600}}code{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}}
.actions{{white-space:nowrap}}
.btn{{background:var(--accent);color:#fff;border:1px solid var(--accent);border-radius:6px;
padding:5px 10px;font-size:12px;cursor:pointer;font-weight:500;text-decoration:none;display:inline-block}}
.btn:hover{{opacity:0.9}}.btn-secondary{{background:#fff;color:var(--ink);border-color:var(--line)}}
dialog{{border:1px solid var(--line);border-radius:8px;max-width:960px;width:92vw;padding:18px}}
dialog::backdrop{{background:rgba(31,35,40,0.45)}}
.modal-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap}}
.modal-actions{{display:flex;gap:8px;flex-wrap:wrap}}
textarea.report-box{{width:100%;height:62vh;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;
padding:10px;border:1px solid var(--line);border-radius:6px;background:#f6f8fa;color:var(--ink)}}
.md-preview{{height:62vh;overflow:auto;padding:18px 22px;border:1px solid var(--line);
border-radius:6px;background:#fff;color:var(--ink);line-height:1.55}}
.md-preview h1{{font-size:21px;margin:0 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}}
.md-preview h2{{font-size:17px;margin:18px 0 8px;padding-bottom:4px;border-bottom:1px solid #eaeef2}}
.md-preview h3{{font-size:14px;margin:14px 0 6px}}
.md-preview p{{margin:6px 0}}
.md-preview ul{{margin:6px 0 10px;padding-left:22px}}
.md-preview li{{margin:4px 0}}
.md-preview hr{{border:none;border-top:1px solid var(--line);margin:14px 0}}
.md-preview code{{background:#eff1f3;padding:2px 4px;border-radius:4px;font-size:12px;word-break:break-all}}
.md-sev{{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:.02em}}
.md-sev.critical{{background:#ffebe9;color:var(--critical)}}
.md-sev.high{{background:#fff1e5;color:var(--high)}}
.md-sev.medium{{background:#fff8c5;color:var(--medium)}}
.md-sev.low{{background:#ddf4ff;color:var(--low)}}
</style></head><body><main>
<header><h1>cert-check sample corpus</h1>
<div class="muted">Generated {esc(generated_now)}</div>
<p>Bird's-eye view of all generated certificate bundle analyses. Click a source
name to open its detailed interactive report, or use <strong>Copy vendor report</strong>
to copy a submission-ready summary with provenance, timestamps, and full technical
details and references for every Critical finding.</p></header>
<section class="panel"><h2>Global issue count by severity</h2>
<div class="table-wrap"><table id="summary"><thead><tr><th>Severity</th>
<th data-type="number">Finding occurrences</th></tr></thead><tbody>{summary_rows}</tbody></table></div></section>
<section class="panel"><h2>Source reports</h2><div class="table-wrap">
<table id="sources"><thead><tr><th data-type="text">Source</th><th data-type="text">
Kind</th><th data-type="text">Bundle source</th><th data-type="text">Captured</th>
<th data-type="text">Report generated</th><th data-type="number">Certificates</th>
<th data-type="number">Critical</th><th data-type="number">High</th>
<th data-type="number">Medium</th><th data-type="number">Low</th><th>Vendor submission</th></tr></thead>
<tbody>{source_rows}</tbody></table></div></section>
<footer class="muted">Click table headers to sort. Counts are finding occurrences
reported by each source's unique finding summary.</footer>
<dialog id="report-dialog">
  <div class="modal-head">
    <strong id="dialog-title">Vendor Report</strong>
    <div class="modal-actions">
      <button type="button" class="btn btn-secondary" id="dialog-toggle-btn" onclick="toggleVendorView()">View Raw Markdown</button>
      <button type="button" class="btn" id="dialog-copy-btn">Copy to clipboard</button>
      <button type="button" class="btn btn-secondary" onclick="document.getElementById('report-dialog').close()">Close</button>
    </div>
  </div>
  <div id="dialog-rendered" class="md-preview"></div>
  <textarea id="dialog-text" class="report-box" readonly hidden></textarea>
</dialog>
<script id="vendor-reports" type="application/json">{vendor_json}</script>
<script>
const VENDOR_REPORTS = JSON.parse(document.getElementById('vendor-reports').textContent);
function escapeHtmlStr(s) {{
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}}
function formatMdInline(raw) {{
  const tokens = [];
  const escaped = escapeHtmlStr(raw).replace(/`([^`]+)`/g, (_, c) => {{
    const idx = tokens.length;
    tokens.push('<code>' + c + '</code>');
    return '\\u0000CODE' + idx + '\\u0000';
  }});
  let out = escaped
    .replace(/\\*\\*([^*]+)\\*\\*/g, '<strong>$1</strong>')
    .replace(/\\[(CRITICAL|HIGH|MEDIUM|LOW)\\]/g, (_, s) => '<span class="md-sev ' + s.toLowerCase() + '">' + s + '</span>')
    .replace(/(https?:\\/\\/[^\\s<)]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
  return out.replace(/\\u0000CODE(\\d+)\\u0000/g, (_, i) => tokens[Number(i)]);
}}
function renderMarkdownHtml(md) {{
  const lines = String(md).split(/\\r?\\n/);
  const out = [];
  const stack = [];
  function closeLists(targetIndent) {{
    while (stack.length > 0 && stack[stack.length - 1] >= targetIndent) {{
      out.push('</ul>');
      stack.pop();
    }}
  }}
  for (const line of lines) {{
    if (!line.trim()) {{ closeLists(-1); continue; }}
    if (/^---+$/.test(line.trim())) {{ closeLists(-1); out.push('<hr>'); continue; }}
    const hm = /^(#{{1,3}})\\s+(.*)$/.exec(line);
    if (hm) {{
      closeLists(-1);
      const lvl = hm[1].length;
      out.push('<h' + lvl + '>' + formatMdInline(hm[2]) + '</h' + lvl + '>');
      continue;
    }}
    const lm = /^(\\s*)[-*]\\s+(.*)$/.exec(line);
    if (lm) {{
      const indent = lm[1].length;
      if (stack.length === 0 || indent > stack[stack.length - 1]) {{
        out.push('<ul>');
        stack.push(indent);
      }} else if (indent < stack[stack.length - 1]) {{
        while (stack.length > 0 && stack[stack.length - 1] > indent) {{
          out.push('</ul>');
          stack.pop();
        }}
        if (stack.length === 0 || stack[stack.length - 1] < indent) {{
          out.push('<ul>');
          stack.push(indent);
        }}
      }}
      out.push('<li>' + formatMdInline(lm[2]) + '</li>');
      continue;
    }}
    closeLists(-1);
    out.push('<p>' + formatMdInline(line) + '</p>');
  }}
  closeLists(-1);
  return out.join('\\n');
}}
function setVendorPreviewMode(showRaw) {{
  const rendered = document.getElementById('dialog-rendered');
  const box = document.getElementById('dialog-text');
  const toggleBtn = document.getElementById('dialog-toggle-btn');
  rendered.hidden = showRaw;
  box.hidden = !showRaw;
  toggleBtn.textContent = showRaw ? 'View Rendered' : 'View Raw Markdown';
  if (showRaw) {{ box.focus(); box.select(); }}
}}
function toggleVendorView() {{
  const box = document.getElementById('dialog-text');
  setVendorPreviewMode(box.hidden);
}}
function fallbackCopy(text) {{
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {{ ok = document.execCommand('copy'); }} catch (_) {{ ok = false; }}
  document.body.removeChild(ta);
  return ok;
}}
async function copyText(text, btn) {{
  let copied = false;
  if (navigator.clipboard && window.isSecureContext) {{
    try {{ await navigator.clipboard.writeText(text); copied = true; }} catch (_) {{}}
  }}
  if (!copied) copied = fallbackCopy(text);
  if (btn) {{
    const orig = btn.textContent;
    btn.textContent = copied ? 'Copied!' : 'Open Preview to Copy';
    setTimeout(() => {{ btn.textContent = orig; }}, 2000);
  }}
  return copied;
}}
function copyVendorReport(name, btn) {{
  const text = VENDOR_REPORTS[name] || '';
  copyText(text, btn).then(ok => {{ if (!ok) previewVendorReport(name); }});
}}
function previewVendorReport(name) {{
  const dlg = document.getElementById('report-dialog');
  const title = document.getElementById('dialog-title');
  const rendered = document.getElementById('dialog-rendered');
  const box = document.getElementById('dialog-text');
  const copyBtn = document.getElementById('dialog-copy-btn');
  const md = VENDOR_REPORTS[name] || '';
  title.textContent = 'Vendor Submission Report — ' + name;
  box.value = md;
  rendered.innerHTML = renderMarkdownHtml(md);
  setVendorPreviewMode(false);
  copyBtn.onclick = () => copyText(box.value, copyBtn);
  if (typeof dlg.showModal === 'function') dlg.showModal();
  else dlg.setAttribute('open', 'open');
}}
document.querySelectorAll('table').forEach(table => table.querySelectorAll('th[data-type]')
.forEach((th, i) => th.addEventListener('click', () => {{
 const body=table.tBodies[0], rows=[...body.rows], type=th.dataset.type;
 const dir=th.dataset.dir==='asc'?'desc':'asc'; th.dataset.dir=dir;
 rows.sort((a,b)=>{{let x=a.cells[i].dataset.sort||a.cells[i].innerText.trim();
 let y=b.cells[i].dataset.sort||b.cells[i].innerText.trim();
 if(type==='number'){{x=Number(x)||0;y=Number(y)||0}} else {{
 x=x.toLowerCase();y=y.toLowerCase()}}
 return (x>y?1:x<y?-1:0)*(dir==='asc'?1:-1)}}); rows.forEach(r=>body.appendChild(r));
}})));
</script></main></body></html>
"""
    (root / "report.html").write_text(html_text)


if __name__ == "__main__":
    main()
