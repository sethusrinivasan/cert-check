//! Report formatters (`json`, `html`, `markdown`, `metrics`) shared across CLI,
//! MCP, and in-memory scan pipelines.

#[cfg(feature = "cli")]
use anyhow::Result;

#[cfg(feature = "cli")]
use crate::db::Database;
use crate::{engine::severity_rank, model::Report};

/// Render the persisted database report in `json`, `html`, `markdown`/`md`, or `metrics` format.
#[cfg(feature = "cli")]
pub fn render_report(db: &Database, format: &str) -> Result<String> {
    let report: Report = db.report()?;
    match format {
        "json" => Ok(serde_json::to_string_pretty(&report)?),
        "html" => Ok(render_html(&report)),
        "markdown" | "md" => Ok(render_markdown(&report)),
        "metrics" => {
            let payload = serde_json::json!({
                "generated_at": report.generated_at,
                "is_partial": report.is_partial,
                "completion_percent": report.completion_percent,
                "source": report.source,
                "source_kind": report.source_kind,
                "status": report.status,
                "metrics": report.metrics,
                "finding_summary": report.finding_summary,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        other => anyhow::bail!(
            "unsupported report format '{other}', use json, html, markdown, or metrics"
        ),
    }
}

/// Render a support/disclosure-ready Markdown security report from a [`Report`].
pub fn render_markdown(report: &Report) -> String {
    let m = &report.metrics;
    let mut lines = vec![
        "# Certificate & Trust-Store Security Report".to_string(),
        String::new(),
        "## 1. Source Provenance & Scan Summary".to_string(),
        format!("- **Primary Source:** `{}` (`{}`)", report.source, report.source_kind),
        format!("- **Captured (UTC):** {}", report.source_captured_at),
        format!("- **Report Generated (UTC):** {}", report.generated_at),
        format!(
            "- **Inventory Scanned:** {} / {} (Compliant: {}, Total Findings: {}, Pending: {})",
            report.status.scanned,
            report.status.imported,
            m.certificates.compliant_count,
            report.status.findings,
            report.status.pending
        ),
        format!(
            "- **Severity Breakdown (Occurrences / Affected Certs):** Critical={} ({}), High={} ({}), Medium={} ({}), Low={} ({})",
            m.severity_occurrences.critical,
            m.affected_certificates_by_severity.critical,
            m.severity_occurrences.high,
            m.affected_certificates_by_severity.high,
            m.severity_occurrences.medium,
            m.affected_certificates_by_severity.medium,
            m.severity_occurrences.low,
            m.affected_certificates_by_severity.low,
        ),
    ];

    if report.sources.len() > 1 {
        lines.push("- **Discovered Sources:**".to_string());
        for src in &report.sources {
            lines.push(format!(
                "  - `{}` (`{}`, {} certificate(s), captured {})",
                src.source, src.source_kind, src.certificate_count, src.captured_at
            ));
        }
    }

    lines.push(String::new());
    lines.push("## 2. Executive Finding Summary".to_string());
    if report.finding_summary.is_empty() {
        lines.push("No security or policy findings were detected in this scan.".to_string());
    } else {
        let mut summaries: Vec<_> = report.finding_summary.iter().collect();
        summaries.sort_by_key(|item| (severity_rank(&item.severity), item.code.as_str()));
        for item in summaries {
            lines.push(format!(
                "- **[{}] `{}`** — {} occurrence(s) across {} certificate(s): {}",
                item.severity.to_uppercase(),
                item.code,
                item.occurrence_count,
                item.affected_certificate_count,
                item.message
            ));
            lines.push(format!("  - **Basis:** {}", item.classification_basis));
            lines.push(format!("  - **Recommended Action:** {}", item.remediation));
            if !item.evidence.is_empty() {
                lines.push(format!("  - **References:** {}", item.evidence.join("; ")));
            }
        }
    }

    let affected: Vec<_> = report
        .certificates
        .iter()
        .filter(|cert| !cert.findings.is_empty())
        .collect();
    lines.push(String::new());
    lines.push(format!(
        "## 3. Affected Certificates & Technical Evidence ({})",
        affected.len()
    ));
    if affected.is_empty() {
        lines.push("All scanned certificates passed without findings.".to_string());
    } else {
        for cert in affected {
            lines.push(String::new());
            lines.push(format!("### `{}`", cert.subject));
            lines.push(format!("- **Origin Label:** `{}`", cert.label));
            lines.push(format!("- **Issuer:** `{}`", cert.issuer));
            lines.push(format!("- **Cert SHA-256:** `{}`", cert.fingerprint_sha256));
            lines.push(format!("- **SPKI SHA-256:** `{}`", cert.spki_fingerprint_sha256));
            lines.push(format!(
                "- **Serial:** `{}` | **Validity:** `{}` to `{}`",
                cert.serial_number, cert.not_before, cert.not_after
            ));
            lines.push(format!(
                "- **Key / Signature:** `{}` / `{}` | **CA:** `{}` | **Chain Status:** `{}`",
                cert.key_algorithm_name,
                cert.signature_algorithm_name,
                cert.is_ca,
                cert.chain_status
            ));
            if !cert.key_usage.is_empty() {
                lines.push(format!("- **Key Usage:** `{}`", cert.key_usage.join(", ")));
            }
            lines.push("- **Findings:**".to_string());
            let mut findings: Vec<_> = cert.findings.iter().collect();
            findings.sort_by_key(|f| (severity_rank(&f.severity), f.code.as_str()));
            for f in findings {
                lines.push(format!(
                    "  - **[{}] `{}`**: {} (Action: {})",
                    f.severity.to_uppercase(),
                    f.code,
                    f.message,
                    f.remediation
                ));
            }
        }
    }

    lines.push(String::new());
    lines.push("---".to_string());
    lines.push("Generated by `cert-check`.".to_string());
    lines.join("\n")
}

/// Render an interactive HTML report with embedded Markdown preview and copy/download controls.
pub fn render_html(report: &Report) -> String {
    let duration_str = report
        .status
        .last_run
        .as_ref()
        .map(|r| format!("{} ms", r.duration_ms))
        .unwrap_or_else(|| "n/a".into());

    let partial_banner = if report.is_partial {
        format!(
            r#"<div class="panel" style="border-left:4px solid var(--medium)"><strong>Incremental / Partial Report</strong>: {} of {} certificates scanned ({:.1}% complete, {} pending). Rerun <code>cert-check scan</code> to resume.</div>"#,
            report.status.scanned,
            report.status.imported,
            report.completion_percent,
            report.status.pending
        )
    } else {
        String::new()
    };

    let mut html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>cert-check security report</title>
<style>
:root{{--bg:#f6f8fa;--panel:#fff;--line:#d0d7de;--ink:#1f2328;--muted:#656d76;--critical:#cf222e;--high:#bc4c00;--medium:#9a6700;--low:#0969da;--ok:#1a7f37}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}}main{{max-width:1500px;margin:auto;padding:24px}}
h1{{margin:0 0 4px;font-size:28px}}h2{{margin:0 0 14px;font-size:20px}}h3{{margin:0 0 8px;font-size:15px}}.muted{{color:var(--muted)}}.panel{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px;margin:18px 0;box-shadow:0 1px 2px #1f23280a}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:18px 0}}.card{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}}.card strong{{display:block;font-size:24px}}.card span{{color:var(--muted)}}
.critical{{color:var(--critical)}}.high{{color:var(--high)}}.medium{{color:var(--medium)}}.low{{color:var(--low)}}.ok{{color:var(--ok)}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{border-bottom:1px solid var(--line);padding:9px 8px;text-align:left;vertical-align:top}}th{{background:#f6f8fa;position:sticky;top:0;cursor:pointer;white-space:nowrap}}tr:hover{{background:#f6f8fa}}
code,.mono{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}}code{{background:#eff1f3;padding:2px 4px;border-radius:4px}}.table-wrap{{overflow:auto;max-height:720px;border:1px solid var(--line);border-radius:6px}}
.finding{{border-left:4px solid var(--medium);padding:8px 12px;margin:8px 0;background:#f6f8fa}}.finding.high{{border-color:var(--high)}}.finding.critical{{border-color:var(--critical)}}.finding.low{{border-color:var(--low)}}details{{margin:8px 0}}summary{{cursor:pointer;font-weight:600;padding:5px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}}.kv{{margin:4px 0}}.kv b{{display:inline-block;min-width:145px}}.toolbar{{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}}.toolbar input,.toolbar select{{padding:7px;border:1px solid var(--line);border-radius:6px;background:white}}pre{{white-space:pre-wrap;background:#f6f8fa;padding:10px;overflow:auto}}
.header-bar{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px}}.btn-row{{display:flex;flex-wrap:wrap;gap:8px}}.btn{{background:#0969da;color:#fff;border:1px solid #0969da;border-radius:6px;padding:7px 12px;font-size:13px;cursor:pointer;font-weight:500}}.btn:hover{{opacity:.9}}.btn-secondary{{background:#fff;color:var(--ink);border-color:var(--line)}}
dialog{{border:1px solid var(--line);border-radius:8px;max-width:960px;width:92vw;padding:18px}}dialog::backdrop{{background:rgba(31,35,40,.45)}}.modal-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap}}.md-box{{width:100%;height:62vh;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;padding:10px;border:1px solid var(--line);border-radius:6px;background:#f6f8fa;color:var(--ink)}}.md-preview{{height:62vh;overflow:auto;padding:18px 22px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--ink);line-height:1.55}}.md-preview h1{{font-size:21px;margin:0 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}}.md-preview h2{{font-size:17px;margin:18px 0 8px;padding-bottom:4px;border-bottom:1px solid #eaeef2}}.md-preview h3{{font-size:14px;margin:14px 0 6px}}.md-preview p{{margin:6px 0}}.md-preview ul{{margin:6px 0 10px;padding-left:22px}}.md-preview li{{margin:4px 0}}.md-preview hr{{border:none;border-top:1px solid var(--line);margin:14px 0}}.md-preview code{{word-break:break-all}}.md-sev{{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:.02em}}.md-sev.critical{{background:#ffebe9;color:var(--critical)}}.md-sev.high{{background:#fff1e5;color:var(--high)}}.md-sev.medium{{background:#fff8c5;color:var(--medium)}}.md-sev.low{{background:#ddf4ff;color:var(--low)}}@media(max-width:700px){{main{{padding:12px}}.panel{{padding:12px}}}}
</style></head><body><main><header class="header-bar"><div><h1>Certificate security report</h1><div class="muted">Generated {}</div><div class="muted">Source: {} · kind: {} · captured: {}</div></div><div class="btn-row"><button type="button" class="btn" id="copy-md-btn" onclick="copyMarkdownReport(this)">Copy report as Markdown</button><button type="button" class="btn btn-secondary" onclick="previewMarkdownReport()">Preview Markdown</button><button type="button" class="btn btn-secondary" onclick="downloadMarkdownReport()">Download .md</button></div></header>{}
<section class="cards"><div class="card"><strong>{}</strong><span>Imported</span></div><div class="card"><strong>{}</strong><span>Scanned</span></div><div class="card"><strong>{}</strong><span>Compliant</span></div><div class="card"><strong>{}</strong><span>Findings</span></div><div class="card"><strong>{}</strong><span>Pending</span></div><div class="card"><strong>{}</strong><span>Unique rules</span></div><div class="card"><strong>{}</strong><span>Last scan</span></div></section>"#,
        escape_html(&report.generated_at),
        source_html(&report.source),
        escape_html(&report.source_kind),
        escape_html(&report.source_captured_at),
        partial_banner,
        report.status.imported,
        report.status.scanned,
        report.metrics.certificates.compliant_count,
        report.status.findings,
        report.status.pending,
        report.finding_summary.len(),
        escape_html(&duration_str),
    );

    let m = &report.metrics;
    let alg_summary = m
        .key_algorithms
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sig_summary = m
        .signature_algorithms
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");

    html.push_str(&format!(
        r#"<section class="panel"><h2>Posture metrics</h2><div class="grid">
<div><h3>Findings by severity</h3><div class="kv"><b>Critical</b><span class="critical">{} occurrences ({} certs)</span></div><div class="kv"><b>High</b><span class="high">{} occurrences ({} certs)</span></div><div class="kv"><b>Medium</b><span class="medium">{} occurrences ({} certs)</span></div><div class="kv"><b>Low</b><span class="low">{} occurrences ({} certs)</span></div></div>
<div><h3>Validity horizon</h3><div class="kv"><b>Expired</b>{}</div><div class="kv"><b>Not yet valid</b>{}</div><div class="kv"><b>&le; 30 days</b>{}</div><div class="kv"><b>31–90 days</b>{}</div><div class="kv"><b>&gt; 90 days</b>{}</div></div>
<div><h3>Trust-chain posture</h3><div class="kv"><b>Trusted root</b>{}</div><div class="kv"><b>Chained (store)</b>{}</div><div class="kv"><b>Self-signed (unanchored)</b>{}</div><div class="kv"><b>Chained (unanchored)</b>{}</div><div class="kv"><b>Untrusted</b>{}</div><div class="kv"><b>Broken chain</b>{}</div></div>
<div><h3>Algorithms</h3><div class="kv"><b>Keys</b>{}</div><div class="kv"><b>Signatures</b>{}</div></div>
</div></section>"#,
        m.severity_occurrences.critical,
        m.affected_certificates_by_severity.critical,
        m.severity_occurrences.high,
        m.affected_certificates_by_severity.high,
        m.severity_occurrences.medium,
        m.affected_certificates_by_severity.medium,
        m.severity_occurrences.low,
        m.affected_certificates_by_severity.low,
        m.expiry.expired,
        m.expiry.not_yet_valid,
        m.expiry.expires_within_30_days,
        m.expiry.expires_within_90_days,
        m.expiry.valid_beyond_90_days,
        m.chain.trusted_root,
        m.chain.chained_to_trust_store,
        m.chain.self_signed_unanchored,
        m.chain.chained_unanchored,
        m.chain.self_signed_untrusted + m.chain.chained_untrusted_root,
        m.chain.broken_chain,
        escape_html(&alg_summary),
        escape_html(&sig_summary),
    ));

    html.push_str(r#"<section class="panel"><h2>Executive summary</h2>"#);
    if report.finding_summary.is_empty() {
        html.push_str(r#"<p class="ok"><strong>No findings recorded.</strong></p>"#);
    } else {
        html.push_str(r#"<div class="table-wrap"><table id="summary"><thead><tr><th data-type="severity">Severity</th><th data-type="text">Code</th><th data-type="number">Occurrences</th><th data-type="number">Certificates</th><th data-type="text">Meaning</th><th data-type="text">Action and evidence</th></tr></thead><tbody>"#);
        let mut summaries: Vec<_> = report.finding_summary.iter().collect();
        summaries.sort_by_key(|item| severity_rank(&item.severity));
        for item in summaries {
            html.push_str(&format!(
                r#"<tr><td class="{}">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}<details><summary>Classification basis and evidence</summary><p>{}</p><ul>{}</ul></details></td></tr>"#,
                escape_html(&item.severity),
                escape_html(&item.severity.to_uppercase()),
                escape_html(&item.code),
                item.occurrence_count,
                item.affected_certificate_count,
                escape_html(&item.message),
                escape_html(&item.remediation),
                escape_html(&item.classification_basis),
                item.evidence
                    .iter()
                    .map(|e| format!("<li>{}</li>", escape_html(e)))
                    .collect::<String>()
            ));
        }
        html.push_str("</tbody></table></div>");
    }

    html.push_str(r#"</section><section class="panel"><h2>Certificate inventory</h2>
<div class="toolbar"><input id="cert-filter" placeholder="Filter subject, issuer, fingerprint..." oninput="filterCertificates()"><select id="severity-filter" onchange="filterCertificates()"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>none</option></select><select id="chain-filter" onchange="filterCertificates()"><option value="">All chain states</option><option>trusted_root</option><option>chained_to_trust_store</option><option>self_signed_unanchored</option><option>chained_unanchored</option><option>self_signed_untrusted</option><option>chained_untrusted_root</option><option>broken_chain</option></select></div>
<div class="table-wrap"><table id="certificates"><thead><tr><th data-type="number">ID</th><th data-type="text">Subject</th><th data-type="text">Issuer</th><th data-type="date">Validity</th><th data-type="text">Key</th><th data-type="text">Signature</th><th data-type="text">Chain</th><th data-type="text">CA</th><th data-type="number">Findings</th><th>Technical details</th></tr></thead><tbody>"#);

    for certificate in &report.certificates {
        let highest = certificate
            .findings
            .iter()
            .min_by_key(|f| severity_rank(&f.severity))
            .map(|f| f.severity.as_str())
            .unwrap_or("none");
        let badge_class = if highest == "none" { "ok" } else { highest };

        let finding_rows = certificate
            .findings
            .iter()
            .map(|finding| {
                format!(
                    r#"<div class="finding {}"><strong>{}</strong> <code>{}</code><br>{}<br><span class="muted">Action: {}</span><details><summary>Basis and evidence</summary><p>{}</p><ul>{}</ul></details></div>"#,
                    escape_html(&finding.severity),
                    escape_html(&finding.severity.to_uppercase()),
                    escape_html(&finding.code),
                    escape_html(&finding.message),
                    escape_html(&finding.remediation),
                    escape_html(&finding.classification_basis),
                    finding
                        .evidence
                        .iter()
                        .map(|e| format!("<li>{}</li>", escape_html(e)))
                        .collect::<String>()
                )
            })
            .collect::<String>();

        html.push_str(&format!(
            r#"<tr data-severity="{}" data-chain="{}" data-search="{}"><td>{}</td><td>{}</td><td>{}</td><td data-sort="{}"><span>{}</span><br><span class="muted">to {}</span></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td class="{}">{}</td><td><details><summary>Inspect</summary><div class="grid"><div class="kv"><b>Fingerprint</b><span class="mono">{}</span></div><div class="kv"><b>SPKI SHA-256</b><span class="mono">{}</span></div><div class="kv"><b>Issuer FP</b><span class="mono">{}</span></div><div class="kv"><b>Serial</b><span class="mono">{}</span></div><div class="kv"><b>Validity</b>{} to {}</div><div class="kv"><b>DER size</b>{} bytes</div><div class="kv"><b>RSA exponent</b>{}</div><div class="kv"><b>Path length</b>{}</div><div class="kv"><b>Extensions</b>{}</div><div class="kv"><b>Critical extensions</b>{}</div><div class="kv"><b>DNS SANs</b>{}</div><div class="kv"><b>Key Usage</b>{}</div><div class="kv"><b>Extended Key Usage</b>{}</div></div>{}<details><summary>Raw certificate facts</summary><pre>{}</pre></details></details></td></tr>"#,
            escape_html(highest),
            escape_html(&certificate.chain_status),
            escape_html(&format!(
                "{} {} {} {}",
                certificate.subject,
                certificate.issuer,
                certificate.fingerprint_sha256,
                certificate.spki_fingerprint_sha256
            )),
            certificate.id,
            escape_html(&certificate.subject),
            escape_html(&certificate.issuer),
            escape_html(&certificate.not_after),
            escape_html(&certificate.not_before),
            escape_html(&certificate.not_after),
            escape_html(&certificate.key_algorithm_name),
            escape_html(&certificate.signature_algorithm_name),
            escape_html(&certificate.chain_status),
            certificate.is_ca,
            escape_html(badge_class),
            certificate.findings.len(),
            escape_html(&certificate.fingerprint_sha256),
            escape_html(&certificate.spki_fingerprint_sha256),
            escape_html(
                certificate
                    .issuer_fingerprint_sha256
                    .as_deref()
                    .unwrap_or("n/a")
            ),
            escape_html(&certificate.serial_number),
            escape_html(&certificate.not_before),
            escape_html(&certificate.not_after),
            certificate.der_size_bytes,
            certificate
                .rsa_exponent
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".into()),
            certificate
                .path_len_constraint
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".into()),
            escape_html(&certificate.extension_oids.join(", ")),
            escape_html(&certificate.critical_extension_oids.join(", ")),
            escape_html(&certificate.san_dns_names.join(", ")),
            escape_html(&certificate.key_usage.join(", ")),
            escape_html(&certificate.extended_key_usage_oids.join(", ")),
            finding_rows,
            escape_html(&serde_json::to_string_pretty(certificate).unwrap_or_default())
        ));
    }

    // Escape `<` and `>` so embedded JSON inside `<script>` cannot break out of the tag.
    let markdown_json = serde_json::to_string(&render_markdown(report))
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e");
    html.push_str(&format!(
        r#"</tbody></table></div></section><footer class="muted">Click table headers to sort. Use the filter, severity, and chain selectors, then expand technical details as needed.</footer>
<dialog id="md-dialog"><div class="modal-head"><strong>Markdown Report (Ready for AWS / Vendor Disclosure)</strong><div class="btn-row"><button type="button" class="btn btn-secondary" id="md-toggle-view" onclick="toggleMarkdownView()">View Raw Markdown</button><button type="button" class="btn" id="md-dialog-copy" onclick="copyMarkdownReport(this)">Copy to clipboard</button><button type="button" class="btn btn-secondary" onclick="downloadMarkdownReport()">Download .md</button><button type="button" class="btn btn-secondary" onclick="document.getElementById('md-dialog').close()">Close</button></div></div><div id="md-dialog-rendered" class="md-preview"></div><textarea id="md-dialog-text" class="md-box" readonly hidden></textarea></dialog>
<script id="report-markdown" type="application/json">{markdown_json}</script>
<script>
const REPORT_MARKDOWN = JSON.parse(document.getElementById('report-markdown').textContent);
function escapeHtmlStr(s){{return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}}
function formatMdInline(raw){{const tokens=[];const escaped=escapeHtmlStr(raw).replace(/`([^`]+)`/g,(_,c)=>{{const idx=tokens.length;tokens.push('<code>'+c+'</code>');return '\u0000CODE'+idx+'\u0000';}});let out=escaped.replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/\[(CRITICAL|HIGH|MEDIUM|LOW)\]/g,(_,s)=>'<span class="md-sev '+s.toLowerCase()+'">'+s+'</span>').replace(/(https?:\/\/[^\s<)]+)/g,'<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');return out.replace(/\u0000CODE(\d+)\u0000/g,(_,i)=>tokens[Number(i)]);}}
function renderMarkdownHtml(md){{const lines=String(md).split(/\r?\n/);const out=[];const stack=[];function closeLists(targetIndent){{while(stack.length>0&&stack[stack.length-1]>=targetIndent){{out.push('</ul>');stack.pop();}}}}for(const line of lines){{if(!line.trim()){{closeLists(-1);continue;}}if(/^---+$/.test(line.trim())){{closeLists(-1);out.push('<hr>');continue;}}const hm=/^(#{{1,3}})\s+(.*)$/.exec(line);if(hm){{closeLists(-1);const lvl=hm[1].length;out.push('<h'+lvl+'>'+formatMdInline(hm[2])+'</h'+lvl+'>');continue;}}const lm=/^(\s*)[-*]\s+(.*)$/.exec(line);if(lm){{const indent=lm[1].length;if(stack.length===0||indent>stack[stack.length-1]){{out.push('<ul>');stack.push(indent);}}else if(indent<stack[stack.length-1]){{while(stack.length>0&&stack[stack.length-1]>indent){{out.push('</ul>');stack.pop();}}if(stack.length===0||stack[stack.length-1]<indent){{out.push('<ul>');stack.push(indent);}}}}out.push('<li>'+formatMdInline(lm[2])+'</li>');continue;}}closeLists(-1);out.push('<p>'+formatMdInline(line)+'</p>');}}closeLists(-1);return out.join('\n');}}
function setMarkdownPreviewMode(showRaw){{const rendered=document.getElementById('md-dialog-rendered');const ta=document.getElementById('md-dialog-text');const btn=document.getElementById('md-toggle-view');rendered.hidden=showRaw;ta.hidden=!showRaw;btn.textContent=showRaw?'View Rendered':'View Raw Markdown';if(showRaw){{ta.focus();ta.select();}}}}
function toggleMarkdownView(){{const ta=document.getElementById('md-dialog-text');setMarkdownPreviewMode(ta.hidden);}}
function fallbackCopy(text){{const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.left='-9999px';document.body.appendChild(ta);ta.select();let ok=false;try{{ok=document.execCommand('copy');}}catch(_){{ok=false;}}document.body.removeChild(ta);return ok;}}
async function copyMarkdownReport(btn){{let ok=false;if(navigator.clipboard&&window.isSecureContext){{try{{await navigator.clipboard.writeText(REPORT_MARKDOWN);ok=true;}}catch(_){{ok=false;}}}}if(!ok){{ok=fallbackCopy(REPORT_MARKDOWN);}}const orig=btn.textContent;btn.textContent=ok?'Copied Markdown!':'Open Preview to copy';if(!ok){{previewMarkdownReport();}}setTimeout(()=>{{btn.textContent=orig;}},2200);}}
function previewMarkdownReport(){{const dlg=document.getElementById('md-dialog');const ta=document.getElementById('md-dialog-text');const rendered=document.getElementById('md-dialog-rendered');ta.value=REPORT_MARKDOWN;rendered.innerHTML=renderMarkdownHtml(REPORT_MARKDOWN);setMarkdownPreviewMode(false);if(typeof dlg.showModal==='function'){{dlg.showModal();}}else{{dlg.setAttribute('open','open');}}}}
function downloadMarkdownReport(){{const blob=new Blob([REPORT_MARKDOWN+'\n'],{{type:'text/markdown;charset=utf-8'}});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='cert-check-report.md';document.body.appendChild(a);a.click();document.body.removeChild(a);URL.revokeObjectURL(url);}}
function severityRank(v){{return ({{critical:0,high:1,medium:2,low:3,none:4}})[v]??5}}
function filterCertificates(){{const q=document.getElementById('cert-filter').value.toLowerCase(),s=document.getElementById('severity-filter').value,c=document.getElementById('chain-filter').value;document.querySelectorAll('#certificates tbody tr').forEach(r=>{{r.hidden=(q&&!r.dataset.search.toLowerCase().includes(q))||(s&&r.dataset.severity!==s)||(c&&r.dataset.chain!==c)}})}}
document.querySelectorAll('table').forEach(table=>table.querySelectorAll('th[data-type]').forEach((th,i)=>th.addEventListener('click',()=>{{const body=table.tBodies[0],rows=[...body.rows],type=th.dataset.type,dir=th.dataset.dir==='asc'?'desc':'asc';th.dataset.dir=dir;rows.sort((a,b)=>{{let x=a.cells[i].dataset.sort||a.cells[i].innerText.trim(),y=b.cells[i].dataset.sort||b.cells[i].innerText.trim();if(type==='number'){{x=Number(x)||0;y=Number(y)||0}}else if(type==='severity'){{x=severityRank(x.toLowerCase());y=severityRank(y.toLowerCase())}}else{{x=x.toLowerCase();y=y.toLowerCase()}}return (x>y?1:x<y?-1:0)*(dir==='asc'?1:-1)}});rows.forEach(r=>body.appendChild(r))}})));
</script></main></body></html>"#
    ));
    html
}

fn source_html(source: &str) -> String {
    let escaped = escape_html(source);
    if source.starts_with("https://") || source.starts_with("http://") {
        format!(r#"<a href="{escaped}" target="_blank" rel="noopener noreferrer">{escaped}</a>"#)
    } else {
        escaped
    }
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
