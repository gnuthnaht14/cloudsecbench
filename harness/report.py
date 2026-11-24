"""Pure offline report generator for CloudSecBench."""
from __future__ import annotations

import csv
import html
import json
from pathlib import Path
from typing import Any

from harness.config import ContractError
from harness.scoring import METRICS_SCHEMA, STABILITY_SCHEMA


def _read_json_optional(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"Failed to read JSON {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ContractError(f"Expected JSON object in {path}")
    return data


def _read_csv_optional(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    try:
        with path.open("r", encoding="utf-8", newline="") as fh:
            return [dict(row) for row in csv.DictReader(fh)]
    except OSError as exc:
        raise ContractError(f"Failed to read CSV {path}: {exc}") from exc


def load_score_artifacts(run_dir: Path | str) -> dict[str, Any]:
    """Load saved run and scoring artifacts from a run directory without network or AWS access."""
    rdir = Path(run_dir)
    metrics_path = rdir / "scores" / "metrics.json"
    if not metrics_path.is_file():
        raise ContractError(f"Missing scores/metrics.json at {metrics_path}")
    metrics = _read_json_optional(metrics_path)
    assert metrics is not None
    if metrics.get("schema") != METRICS_SCHEMA:
        raise ContractError(f"Invalid metrics schema in {metrics_path}: {metrics.get('schema')!r}")

    return {
        "metrics": metrics,
        "outcomes": _read_csv_optional(rdir / "scores" / "outcomes.csv"),
        "pairwise": _read_csv_optional(rdir / "scores" / "pairwise.csv"),
        "extra_findings": _read_csv_optional(rdir / "scores" / "extra_findings.csv"),
        "run_meta": _read_json_optional(rdir / "run.json"),
        "versions": _read_json_optional(rdir / "versions.json"),
    }


def _fmt_ci(ci: list[float] | None) -> str:
    if not ci or len(ci) != 2:
        return "—"
    return f"[{ci[0]:.3f}, {ci[1]:.3f}]"


def _fmt_num(val: float | None) -> str:
    if val is None:
        return "—"
    return f"{val:.3f}"


def render_markdown_report(
    run_dir: Path | str,
    *,
    stability: dict[str, Any] | None = None,
) -> str:
    """Render RQ1/RQ2 Markdown report from saved scoring artifacts."""
    data = load_score_artifacts(run_dir)
    metrics = data["metrics"]
    run_id = metrics.get("run_id") or Path(run_dir).name
    run_meta = data["run_meta"] or {}
    purpose = run_meta.get("purpose", "unknown")
    region = run_meta.get("region", "unknown")
    y = metrics.get("yield", {})

    lines: list[str] = [
        f"# CloudSecBench Run Report: {run_id}",
        "",
        f"- **Purpose:** `{purpose}`",
        f"- **Region:** `{region}`",
        f"- **Git commit:** `{run_meta.get('git_commit', 'unknown')}` (`git_dirty={run_meta.get('git_dirty', 'unknown')}`)",
        f"- **Benchmark yield:** {y.get('included', 0)}/{y.get('candidates', 0)} included in GT",
        "",
    ]

    excluded = y.get("excluded") or []
    if excluded:
        lines.extend([
            "## Excluded Candidates (Yield)",
            "",
            "| GT ID | Reason | Status |",
            "|---|---|---|",
        ])
        for ex in excluded:
            lines.append(f"| `{ex.get('gt_id', '')}` | `{ex.get('reason', '')}` | `{ex.get('status', '')}` |")
        lines.append("")

    tracks = metrics.get("tracks", {})
    track_summaries = metrics.get("track_summaries", {})

    lines.extend(["## RQ1: Detection Performance (Micro-Average, Basis Split & Macro)", ""])
    for track, tools_map in sorted(tracks.items()):
        lines.extend([
            f"### Track: `{track}`",
            "",
            "| Tool | \\|GT_t\\| | Checkable | TPR (All) | Wilson 95% CI | TPR (cis+fsbp) | FPR | Youden J | Macro TPR | Precision* | F1* |",
            "|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|",
        ])
        for tool_name, m in sorted(tools_map.items()):
            sub = m.get("subset_cis_fsbp") or {}
            macro = m.get("macro_by_category") or {}
            lines.append(
                f"| {tool_name} | {m['gt']} | {m['checkable']} | "
                f"{m['tpr']:.3f} | {_fmt_ci(m.get('tpr_ci95'))} | "
                f"{_fmt_num(sub.get('tpr'))} | {m['fpr']:.3f} | {m['youden_j']:.3f} | "
                f"{_fmt_num(macro.get('tpr'))} | {m['precision']:.3f} | {m['f1']:.3f} |"
            )
        lines.extend([
            "",
            "*Note: Precision and F1 depend on the synthetic ENV A:ENV B ratio and should be interpreted alongside TPR/FPR/J.*",
            "",
        ])

        ts = track_summaries.get(track)
        if ts:
            union_tp = ts.get("union_tp") or []
            gt_ids = ts.get("gt_ids") or []
            missed_all = ts.get("missed_by_all") or []
            lines.append(
                f"- **Union TPR (`{track}`):** {len(union_tp)}/{len(gt_ids)} ({_fmt_num(ts.get('union_tpr'))})"
            )
            lines.append(
                f"- **Missed by all tools:** {', '.join(f'`{g}`' for g in missed_all) if missed_all else 'none'}"
            )
            uniq = ts.get("unique_tp") or {}
            for tname in sorted(uniq):
                uids = uniq[tname]
                lines.append(
                    f"- **Unique to `{tname}`:** {', '.join(f'`{g}`' for g in uids) if uids else 'none'}"
                )
            lines.append("")

    pairwise = data["pairwise"]
    lines.extend(["## RQ1: Pairwise Exact McNemar Tests", ""])
    if pairwise:
        lines.extend([
            "| Track | Tool A | Tool B | n | Only A (b) | Only B (c) | Exact two-sided p |",
            "|---|---|---|---:|---:|---:|---:|",
        ])
        for row in pairwise:
            lines.append(
                f"| {row['track']} | {row['tool_a']} | {row['tool_b']} | "
                f"{row['n']} | {row['only_a']} | {row['only_b']} | {float(row['p_value']):.6g} |"
            )
        lines.append("")
    else:
        lines.extend(["*Fewer than 2 tools in track; no pairwise McNemar comparisons.*", ""])

    lines.extend(["## RQ2: Miss Decomposition (`TPR = Coverage * Recall_app`)", ""])
    for track, tools_map in sorted(tracks.items()):
        lines.extend([
            f"### Track: `{track}`",
            "",
            "| Tool | \\|GT_t\\| | Coverage | Recall_app | TP | Total FN | `no_rule` | `tool_error` | `rule_missed` |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for tool_name, m in sorted(tools_map.items()):
            ml = m.get("miss_labels") or {}
            lines.append(
                f"| {tool_name} | {m['gt']} | {m['coverage']:.3f} | {m['recall_app']:.3f} | "
                f"{m['tp']} | {m['fn']} | {ml.get('no_rule', 0)} | "
                f"{ml.get('tool_error', 0)} | {ml.get('rule_missed', 0)} |"
            )
        lines.append("")

    lines.extend(["## Per-Category Breakdown", ""])
    for track, tools_map in sorted(tracks.items()):
        for tool_name, m in sorted(tools_map.items()):
            by_cat = m.get("by_category") or {}
            if not by_cat:
                continue
            lines.extend([
                f"### `{track}` / `{tool_name}`",
                "",
                "| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ])
            for cat, cm in sorted(by_cat.items()):
                lines.append(
                    f"| `{cat}` | {cm['gt']} | {cm['checkable']} | {cm['tp']} | {cm['fn']} | "
                    f"{cm['fp']} | {cm['tn']} | {cm['tpr']:.3f} | {cm['fpr']:.3f} |"
                )
            lines.append("")

    if stability and stability.get("schema") == STABILITY_SCHEMA:
        p_doc = (stability.get("purposes") or {}).get(purpose)
        if p_doc and len(p_doc.get("runs") or []) >= 2:
            lines.extend([
                f"## Cross-Run Stability (`purpose={purpose}`, runs={len(p_doc['runs'])})",
                "",
                "| Track | Tool | Runs | Min TP Jaccard | Mean TP Jaccard | Min FP Jaccard | Changed TP IDs |",
                "|---|---|---|---:|---:|---:|---|",
            ])
            for tr, tmap in sorted((p_doc.get("tracks") or {}).items()):
                for tn, st in sorted(tmap.items()):
                    chg = ", ".join(f"`{g}`" for g in (st.get("changed_tp_ids") or [])) or "none"
                    lines.append(
                        f"| {tr} | {tn} | {', '.join(st.get('runs') or [])} | "
                        f"{_fmt_num(st.get('min_tp_jaccard'))} | {_fmt_num(st.get('mean_tp_jaccard'))} | "
                        f"{_fmt_num(st.get('min_fp_jaccard'))} | {chg} |"
                    )
            lines.append("")

    extra = data["extra_findings"]
    warnings = metrics.get("warnings") or []
    lines.extend([
        "## Diagnostics",
        "",
        f"- **Extra findings (not counted as FP):** {len(extra)}",
        f"- **Warnings:** {len(warnings)}",
    ])
    for w in warnings:
        lines.append(f"  - {w}")

    return "\n".join(lines).rstrip() + "\n"


def _svg_rq1_chart(tracks: dict[str, Any]) -> str:
    rows: list[tuple[str, dict[str, Any]]] = []
    for track, tmap in sorted(tracks.items()):
        for tool_name, m in sorted(tmap.items()):
            rows.append((f"{track}/{tool_name}", m))
    if not rows:
        return "<p><em>No metrics available.</em></p>"

    width, left_pad, bar_w, row_h = 720, 175, 420, 44
    height = 36 + len(rows) * row_h
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" style="max-width:{width}px;font-family:sans-serif;font-size:12px;">',
        f'<line x1="{left_pad}" y1="16" x2="{left_pad}" y2="{height - 16}" stroke="#64748b"/>',
        f'<line x1="{left_pad + bar_w}" y1="16" x2="{left_pad + bar_w}" y2="{height - 16}" stroke="#cbd5e1" stroke-dasharray="3,3"/>',
    ]
    for idx, (label, m) in enumerate(rows):
        y0 = 20 + idx * row_h
        tpr = float(m.get("tpr", 0.0))
        fpr = float(m.get("fpr", 0.0))
        ci = m.get("tpr_ci95")
        parts.append(
            f'<text x="{left_pad - 8}" y="{y0 + 14}" text-anchor="end" fill="#0f172a">{html.escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y0 + 2}" width="{tpr * bar_w:.1f}" height="12" fill="#2563eb" rx="2"/>'
        )
        if ci and len(ci) == 2:
            x1 = left_pad + float(ci[0]) * bar_w
            x2 = left_pad + float(ci[1]) * bar_w
            yc = y0 + 8
            parts.append(f'<line x1="{x1:.1f}" y1="{yc}" x2="{x2:.1f}" y2="{yc}" stroke="#0f172a" stroke-width="1.5"/>')
            parts.append(f'<line x1="{x1:.1f}" y1="{yc - 3}" x2="{x1:.1f}" y2="{yc + 3}" stroke="#0f172a" stroke-width="1.5"/>')
            parts.append(f'<line x1="{x2:.1f}" y1="{yc - 3}" x2="{x2:.1f}" y2="{yc + 3}" stroke="#0f172a" stroke-width="1.5"/>')
        parts.append(
            f'<rect x="{left_pad}" y="{y0 + 18}" width="{fpr * bar_w:.1f}" height="10" fill="#dc2626" rx="2"/>'
        )
        parts.append(
            f'<text x="{left_pad + bar_w + 10}" y="{y0 + 16}" fill="#334155">TPR={tpr:.2f}, FPR={fpr:.2f}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def _svg_rq2_chart(tracks: dict[str, Any]) -> str:
    rows: list[tuple[str, dict[str, Any]]] = []
    for track, tmap in sorted(tracks.items()):
        for tool_name, m in sorted(tmap.items()):
            rows.append((f"{track}/{tool_name}", m))
    if not rows:
        return "<p><em>No metrics available.</em></p>"

    width, left_pad, bar_w, row_h = 720, 175, 420, 36
    height = 30 + len(rows) * row_h
    colors = [
        ("tp", "#16a34a"),
        ("no_rule", "#94a3b8"),
        ("tool_error", "#f59e0b"),
        ("rule_missed", "#dc2626"),
    ]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" style="max-width:{width}px;font-family:sans-serif;font-size:12px;">',
    ]
    for idx, (label, m) in enumerate(rows):
        y0 = 14 + idx * row_h
        gt = max(1, int(m.get("gt", 0)))
        ml = m.get("miss_labels") or {}
        counts = {
            "tp": int(m.get("tp", 0)),
            "no_rule": int(ml.get("no_rule", 0)),
            "tool_error": int(ml.get("tool_error", 0)),
            "rule_missed": int(ml.get("rule_missed", 0)),
        }
        parts.append(
            f'<text x="{left_pad - 8}" y="{y0 + 15}" text-anchor="end" fill="#0f172a">{html.escape(label)}</text>'
        )
        x_cur = float(left_pad)
        for key, color in colors:
            seg_w = (counts[key] / gt) * bar_w
            if seg_w > 0:
                parts.append(
                    f'<rect x="{x_cur:.1f}" y="{y0 + 3}" width="{seg_w:.1f}" height="16" fill="{color}"/>'
                )
                x_cur += seg_w
        parts.append(
            f'<text x="{left_pad + bar_w + 10}" y="{y0 + 15}" fill="#334155">'
            f'TP={counts["tp"]}, NR={counts["no_rule"]}, TE={counts["tool_error"]}, RM={counts["rule_missed"]}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(
    run_dir: Path | str,
    *,
    stability: dict[str, Any] | None = None,
) -> str:
    """Render self-contained HTML5 report with inline SVG charts."""
    data = load_score_artifacts(run_dir)
    metrics = data["metrics"]
    run_id = str(metrics.get("run_id") or Path(run_dir).name)
    run_meta = data["run_meta"] or {}
    tracks = metrics.get("tracks", {})
    pairwise = data["pairwise"]

    rq1_rows = []
    rq2_rows = []
    for track, tools_map in sorted(tracks.items()):
        for tool_name, m in sorted(tools_map.items()):
            sub = m.get("subset_cis_fsbp") or {}
            macro = m.get("macro_by_category") or {}
            ml = m.get("miss_labels") or {}
            rq1_rows.append(
                f"<tr><td>{html.escape(track)}</td><td>{html.escape(tool_name)}</td>"
                f"<td>{m['gt']}</td><td>{m['tpr']:.3f}</td><td>{html.escape(_fmt_ci(m.get('tpr_ci95')))}</td>"
                f"<td>{_fmt_num(sub.get('tpr'))}</td><td>{m['fpr']:.3f}</td><td>{m['youden_j']:.3f}</td>"
                f"<td>{_fmt_num(macro.get('tpr'))}</td><td>{m['precision']:.3f}</td><td>{m['f1']:.3f}</td></tr>"
            )
            rq2_rows.append(
                f"<tr><td>{html.escape(track)}</td><td>{html.escape(tool_name)}</td>"
                f"<td>{m['gt']}</td><td>{m['coverage']:.3f}</td><td>{m['recall_app']:.3f}</td>"
                f"<td>{m['tp']}</td><td>{m['fn']}</td><td>{ml.get('no_rule', 0)}</td>"
                f"<td>{ml.get('tool_error', 0)}</td><td>{ml.get('rule_missed', 0)}</td></tr>"
            )

    pw_rows = [
        f"<tr><td>{html.escape(r['track'])}</td><td>{html.escape(r['tool_a'])}</td>"
        f"<td>{html.escape(r['tool_b'])}</td><td>{html.escape(r['n'])}</td>"
        f"<td>{html.escape(r['only_a'])}</td><td>{html.escape(r['only_b'])}</td>"
        f"<td>{float(r['p_value']):.6g}</td></tr>"
        for r in pairwise
    ]

    md_text = render_markdown_report(run_dir, stability=stability)
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>CloudSecBench Report - {html.escape(run_id)}</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1040px;margin:2rem auto;padding:0 1rem;color:#0f172a;line-height:1.5}",
        "h1,h2{border-bottom:1px solid #e2e8f0;padding-bottom:.3rem}",
        "table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}",
        "th,td{border:1px solid #cbd5e1;padding:.4rem .6rem;text-align:left}",
        "th{background:#f8fafc}",
        ".note{color:#475569;font-size:.85rem}",
        ".chart{margin:1rem 0;padding:.75rem;border:1px solid #e2e8f0;border-radius:6px;background:#fff}",
        "pre{background:#f8fafc;border:1px solid #e2e8f0;padding:.75rem;overflow-x:auto;font-size:.82rem}",
        "</style>",
        "</head>",
        "<body>",
        f"<h1>CloudSecBench Run Report: {html.escape(run_id)}</h1>",
        f"<p><strong>Purpose:</strong> <code>{html.escape(str(run_meta.get('purpose', 'unknown')))}</code> | "
        f"<strong>Region:</strong> <code>{html.escape(str(run_meta.get('region', 'unknown')))}</code></p>",
        "<h2>RQ1: Detection Performance</h2>",
        "<table><thead><tr><th>Track</th><th>Tool</th><th>|GT_t|</th><th>TPR (All)</th><th>Wilson 95% CI</th>"
        "<th>TPR (cis+fsbp)</th><th>FPR</th><th>Youden J</th><th>Macro TPR</th><th>Precision*</th><th>F1*</th></tr></thead>",
        f"<tbody>{''.join(rq1_rows)}</tbody></table>",
        '<p class="note">*Precision and F1 depend on the synthetic ENV A:ENV B ratio and should be interpreted alongside TPR/FPR/J.</p>',
        '<div class="chart"><strong>RQ1 Visual: TPR (blue, with Wilson 95% CI) &amp; FPR (red)</strong><br>',
        _svg_rq1_chart(tracks),
        "</div>",
        "<h2>RQ1: Pairwise Exact McNemar Tests</h2>",
        (
            "<table><thead><tr><th>Track</th><th>Tool A</th><th>Tool B</th><th>n</th><th>Only A</th><th>Only B</th><th>p-value</th></tr></thead>"
            f"<tbody>{''.join(pw_rows)}</tbody></table>"
            if pw_rows
            else '<p class="note">Fewer than 2 tools in track; no pairwise McNemar comparisons.</p>'
        ),
        "<h2>RQ2: Miss Decomposition (TPR = Coverage &times; Recall_app)</h2>",
        "<table><thead><tr><th>Track</th><th>Tool</th><th>|GT_t|</th><th>Coverage</th><th>Recall_app</th>"
        "<th>TP</th><th>FN</th><th>no_rule</th><th>tool_error</th><th>rule_missed</th></tr></thead>",
        f"<tbody>{''.join(rq2_rows)}</tbody></table>",
        '<div class="chart"><strong>RQ2 Visual: TP (green), no_rule (gray), tool_error (amber), rule_missed (red)</strong><br>',
        _svg_rq2_chart(tracks),
        "</div>",
        "<h2>Markdown Summary</h2>",
        f"<pre>{html.escape(md_text)}</pre>",
        "</body>",
        "</html>",
        "",
    ])


def generate_run_report(
    run_dir: Path | str,
    *,
    results_dir: Path | str | None = None,
) -> tuple[Path, Path]:
    """Generate report/summary.md and report/report.html offline from saved run files."""
    rdir = Path(run_dir)
    stability = None
    if results_dir is not None:
        stab_path = Path(results_dir) / "summary" / "stability.json"
        stability = _read_json_optional(stab_path)

    md_text = render_markdown_report(rdir, stability=stability)
    html_text = render_html_report(rdir, stability=stability)

    rep_dir = rdir / "report"
    rep_dir.mkdir(parents=True, exist_ok=True)
    md_path = rep_dir / "summary.md"
    html_path = rep_dir / "report.html"
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    return md_path, html_path
