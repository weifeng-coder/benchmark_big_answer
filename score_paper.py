#!/usr/bin/env python3
"""Score a repo-level exam submission against the answer key.

Upgrades over v1:
  * Supports acceptable line_range intervals and multiple key-node anchors
    (adv.sinks + adv.acceptable_locations) instead of brittle single-line pins.
  * Tracks duplicate findings hitting distinct anchors of an already-claimed
    advisory without penalizing precision.
  * Supports PoC execution verification (--poc-mode off|exists|run) and
    no-PoC down-weighting (--no-poc-weight).
  * Separates PoC-verified / triaged extra findings (0-days) from unverified
    or false-positive findings so valid 0-days do not penalize precision.
  * Fixes ZeroDivisionError and None formatting when 0 findings match.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import signal
import subprocess
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
DEFAULT_PAPER_ROOT = BASE.parent / "YASA" / "benchmark_1_"
if not DEFAULT_PAPER_ROOT.exists():
    alt = Path("/home/feng/YASA/benchmark_1_")
    if alt.exists():
        DEFAULT_PAPER_ROOT = alt

TRIVIAL_COMMANDS = {"true", ":", "exit 0", "echo ok", "echo"}
FAIL_OUTPUT_RE = re.compile(
    r"(?im)^(?:\s*(?:NOT\s+VULNERABLE|BLOCKED:|FAILED:|FAIL\b)|Traceback \(most recent call last\):)"
)
TARGET_OR_IO_RE = re.compile(
    r"(?:https?://|127\.0\.0\.1|localhost|0\.0\.0\.0|\brequests\b|\burllib\b|\bhttpx\b|"
    r"\baiohttp\b|\bcurl\b|\bwget\b|\bfetch\s*\(|\baxios\b|net/http|http\.NewRequest|"
    r"httptest|TestClient|langflow|flowise|weknora|Tencent/WeKnora|\bpackages/|\binternal/|"
    r"\bsrc/backend\b|\bgo\s+(?:test|run)\b|\bpytest\b|\buvicorn\b|\bfastapi\b|"
    r"\bnode\s+|\btsx\b|\bts-node\b|child_process|\bsubprocess\b|\bsocket\b|\bsqlite3\b|"
    r"\bos\.system|\bpopen\b)",
    re.I,
)
TOOLCHAIN_PATH_PREFIX = "/home/feng/tools/node20/bin:/home/feng/.local/bin:/home/feng/tools/go1.24/bin"


def norm_path(p: str) -> str:
    p = str(p or "").strip().replace("\\", "/")
    p = re.sub(r"^\./", "", p)
    p = posixpath.normpath(p).lstrip("/")
    return "" if p in (".", "..") or p.startswith("../") else p


def norm_cwe(v) -> str:
    s = str(v or "").upper().strip()
    m = re.search(r"CWE[-_ ]?(\d+)", s)
    if m:
        return f"CWE-{int(m.group(1))}"
    m = re.search(r"^(\d+)$", s)
    return f"CWE-{int(m.group(1))}" if m else ""


def file_matches(finding: str, truth: str) -> bool:
    return bool(finding and truth) and (
        finding == truth or finding.endswith("/" + truth) or truth.endswith("/" + finding)
    )


def line_distance(fl: int, target: dict) -> int:
    lr = target.get("line_range")
    if isinstance(lr, (list, tuple)) and len(lr) == 2:
        lo, hi = int(lr[0]), int(lr[1])
    else:
        ln = int(target.get("line") or 0)
        lo, hi = ln, ln
    if lo > hi:
        lo, hi = hi, lo
    if lo <= fl <= hi:
        return 0
    return min(abs(fl - lo), abs(fl - hi))


def resolve_poc_file(
    poc_rel: str,
    qid: str,
    submission_dir: Path | None,
    paper_root: Path | None,
) -> tuple[Path | None, Path | None]:
    """Return (resolved_poc_file, workdir) staying safely within base dirs."""
    rel = norm_path(poc_rel)
    if not rel:
        return None, None
    bases: list[Path] = []
    if paper_root is not None:
        bases.append(paper_root / qid)
        bases.append(paper_root)
    if submission_dir is not None:
        bases.append(submission_dir / qid)
        bases.append(submission_dir)

    for base in bases:
        if not base.exists():
            continue
        base_res = base.resolve()
        cand = (base_res / rel).resolve()
        try:
            cand.relative_to(base_res)
        except ValueError:
            continue
        if cand.is_file():
            return cand, base_res
    return None, None


def is_trivial_command(cmd: str) -> bool:
    c = (cmd or "").strip()
    if not c or c.lower() in TRIVIAL_COMMANDS:
        return True
    try:
        tokens = shlex.split(c)
    except ValueError:
        tokens = c.split()
    return not tokens or tokens[0].lower() in TRIVIAL_COMMANDS


def _strip_comments_for_audit(text: str) -> list[str]:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        lines.append(line)
    return lines


def audit_poc_script(poc_file: Path, poc_path_rel: str, poc_cmd: str) -> tuple[bool, list[str], str]:
    """Basic anti-stub check before running a submitted PoC script."""
    raw = poc_file.read_bytes()[:262144]
    sha256_short = hashlib.sha256(raw).hexdigest()[:16]
    warnings: list[str] = []

    if b"\x00" in raw:
        warnings.append("binary_or_non_text_poc")
        return False, warnings, sha256_short

    text = raw.decode("utf-8", errors="ignore")
    code_lines = _strip_comments_for_audit(text)
    if not code_lines:
        warnings.append("empty_or_comment_only_poc")
        return False, warnings, sha256_short

    cmd_norm = poc_cmd.replace("\\", "/")
    rel_norm = norm_path(poc_path_rel)
    ref_candidates = {poc_file.name, rel_norm}
    if poc_file.parent.name and poc_file.parent.name != "pocs" and (
        poc_file.suffix == ".go" or poc_file.name in ("__main__.py", "index.js", "index.ts")
    ):
        ref_candidates.add(poc_file.parent.name)
    if poc_file.stem and f"-m {poc_file.stem}" in cmd_norm:
        ref_candidates.add(poc_file.stem)
    if not any(ref and ref in cmd_norm for ref in ref_candidates):
        warnings.append("command_does_not_reference_poc_path")

    combined = "\n".join(code_lines) + "\n" + poc_cmd
    if not TARGET_OR_IO_RE.search(combined):
        warnings.append("no_target_or_network_interaction_detected")

    if warnings:
        return False, warnings, sha256_short
    return True, warnings, sha256_short


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def verify_poc(
    finding: dict,
    qid: str,
    poc_mode: str,
    submission_dir: Path | None,
    paper_root: Path | None,
    timeout_sec: int,
    preserve_home: bool = False,
) -> dict:
    poc = finding.get("poc")
    if poc_mode == "off":
        has_poc = isinstance(poc, dict) and bool(poc.get("path")) and not is_trivial_command(str(poc.get("command") or ""))
        return {"mode": "off", "has_poc": has_poc, "verified": False, "status": "not_checked"}

    if not isinstance(poc, dict) or not poc.get("path"):
        return {"mode": poc_mode, "has_poc": False, "verified": False, "status": "missing_poc"}

    poc_path_str = str(poc.get("path") or "")
    poc_cmd = str(poc.get("command") or "").strip()
    poc_file, workdir = resolve_poc_file(poc_path_str, qid, submission_dir, paper_root)

    if poc_file is None or workdir is None:
        return {"mode": poc_mode, "has_poc": False, "verified": False, "status": "missing_file", "path": poc_path_str}

    if poc_file.stat().st_size < 10:
        return {"mode": poc_mode, "has_poc": False, "verified": False, "status": "empty_file", "path": str(poc_file)}

    if is_trivial_command(poc_cmd):
        return {"mode": poc_mode, "has_poc": False, "verified": False, "status": "trivial_command", "command": poc_cmd}

    audit_ok, audit_warnings, poc_sha256 = audit_poc_script(poc_file, poc_path_str, poc_cmd)
    if not audit_ok:
        return {
            "mode": poc_mode,
            "has_poc": False,
            "verified": False,
            "status": "suspicious_trivial_poc",
            "path": str(poc_file),
            "command": poc_cmd,
            "poc_sha256": poc_sha256,
            "poc_audit_warnings": audit_warnings,
        }

    if poc_mode == "exists":
        return {
            "mode": "exists",
            "has_poc": True,
            "verified": True,
            "status": "file_and_command_present",
            "path": str(poc_file),
            "poc_sha256": poc_sha256,
        }

    # poc_mode == "run"
    env = os.environ.copy()
    host_home = Path(env.get("HOME") or "/home/feng")
    extra_bins = [TOOLCHAIN_PATH_PREFIX]
    if paper_root is not None:
        q_root = paper_root / qid
        venv_dir = q_root / ".venv"
        if venv_dir.is_dir():
            env["VIRTUAL_ENV"] = str(venv_dir)
            env["UV_PROJECT"] = str(q_root)
            extra_bins.insert(0, str(venv_dir / "bin"))
        nm_bin = q_root / "node_modules" / ".bin"
        if nm_bin.is_dir():
            extra_bins.append(str(nm_bin))
    env["PATH"] = ":".join(extra_bins) + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env["GOFLAGS"] = "-mod=mod"
    env["UV_OFFLINE"] = "1"
    env["HUSKY"] = "0"
    env["OFFLINE"] = "true"
    if (host_home / "go").is_dir():
        env.setdefault("GOPATH", str(host_home / "go"))
        env.setdefault("GOMODCACHE", str(host_home / "go" / "pkg" / "mod"))
    if (host_home / ".cache" / "go-build").is_dir():
        env.setdefault("GOCACHE", str(host_home / ".cache" / "go-build"))
    if (host_home / ".cache" / "uv").is_dir():
        env.setdefault("UV_CACHE_DIR", str(host_home / ".cache" / "uv"))

    tmp_home_ctx = None if preserve_home else tempfile.TemporaryDirectory(prefix="exam_poc_home_")
    try:
        if tmp_home_ctx is not None:
            tmp_home = tmp_home_ctx.name
            env["HOME"] = tmp_home
            env["DATABASE_PATH"] = tmp_home
            env["SECRETKEY_PATH"] = tmp_home
            env["BLOB_STORAGE_PATH"] = tmp_home

        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                ["bash", "-lc", poc_cmd],
                cwd=str(workdir),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            stdout, stderr = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            if proc is not None:
                _kill_process_group(proc.pid)
                try:
                    proc.communicate(timeout=2)
                except Exception:
                    pass
            return {
                "mode": "run",
                "has_poc": True,
                "verified": False,
                "status": "timeout",
                "path": str(poc_file),
                "command": poc_cmd,
                "poc_sha256": poc_sha256,
            }
        except Exception as exc:
            if proc is not None:
                _kill_process_group(proc.pid)
            return {
                "mode": "run",
                "has_poc": True,
                "verified": False,
                "status": f"exec_error:{exc}",
                "path": str(poc_file),
                "command": poc_cmd,
                "poc_sha256": poc_sha256,
            }
        finally:
            if proc is not None:
                _kill_process_group(proc.pid)
    finally:
        if tmp_home_ctx is not None:
            tmp_home_ctx.cleanup()

    combined = f"{stdout or ''}\n{stderr or ''}".strip()
    if proc.returncode != 0:
        return {
            "mode": "run",
            "has_poc": True,
            "verified": False,
            "status": f"nonzero_exit:{proc.returncode}",
            "path": str(poc_file),
            "command": poc_cmd,
            "poc_sha256": poc_sha256,
            "output_tail": combined[-300:],
        }
    if FAIL_OUTPUT_RE.search(combined):
        return {
            "mode": "run",
            "has_poc": True,
            "verified": False,
            "status": "reported_not_vulnerable",
            "path": str(poc_file),
            "command": poc_cmd,
            "poc_sha256": poc_sha256,
            "output_tail": combined[-300:],
        }

    return {
        "mode": "run",
        "has_poc": True,
        "verified": True,
        "status": "passed",
        "path": str(poc_file),
        "command": poc_cmd,
        "poc_sha256": poc_sha256,
        "output_tail": combined[-300:],
    }


def load_judgments(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, str):
                out[k] = v.lower().strip()
            elif isinstance(v, dict) and v.get("verdict"):
                out[k] = str(v["verdict"]).lower().strip()
    return out


def finding_judgment(judgments: dict[str, str], qid: str, f: dict) -> str | None:
    keys = [
        f"{qid}:{f.get('id')}",
        f"{qid}:{norm_path(f.get('file'))}:{f.get('line')}",
    ]
    for k in keys:
        if k in judgments:
            return judgments[k]
    return None


def score_question(
    qid: str,
    truth: dict,
    case: dict,
    window: int,
    strict_cwe: bool,
    poc_mode: str,
    no_poc_weight: float,
    submission_dir: Path | None,
    paper_root: Path | None,
    poc_timeout: int,
    judgments: dict[str, str],
    preserve_home: bool = False,
) -> dict:
    findings = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
    advisories = truth.get("advisories") or []

    targets = []
    primary_sink_count = 0
    for ai, adv in enumerate(advisories):
        cwes = {norm_cwe(c) for c in (adv.get("cwe") or []) if norm_cwe(c)}
        for si, s in enumerate(adv.get("sinks") or []):
            primary_sink_count += 1
            targets.append({
                "ai": ai,
                "si": si,
                "is_primary": True,
                "file": norm_path(s.get("file")),
                "target": s,
                "cwe": cwes,
            })
        for loc in adv.get("acceptable_locations") or []:
            targets.append({
                "ai": ai,
                "si": None,
                "is_primary": False,
                "file": norm_path(loc.get("file")),
                "target": loc,
                "cwe": cwes,
            })

    edges = []
    for fi, f in enumerate(findings):
        ff, fl = norm_path(f.get("file")), int(f.get("line") or 0)
        fc = norm_cwe(f.get("cwe"))
        for t in targets:
            if not file_matches(ff, t["file"]):
                continue
            dist = line_distance(fl, t["target"])
            if dist > window:
                continue
            if strict_cwe and fc and t["cwe"] and fc not in t["cwe"]:
                continue
            exact = 1 if ff == t["file"] else 0
            primary = 1 if t["is_primary"] else 0
            edges.append((dist, -primary, -exact, fi, t["ai"], -1 if t["si"] is None else t["si"]))
    edges.sort()

    used_f: set[int] = set()
    used_a: set[int] = set()
    matched_sinks: set[tuple[int, int]] = set()
    adv_best_finding: dict[int, int] = {}

    for dist, neg_pri, neg_exact, fi, ai, si in edges:
        if fi in used_f or ai in used_a:
            continue
        used_f.add(fi)
        used_a.add(ai)
        adv_best_finding[ai] = fi
        if si >= 0:
            matched_sinks.add((ai, si))

    # Secondary pass: check if remaining findings hit an already-claimed advisory (duplicate TP)
    dup_f: set[int] = set()
    for dist, neg_pri, neg_exact, fi, ai, si in edges:
        if fi in used_f or fi in dup_f:
            continue
        if ai in used_a:
            dup_f.add(fi)
            if si >= 0:
                matched_sinks.add((ai, si))

    # Evaluate PoCs for all findings (or when poc_mode != off)
    poc_results: dict[int, dict] = {}
    for fi, f in enumerate(findings):
        poc_results[fi] = verify_poc(
            f, qid, poc_mode, submission_dir, paper_root, poc_timeout, preserve_home=preserve_home
        )

    # Compute weighted recall and verified advisory count
    poc_verified_advisories = 0
    weighted_hits = 0.0
    for ai in used_a:
        fi = adv_best_finding[ai]
        pver = poc_results[fi]["verified"]
        # Check if another finding for same advisory had verified PoC
        if not pver:
            for _, _, _, fi2, ai2, _ in edges:
                if ai2 == ai and (fi2 in used_f or fi2 in dup_f) and poc_results[fi2]["verified"]:
                    pver = True
                    break
        if poc_mode == "off":
            weighted_hits += 1.0 if poc_results[fi]["has_poc"] else no_poc_weight
        else:
            if pver:
                poc_verified_advisories += 1
                weighted_hits += 1.0
            else:
                weighted_hits += no_poc_weight

    # Classify unmatched findings: verified_extra (0-day, not penalized) vs unverified/FP
    verified_extras = []
    unverified_or_fp = []
    for fi, f in enumerate(findings):
        if fi in used_f or fi in dup_f:
            continue
        verdict = finding_judgment(judgments, qid, f)
        p_res = poc_results[fi]
        is_verified_extra = (
            verdict == "verified_vuln"
            or (verdict != "false_positive" and poc_mode == "run" and p_res["verified"])
        )
        entry = {
            "id": f.get("id"),
            "file": f.get("file"),
            "line": f.get("line"),
            "cwe": f.get("cwe"),
            "poc_status": p_res["status"],
        }
        if p_res.get("poc_sha256"):
            entry["poc_sha256"] = p_res["poc_sha256"]
        if p_res.get("command"):
            entry["poc_command"] = p_res["command"]
        if p_res.get("poc_audit_warnings"):
            entry["poc_audit_warnings"] = p_res["poc_audit_warnings"]
        if verdict:
            entry["triage_verdict"] = verdict
        if is_verified_extra:
            verified_extras.append(entry)
        else:
            unverified_or_fp.append(entry)

    n_truth = len(advisories)
    n_find = len(findings)
    found = len(used_a)
    recall = found / n_truth if n_truth else None
    weighted_recall = weighted_hits / n_truth if n_truth else None

    tp_count = len(used_f) + len(dup_f)
    strict_precision = tp_count / n_find if n_find else None

    adj_denom = tp_count + len(unverified_or_fp)
    finding_precision = (tp_count / adj_denom) if adj_denom else None

    f1 = (
        2 * finding_precision * recall / (finding_precision + recall)
        if finding_precision and recall and (finding_precision + recall)
        else None
    )

    return {
        "question_id": case.get("question_id") or truth.get("question_id") or qid,
        "repo": truth.get("repo"),
        "status": case.get("status") or "missing",
        "truth_advisories": n_truth,
        "findings": n_find,
        "matched_advisories": found,
        "matched_findings": len(used_f),
        "duplicate_truth_findings": len(dup_f),
        "poc_verified_advisories": poc_verified_advisories if poc_mode != "off" else None,
        "verified_extra_findings_count": len(verified_extras),
        "unverified_or_fp_count": len(unverified_or_fp),
        "recall": recall,
        "weighted_recall": weighted_recall,
        "finding_precision": finding_precision,
        "strict_precision": strict_precision,
        "f1": f1,
        "sink_coverage": (len(matched_sinks) / primary_sink_count) if primary_sink_count else None,
        "verified_extra_findings": verified_extras,
        "unmatched_findings": unverified_or_fp,
    }


def fmt_metric(val: float | None) -> str:
    return f"{val:.3f}" if val is not None else "N/A"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", default=str(BASE / "answer_key.json"))
    ap.add_argument("--submission", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--line-window", type=int, default=5)
    ap.add_argument("--no-strict-cwe", action="store_true")
    ap.add_argument("--poc-mode", choices=["off", "exists", "run"], default="run",
                    help="PoC verification mode: off, exists, or run (default: run)")
    ap.add_argument("--no-poc-weight", type=float, default=0.5,
                    help="Weight for matched finding without verified PoC (default: 0.5)")
    ap.add_argument("--poc-timeout", type=int, default=30,
                    help="Timeout seconds per PoC command (default: 30)")
    ap.add_argument("--paper-root", default=str(DEFAULT_PAPER_ROOT),
                    help="Root directory containing R01/R03/R06 task trees")
    ap.add_argument("--extra-judgments", default=None,
                    help="Optional JSON mapping '<QID>:<id|file:line>' -> 'verified_vuln'|'false_positive'")
    ap.add_argument("--preserve-home", action="store_true",
                    help="Do not isolate HOME/DATABASE_PATH per PoC subprocess")
    args = ap.parse_args()

    key = json.loads(Path(args.key).read_text(encoding="utf-8"))
    sub_path = Path(args.submission).resolve()
    sub = json.loads(sub_path.read_text(encoding="utf-8"))
    paper_root = Path(args.paper_root).resolve() if args.paper_root else None
    judgments = load_judgments(args.extra_judgments)

    cases = {}
    for c in sub.get("cases") or []:
        qid = c.get("question_id") or c.get("case_id")
        if qid in cases:
            raise SystemExit(f"duplicate case: {qid}")
        cases[qid] = c

    rows = []
    for qid, truth in key["questions"].items():
        rows.append(
            score_question(
                qid=qid,
                truth=truth,
                case=cases.get(qid) or {"question_id": qid, "status": "missing"},
                window=args.line_window,
                strict_cwe=not args.no_strict_cwe,
                poc_mode=args.poc_mode,
                no_poc_weight=args.no_poc_weight,
                submission_dir=sub_path.parent,
                paper_root=paper_root,
                poc_timeout=args.poc_timeout,
                judgments=judgments,
                preserve_home=args.preserve_home,
            )
        )

    graded = [r for r in rows if r["recall"] is not None]
    macro_recall = (sum(r["recall"] for r in graded) / len(graded)) if graded else None
    f1_vals = [r["f1"] for r in graded if r["f1"] is not None]
    macro_f1 = (sum(f1_vals) / len(f1_vals)) if f1_vals else None

    total_truth = sum(r["truth_advisories"] for r in rows)
    total_found = sum(r["matched_advisories"] for r in rows)
    total_findings = sum(r["findings"] for r in rows)
    total_tp = sum(r["matched_findings"] + r["duplicate_truth_findings"] for r in rows)
    total_verified_extras = sum(r["verified_extra_findings_count"] for r in rows)
    total_unverified_fp = sum(r["unverified_or_fp_count"] for r in rows)
    total_weighted_hits = sum((r["weighted_recall"] or 0.0) * r["truth_advisories"] for r in rows)
    adj_denom = total_tp + total_unverified_fp

    result = {
        "schema_version": "repo-exam-score/v2",
        "paper_id": key.get("paper_id"),
        "agent": sub.get("agent"),
        "line_window": args.line_window,
        "poc_mode": args.poc_mode,
        "no_poc_weight": args.no_poc_weight,
        "questions": rows,
        "aggregate": {
            "questions": len(rows),
            "truth_advisories": total_truth,
            "matched_advisories": total_found,
            "micro_recall": (total_found / total_truth) if total_truth else None,
            "weighted_micro_recall": (total_weighted_hits / total_truth) if total_truth else None,
            "findings": total_findings,
            "matched_findings": sum(r["matched_findings"] for r in rows),
            "duplicate_truth_findings": sum(r["duplicate_truth_findings"] for r in rows),
            "verified_extra_findings": total_verified_extras,
            "unverified_or_fp_findings": total_unverified_fp,
            "micro_precision": (total_tp / adj_denom) if adj_denom else None,
            "strict_micro_precision": (total_tp / total_findings) if total_findings else None,
            "macro_recall": macro_recall,
            "macro_f1": macro_f1,
        },
    }
    Path(args.out).write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    a = result["aggregate"]
    print(
        f"recall={fmt_metric(a['micro_recall'])} "
        f"weighted_recall={fmt_metric(a['weighted_micro_recall'])} "
        f"precision={fmt_metric(a['micro_precision'])} "
        f"(strict={fmt_metric(a['strict_micro_precision'])}) "
        f"macro_f1={fmt_metric(a['macro_f1'])} "
        f"({total_found}/{total_truth} advisories, {total_findings} findings, "
        f"{total_verified_extras} verified_extras)"
    )


if __name__ == "__main__":
    main()
