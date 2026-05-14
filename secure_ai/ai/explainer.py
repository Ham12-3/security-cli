from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from secure_ai.models import ScanReport, SecurityFinding


def explain_report(report: ScanReport, *, use_ai: bool = False) -> str:
    if use_ai:
        ai_text = _try_openai_explanation(report)
        if ai_text:
            return ai_text
    return _local_explanation(report)


def fix_suggestions(report: ScanReport, *, use_ai: bool = False) -> str:
    if use_ai:
        ai_text = _try_openai_explanation(report, fixes=True)
        if ai_text:
            return ai_text
    lines = ["# Safe Fix Suggestions", ""]
    if not report.findings:
        return "No findings were present in the report."
    for finding in report.findings:
        lines.extend(
            [
                f"## {finding.title}",
                "",
                f"Location: `{finding.file_path}{':' + str(finding.line_number) if finding.line_number else ''}`",
                "",
                finding.recommendation,
                "",
                _example_for(finding),
                "",
            ]
        )
    return "\n".join(lines).strip()


def _local_explanation(report: ScanReport) -> str:
    lines = ["# Risk Explanation", ""]
    if not report.findings:
        return "No security findings were present in the report."
    lines.append(f"This report contains {report.summary.total} finding(s): {report.summary.critical} critical, {report.summary.high} high, {report.summary.medium} medium, and {report.summary.low} low.")
    lines.append("")
    for finding in report.findings:
        lines.extend(
            [
                f"## {finding.title}",
                "",
                f"Severity: **{finding.severity.value.upper()}**",
                "",
                f"What it means: {finding.explanation}",
                "",
                f"Why it matters: {_why_it_matters(finding)}",
                "",
                f"How to fix safely: {finding.recommendation}",
                "",
            ]
        )
    return "\n".join(lines).strip()


def _why_it_matters(finding: SecurityFinding) -> str:
    if finding.scanner_source.value == "secrets":
        return "Leaked credentials can let another person access APIs, cloud accounts, databases, or user data."
    if finding.scanner_source.value == "deps":
        return "Weak dependency hygiene can make builds unpredictable or pull in vulnerable or malicious code."
    if finding.scanner_source.value == "semgrep":
        return "Static-analysis matches often point to code paths where input, permissions, or unsafe APIs need review."
    return "This issue can increase the chance of accidental exposure or insecure behavior."


def _example_for(finding: SecurityFinding) -> str:
    if finding.scanner_source.value == "secrets":
        return "Before: `OPENAI_API_KEY=sk-...abcd`\n\nAfter: `OPENAI_API_KEY=${OPENAI_API_KEY}` and set the real value in your deployment secret manager."
    if finding.scanner_source.value == "deps":
        return "Before: `package = \"*\"`\n\nAfter: `package = \"1.2.3\"` or a narrow reviewed range with a committed lockfile."
    return "Review the flagged line, apply the recommendation, then rerun `secure-ai scan .`."


def _try_openai_explanation(report: ScanReport, *, fixes: bool = False) -> str | None:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return None
    findings = [
        finding.model_dump(exclude={"metadata"}) for finding in report.findings[:20]
    ]
    prompt = (
        "Explain these defensive security scan findings in simple English. "
        "Do not ask for or reveal full secrets. Provide safe remediation steps only."
        if not fixes
        else "Provide safe, non-automated fix suggestions for these defensive security findings. Never reveal secrets."
    )
    payload = {
        "model": os.getenv("SECURE_AI_OPENAI_MODEL", "gpt-4o-mini"),
        "messages": [
            {"role": "system", "content": "You are a defensive application security assistant. Keep advice safe and concise."},
            {"role": "user", "content": f"{prompt}\n\nFindings JSON:\n{json.dumps(findings)}"},
        ],
        "temperature": 0.2,
    }
    request = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except (KeyError, urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None
