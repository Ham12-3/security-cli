# secure-ai

`secure-ai` is a defensive Python CLI that scans local projects for common security risks and writes clear JSON or Markdown reports. It keeps scans local by default, masks secrets in all output, and only uses AI explanations when you explicitly pass `--ai`.

## Features

- Secret detection for OpenAI, AWS, GitHub, JWTs, private keys, database URLs, Stripe, Supabase, Firebase, and generic high-entropy values.
- Dependency manifest checks for `package.json`, `requirements.txt`, `pyproject.toml`, `Pipfile`, `pnpm-lock.yaml`, and `package-lock.json`.
- Semgrep integration when `semgrep` is installed locally.
- Git hygiene checks for sensitive-looking untracked files.
- Rich terminal summaries plus JSON and Markdown reports.
- Rule-based explanations and safe fix suggestions without modifying user files.

## Install

```bash
python -m pip install -e ".[dev]"
```

Then run:

```bash
secure-ai --help
python -m secure_ai --help
```

## Usage

```bash
secure-ai scan .
secure-ai scan . --format json
secure-ai scan . --format markdown
secure-ai scan . --output reports/security-report.md
secure-ai secrets .
secure-ai deps .
secure-ai explain-risk reports/security-report.json
secure-ai fix-suggestions reports/security-report.json
secure-ai scan . --ai
```

AI explanations are optional. Set `OPENAI_API_KEY` and pass `--ai` to enable them. Findings, not full source files, are sent to the AI provider.

## Example Output

```text
       Risk Summary
┏━━━━━━━━━━┳━━━━━━━┓
┃ Severity ┃ Count ┃
┡━━━━━━━━━━╇━━━━━━━┩
│ Critical │     1 │
│ High     │     2 │
│ Medium   │     1 │
│ Low      │     0 │
│ Total    │     4 │
└──────────┴───────┘
Report saved: reports/security-report.json
```

Example JSON finding:

```json
{
  "id": "SAI-1234ABCD",
  "title": "Possible exposed OpenAI API key",
  "severity": "critical",
  "file_path": ".env",
  "line_number": 1,
  "evidence_preview": "OPENAI_API_KEY=sk-abc...1234",
  "explanation": "A value matching a OpenAI API key pattern appears in source code or configuration.",
  "recommendation": "Rotate the OpenAI key, remove it from source, and load it from a secret manager or environment variable.",
  "scanner_source": "secrets"
}
```

## Safety Model

- The scanner does not exploit vulnerabilities.
- The scanner does not automatically modify project files.
- Secrets are masked before being printed or written to reports.
- Ignored directories include `.git`, `node_modules`, `dist`, `build`, `.next`, virtual environments, and Python caches.
- AI is never used unless `--ai` is passed.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```
