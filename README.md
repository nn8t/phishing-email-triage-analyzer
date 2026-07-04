# Phishing Email Triage Analyzer

An offline Python-based phishing email triage tool that analyzes `.eml` files and produces explainable, risk-scored reports for defensive security workflows. It parses headers, authentication evidence, sender infrastructure, URLs, brand impersonation signals, attachment metadata, and HTML obfuscation, then generates a scored HTML or Markdown report. It supports both a command-line workflow and a local Web UI for drag-and-drop single-email or batch analysis.

Files are analyzed locally. Attachments and links are never opened.

**Created by Abdullah Asiri** | Instagram: [@0nl](https://instagram.com/0nl) | GitHub: [nn8t](https://github.com/nn8t)

## Key Features

- Safe `.eml` parsing with Python's standard `email` module (headers, sender fields, subject, date, Message-ID, body text, HTML body, received chain, attachment metadata)
- SPF/DKIM/DMARC authentication summary from `Authentication-Results`, DKIM signatures, and DNS TXT records
- Authentication-Results trust boundary: only SPF/DKIM/DMARC evidence from a recognized, trusted `authserv-id` is used — a forged `Authentication-Results` header claiming a pass is detected and ignored as evidence
- Provider security header signals (Microsoft SCL/antispam, ProtonMail spam headers) as an explicit, capped risk signal
- ESP/SaaS sending-infrastructure context (e.g. known newsletter/ESP platforms) used to explain, never to excuse, sender mismatches
- Brand impersonation detection (sender/link domain vs. the brand's expected domains)
- Content intent detection (credential, payment, wallet, banking, delivery-fee, and commercial-spam wording)
- URL risk analysis: shorteners, IP-literal hosts, redirect parameters, suspicious TLDs, mismatched visible link text
- Punycode, homoglyph, and lookalike domain detection
- Attachment metadata risk detection (executable/script extensions, double extensions, macro-capable Office files, archives, MIME/extension mismatches) — metadata only, nothing is ever opened or executed
- HTML hidden-text and obfuscation detection (hidden/zero-width text, suspicious forms, meta-refresh redirects, tracking pixels)
- Polished HTML and Markdown reports with an executive summary, top reasons, and immediate remediation steps
- Local Web UI for single and batch `.eml` analysis
- Golden sample regression suite and an `evaluate` command for CI-friendly, offline detection regression checks
- Personal recipient email addresses masked in generated reports by default
- Offline-by-default design: no URL fetching, no attachment execution, no reputation/threat-intel API calls

## Report Examples

No screenshots are checked into this repository. Generated reports are written to the `reports/` directory after you run any of the commands below — open the resulting `.html` file in a browser or the `.md` file in any Markdown viewer to see a full report.

## Installation

Use Python 3.11 or newer.

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

macOS or Linux:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Dependencies are listed in `requirements.txt` and mirrored in `pyproject.toml` (`beautifulsoup4`, `dnspython`, `Jinja2`, `Markdown`, `fastapi`, `uvicorn`, `python-multipart`, `dkimpy`, `pytest`). There are no external services, databases, or API keys required.

## CLI Usage

Generate an HTML report:

```powershell
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\report.html
```

Generate a Markdown report:

```powershell
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\report.md
```

Reports mask personal recipient email addresses by default so they are safer to share in screenshots or portfolio demos. Disable masking only when you need full raw local evidence:

```powershell
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\report-unmasked.html --no-mask-pii
```

Skip DNS lookups for fully offline or deterministic analysis:

```powershell
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\report.html --no-dns
```

## Web UI Usage

Start the local web interface directly:

```powershell
.\.venv\Scripts\python.exe -m phishing_triage.web
```

Or use the launcher, which manages the server process for you:

```powershell
.\.venv\Scripts\python.exe -m phishing_triage.launcher --start
.\.venv\Scripts\python.exe -m phishing_triage.launcher --status
.\.venv\Scripts\python.exe -m phishing_triage.launcher --stop
```

Open your browser to:

```text
http://127.0.0.1:8000
```

This is a local-only address. No hosted or public deployment exists.

On Windows, the launcher is also wrapped in double-clickable helpers: `Open Phishing Analyzer.vbs` (silent start), `Start Phishing Analyzer.bat` (start with a visible console for debugging), and `Stop Phishing Analyzer.bat`.

The Web UI supports:

- Single email analysis with a risk summary and report links
- Multiple `.eml` uploads analyzed as one batch
- Individual HTML and Markdown reports per analyzed email, plus a batch summary report
- A recent-reports list on the homepage
- The same PII masking control as the CLI, enabled by default

## Golden Sample Evaluation

The `samples/golden/` directory holds a fixed set of safe, synthetic `.eml` fixtures with recorded expectations in `tests/golden/expected.json`. The `evaluate` command replays every sample through the analyzer and reports pass/fail against those expectations:

```powershell
.\.venv\Scripts\python.exe -m phishing_triage.evaluate --samples samples\golden --expected tests\golden\expected.json --output reports\evaluation.md
```

JSON output is also supported:

```powershell
.\.venv\Scripts\python.exe -m phishing_triage.evaluate --samples samples\golden --expected tests\golden\expected.json --output reports\evaluation.json --format json
```

This is a regression check, not a real-world detection benchmark: it runs entirely offline against synthetic samples, never fetches URLs, never executes attachments, and never makes network or reputation-lookup calls. It exits non-zero if any golden sample regresses, so it is suitable as a CI gate, and it also doubles as a quick portfolio demonstration of the analyzer's detection coverage.

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Detection Coverage

| Category | What it covers |
| --- | --- |
| Authentication & trust boundary | SPF/DKIM/DMARC results, and whether `Authentication-Results` came from a recognized, trusted `authserv-id` |
| Provider security signals | Microsoft SCL/antispam and ProtonMail spam-filter headers from the receiving mailbox provider |
| Sender infrastructure / ESP context | Known ESP/SaaS sending infrastructure (e.g. newsletter platforms), used as context, not as trust |
| Brand impersonation | Sender/link domains claiming a known brand without matching that brand's expected domains |
| Content intent | Credential, payment, wallet, banking, delivery-fee, and commercial-spam wording |
| URL risk | Shorteners, IP-literal hosts, redirect parameters, suspicious TLDs, mismatched visible link text |
| Punycode / homoglyph / lookalikes | Internationalized/Punycode domains and character-lookalike brand domains |
| Attachments | Executable/script extensions, double extensions, macro-capable Office files, archives, MIME/extension mismatches — metadata only |
| HTML obfuscation | Hidden or zero-width text, suspicious forms, meta-refresh redirects, script tags, tracking pixels |
| Reporting | Executive summary, top reasons, immediate remediation, HTML/Markdown output, PII masking |
| Evaluation | Golden sample regression suite and CI-friendly pass/fail evaluation command |

## Scoring Model

Every rule produces zero or more explainable findings (a rule ID, category, severity, and a score delta) instead of mutating a single opaque number. The final score and risk level are derived from those findings:

- Findings add (or occasionally subtract, via a capped trust reduction) to the score; each finding is independently visible in the report.
- A finding's severity is derived from its score contribution and context, not assigned arbitrarily.
- Some high-confidence findings (e.g. an executable attachment, a confirmed provider spam signal, a brand lookalike domain) carry a **score floor** — they guarantee a minimum score regardless of what else is present, so a single strong indicator can never be diluted away by otherwise-clean signals.
- A small, capped trust reduction is applied only for genuinely trusted SPF/DKIM/DMARC evidence, and it is automatically blocked whenever a strong malicious indicator is also present. A passing authentication result never overrides suspicious content, URLs, or attachments — it never means the message is safe on its own.
- Known ESP/SaaS sending infrastructure is delivery **context** only; it can explain a sender/Return-Path mismatch but never grants trust by itself.

Risk levels are derived from the final 0-100 score: **Low** (0-24), **Medium** (25-49), **High** (50-74), **Critical** (75-100). Exact per-rule point values are intentionally not restated here since several rules are contextual (they only fire, or only apply a floor, in combination with other evidence) — see `src/phishing_triage/scoring.py` and the individual detection modules for the authoritative rules, and `tests/golden/expected.json` for concrete worked examples.

## Security Model

- Offline by default for everything except one explicit exception: DNS TXT lookups for SPF/DKIM-selector/DMARC policy evidence, which run by default and can be fully disabled with `--no-dns` (or `enable_dns=False` in code).
- No WHOIS/RDAP lookups.
- No URL fetching — links are never opened or requested.
- No attachment execution, archive extraction, or macro execution — attachments are inspected as metadata only (filename, extension, declared MIME type).
- No submission of indicators to external reputation, threat-intelligence, or sandboxing services (no VirusTotal/OpenPhish/URLhaus/Safe Browsing calls or similar).
- Email HTML is parsed for signals only; it is never rendered or executed, and report output is escaped.
- Web report and batch routes only serve files the application itself generated under `reports/`.
- File uploads are restricted to `.eml`, with per-file, batch-count, and total-size limits, and sanitized storage filenames.
- Personal recipient email addresses are masked in generated reports by default (`--no-mask-pii` to disable).

See `docs/SECURITY_MODEL.md` for the same model in more detail.

## Limitations

- This is a rule-based triage tool, not a full email security gateway, and not a replacement for SOC process or analyst judgement.
- Scores are triage signals, not absolute ground truth — this tool does not claim perfect detection, and it does not claim zero false positives or zero false negatives.
- The golden sample suite (`samples/golden/`) is a regression-protection set, not a comprehensive real-world phishing benchmark.
- Attachment analysis is metadata-only; file contents are never opened, executed, or scanned.
- HTML analysis is safe static parsing only; nothing is rendered or executed.
- SPF is primarily reported from `Authentication-Results`; DNS SPF policy lookup is informational rather than a full SMTP-time evaluation.
- DKIM cryptographic verification depends on `dkimpy`, DNS availability, and an unmodified message.
- Public suffix handling uses a lightweight built-in approach rather than a full public suffix database.
- ESP/newsletter recognition is based on a curated list of common infrastructure domains and should still be reviewed by an analyst.
- The Web UI is designed for local, single-user use, not for internet-facing exposure.
- Live reputation intelligence, sandboxing, and threat-intel enrichment are intentionally not performed.

## Project Structure

```text
analyze_email.py            CLI entry point
src/phishing_triage/        Application package
  parser.py                 Safe .eml parsing
  headers.py                Header/Authentication-Results/DKIM-Signature parsing
  auth_checks.py             SPF/DKIM/DMARC evidence collection
  auth_trust.py              Authentication-Results trust boundary
  provider_headers.py        Mail provider fingerprinting + spam-filter signals
  esp.py                      ESP/SaaS infrastructure context
  domains.py                  Domain parsing/alignment helpers
  urls.py                     URL extraction and risk indicators
  brand_impersonation.py      Brand registry, impersonation, lookalike detection
  content_signals.py          Phishing wording / intent detection
  attachments.py              Attachment metadata risk classification
  html_signals.py             HTML hidden-text/obfuscation detection
  rules.py                     Shared Finding/rule model
  scoring.py                   Risk scoring and floors
  analyzer.py                  Orchestrates parsing + detection + scoring
  service.py                   Shared CLI/Web/batch analysis services
  report.py                    HTML/Markdown report rendering
  evaluate.py                  Golden sample evaluation command
  cli.py                       CLI argument parsing
  web.py                       FastAPI Web UI
  launcher.py                  Windows launcher (start/stop/status)
  templates/                   Jinja2 report and Web UI templates
samples/                    Local .eml samples for manual testing
samples/golden/             Safe, synthetic golden regression fixtures
tests/                      Pytest test suite
tests/golden/expected.json  Golden sample regression expectations
docs/                       Extended security model and maintenance notes
reports/                    Generated reports (not committed)
requirements.txt            Runtime/test dependencies
pyproject.toml              Packaging metadata
LICENSE                     MIT License
```

## Maintenance Guide

- Add a new detection rule inside its focused module (e.g. URL rules in `urls.py`/`scoring.py`, HTML rules in `html_signals.py`), returning `Finding` objects from `rules.py` rather than mutating score state directly.
- Add or update unit tests alongside the rule change; add a golden sample under `samples/golden/` only for behavior worth protecting long-term.
- Update `tests/golden/expected.json` **only after** verifying the new/changed behavior is correct and intentional — never adjust expected values just to make a test pass.
- Run the full test suite (`pytest -q`) and the evaluation command before committing.
- Review a generated HTML/Markdown report for any change that affects report content or rendering.
- Keep commits focused: detection logic, scoring, and reporting are separate modules for a reason.

See `docs/MAINTENANCE.md` for a more detailed walkthrough.

## Troubleshooting

- **`python` not found / wrong Python used** — always invoke the project's virtual environment interpreter directly: `.\.venv\Scripts\python.exe`.
- **Port 8000 already in use** — run `.\.venv\Scripts\python.exe -m phishing_triage.launcher --status`, then `--stop` if a launcher-managed instance is running, or stop whatever else is bound to port 8000.
- **`reports/` (or `uploads/`, `runtime/`, `logs/`) directory missing** — CLI, Web UI, and evaluation commands create these directories automatically; they are intentionally excluded from version control.
- **Tests fail after a rule change** — check whether rule IDs or score ranges changed intentionally; update `tests/golden/expected.json` only after confirming the new behavior is correct.
- **Missing dependencies** — re-run `pip install -r requirements.txt` inside the virtual environment.
- **Graphify output (`graphify-out/`)** — this is local knowledge-graph tooling output used for AI-assisted development; it is not required to install, run, or test the analyzer.

## Final Validation Checklist

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m phishing_triage.evaluate --samples samples\golden --expected tests\golden\expected.json --output reports\evaluation.md
.\.venv\Scripts\python.exe -m phishing_triage.evaluate --samples samples\golden --expected tests\golden\expected.json --output reports\evaluation.json --format json
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\final-check.html
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\final-check.md
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\final-check-unmasked.html --no-mask-pii
```

## Future Improvements

- Add JSON output for SIEM ingestion from `analyze_email.py` itself (the `evaluate` command already supports JSON)
- Add optional reputation API integrations behind an explicit opt-in flag
- Add mailbox-scale batch ingestion
- Improve public suffix parsing with `tldextract`
- Add GitHub Actions CI once the project is hosted on GitHub

## Author

Author: Abdullah Asiri
Instagram: [@0nl](https://instagram.com/0nl)
GitHub: [nn8t](https://github.com/nn8t)

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026 Abdullah Asiri.

## Disclaimer

This project is for defensive security analysis, education, and portfolio demonstration. It does not replace a secure email gateway, sandbox, EDR, SIEM, or professional incident response process. Validate high-impact findings with trusted telemetry and organizational procedures.
