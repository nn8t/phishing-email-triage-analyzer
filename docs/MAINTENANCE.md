# Maintenance Guide

Practical steps for extending the Phishing Email Triage Analyzer safely. This is a more detailed companion to the "Maintenance Guide" section in the root `README.md`.

## Adding a new detection rule

1. Pick the module that owns the relevant signal (`urls.py`, `attachments.py`, `html_signals.py`, `brand_impersonation.py`, `content_signals.py`, `provider_headers.py`, `auth_trust.py`). Detection modules stay detection-focused; `scoring.py` stays scoring-focused.
2. Return a `Finding` (via `make_finding` in `rules.py`) from the module's `evaluate_*_findings` function instead of mutating a score value directly. Give it a stable, descriptive `rule_id` — this ID is what tests and `tests/golden/expected.json` key off of.
3. Only add `optional_score_floor` when a finding is strong enough that the message should never score below that floor regardless of other evidence.
4. Add unit tests for the new rule in the relevant `tests/test_*.py` file, following the existing pattern of building a minimal synthetic `.eml` string and asserting on `analysis.risk.findings`/`rule_ids`.
5. Run `pytest -q` and confirm no existing test's expectations shifted unintentionally.

## Adding a golden sample

1. Create a new safe, synthetic `.eml` fixture under `samples/golden/`. Use reserved domains (`example.com`, `example.net`, `example.org`, `attacker.test`, `phishing.test`, `invalid.test`) and harmless attachment payloads (never real malware).
2. Run the sample through the analyzer locally and inspect the actual score, risk level, and rule IDs it produces — do not guess expected values.
3. Add a matching entry to `tests/golden/expected.json` with a `score_min`/`score_max` range (prefer a range over an exact score), `expected_risk_levels`, `required_rule_ids`, and `forbidden_rule_ids` based on that real output.
4. Add the new filename to the parametrized cases already covered by `tests/test_phase14_golden_samples.py` (it discovers samples automatically, but confirm the sync-check test passes).
5. Run `pytest -q` and the evaluation command to confirm the new sample passes.

## Updating `tests/golden/expected.json` safely

- Never widen a range or change a required/forbidden rule ID just to make a failing test pass without first understanding *why* the behavior changed.
- If a scoring or detection change is intentional, verify the new behavior by rerunning the analyzer against the affected sample(s), then update the expected metadata to match the verified, intentional result.
- If a change causes an *unintentional* regression, fix the rule/scoring code instead of relaxing the expectation.

## Validation checklist before committing

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m phishing_triage.evaluate --samples samples\golden --expected tests\golden\expected.json --output reports\evaluation.md
.\.venv\Scripts\python.exe analyze_email.py samples\sample.eml --output reports\final-check.html
```

Review the generated report output for any change that touches report content or rendering, then commit cleanly (avoid committing anything under `reports/`, `uploads/`, `runtime/`, or `logs/` — these are intentionally gitignored).
