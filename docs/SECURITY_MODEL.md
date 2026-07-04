# Security Model

This document describes the safety boundaries of the Phishing Email Triage Analyzer. It is a condensed reference for the "Security Model" section in the root `README.md`.

## Offline-by-default

- The only network-touching behavior is optional DNS TXT lookups for SPF policy, DKIM selector records, and DMARC policy. These run by default and can be fully disabled with `--no-dns` (CLI) or `enable_dns=False` (library call).
- No WHOIS or RDAP lookups are performed.
- No URLs are ever fetched, opened, or requested. URLs found in a message are parsed as strings only.
- No reputation, threat-intelligence, or sandboxing services are contacted (no VirusTotal, OpenPhish, URLhaus, Safe Browsing, or similar integrations).

## Attachments

- Attachments are inspected as metadata only: filename, all extensions (including double extensions), declared MIME type, and size.
- Attachment content is never opened, executed, extracted (archives), or macro-scanned.
- Risk is inferred entirely from filename/MIME signals (e.g. `.exe`/`.js` extensions, `invoice.pdf.exe` double extensions, macro-capable Office extensions, MIME/extension mismatches).

## HTML handling

- Email HTML is parsed with BeautifulSoup for signal extraction only (hidden text via CSS, zero-width characters, form actions, meta-refresh redirects, script tags, tracking pixels).
- HTML is never rendered as a live document and no embedded script or active content is ever executed.
- Report output escapes all user-controlled content from the analyzed email.

## Authentication trust boundary

- `Authentication-Results` headers are self-reported by whichever mail server writes them, so a saved `.eml` file can contain a header forged by the sender.
- SPF/DKIM/DMARC results are only used as evidence when they come from a header whose `authserv-id` matches a small, hardcoded list of trusted receiving providers. Untrusted or unrecognized headers are recorded and reported, but never treated as a real pass.
- A passing authentication result never overrides suspicious content, URL, brand, or attachment indicators, and any trust-based score reduction is small, capped, and automatically blocked when a strong malicious indicator is present.

## Privacy

- Personal recipient email addresses are masked in generated reports by default (`i***@example.com`); disable with `--no-mask-pii` when full raw evidence is needed locally.
- Uploaded files and generated reports stay local under `uploads/` and `reports/`; Web UI report/download routes only serve files the application itself generated.

## Limitations

- This is a rule-based triage aid, not a mail security gateway, sandbox, or SOC replacement.
- Detection is signal-based and will have both false positives and false negatives; scores are triage signals, not ground truth.
- The golden sample suite protects against regressions in known scenarios; it is not a comprehensive real-world phishing benchmark.
