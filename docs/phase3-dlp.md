# Phase 3 DLP controls

The shared content scanner adds recognizable provider-token and Bearer credential formats to the existing private-key/GitHub/AWS/credential-URL rules. It scans up to two layers of base64/base64url and percent encoding. Work is bounded by field size, decoded bytes and segment count; exceeding the budget rejects the field. Scanner errors contain rule IDs only, without matched text.

Project writers cannot disable scanning. Trusted operators may additionally block plausible US SSN patterns and Luhn-valid 13–19 digit payment-card candidates for a specific tenant/project:

```sh
.venv/bin/python -m platform_core.dlp_policy \
  --db /absolute/private/hub.sqlite --tenant tenant --project project \
  --personal-data block --expected-revision 0
```

The database must already be a private owned file in a private directory. Use the current revision for later updates. Setting `--personal-data off` disables only the optional personal-data rules; secret checks remain mandatory. Configuration changes and metadata audits commit atomically.

Current project policy applies to new context/artifact/handoff/application/task/action publications, model inputs and outputs, and persisted task/action results. Checks occur with current authorization and publication transactions; model output is checked again at completion. A rejected action result may follow an external effect, so its status remains unknown rather than being retried. Policy does not retroactively delete or redact existing records and does not prevent authorized reading of historical content.

Personal-data rules are conservative pattern checks, not proof that a number identifies a person or card. False positives are possible; invalid obvious SSN placeholders and invalid Luhn candidates are excluded. Shorter encoded candidates are scanned when personal-data blocking is enabled. Names, addresses, arbitrary identifiers, Unicode confusables, arbitrary encryption, compressed archives, images/OCR and obfuscation beyond the stated bounds are not classified. No automatic redaction or quarantine workflow is provided.

Tests cover encoded credentials, provider patterns, project/tenant isolation, valid/invalid card and SSN candidates, CAS configuration, audit rollback, atomic publication rejection and policy changes during model generation. P3.11 remains partial pending a reviewed data-classification corpus, broader formats and production acceptance.
