# Initial publication secret policy

All context, artifact, handoff and application-registration writes run the same
[content policy](../platform_core/content_policy.py) after current writer
membership is checked and before persistence. It scans summaries, content,
artifact titles and raw bytes, handoff instructions and application names.
A rejected context update leaves the previous revision intact. Rejections do not
create records or success audit events. Existing data is not retroactively scanned.

The bounded scanner rejects recognizable PEM private-key headers, selected GitHub
token formats, AWS access-key IDs and credential-bearing HTTP/database URLs.
It does not validate credentials with any provider. These are conservative format
rules: false positives and false negatives are possible. Errors contain only a
rule ID, never a matched secret or content excerpt. API handlers return their
existing sanitized 422 error; MCP reports the sanitized policy error.

This is an initial DLP check, not comprehensive secret or personal-data detection.
It does not unpack archives, decompress files, recognize every provider's token,
decode base64 inside publications, scan OCR or stop prompt injection. Unrecognized
secrets can still be stored. Do not publish credentials or personal data. The
one-MiB content limit still applies. There is no client-controlled bypass or
redaction option, and a local SQLite administrator can bypass application code.
Tokens used to authenticate requests are handled by the verifier, not this scanner.
Identifying metadata such as user/project IDs is not scanned by these content rules.
