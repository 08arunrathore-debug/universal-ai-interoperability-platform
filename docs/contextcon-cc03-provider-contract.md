# CC.03s: scoped provider contract preflight and schema pins

The live January 2 Meko MCP smoke authenticated successfully and listed 49
tools. Its advertised `knowledgebase_search` required a stored
`conversation_id` and a datapack ID. Our earlier candidate read adapter sent
only datapack ID, query and limit, so that contract could not pass its
required-field gate. The optional trusted `MekoConfig.conversation_id` now
allows that field to be sent explicitly. Operators must provision an existing
conversation scoped to the approved isolated datapack and the relevant
authorized client; no conversation is created automatically and the candidate
does not establish remote conversation ownership. A provider requiring this
field still denies search if the operator has not configured it.

## Read-only preflight

From the repository root, with an already installed trusted loopback MCP
endpoint and temporary server-side token in an environment variable, run:

```sh
python -m scripts.contextcon_meko_contract --endpoint http://127.0.0.1:7777/mcp --mode read --approve-local-probe
python -m scripts.contextcon_meko_contract --endpoint http://127.0.0.1:7777/mcp --mode write --approve-local-probe
```

The token is read from `CONTEXTCON_MEKO_TOKEN`, never a command argument.
The probe performs only initialization and tool listing, no `tools/call`.
The existing literal loopback, no proxy, no redirects, bounded timeout and
response budget remain. It returns fixed expected tool names, compatibility
flags and SHA-256 fingerprints of the input/output schemas (including schema
metadata); it does not print provider-supplied text, arbitrary tool names,
credentials, datapack data or payload. Missing tools, unsupported required or
missing sent fields, duplicate or paginated listings, and oversized schemas
fail closed. Exit 0 means structural compatibility only; 1 unavailable;
2 incompatible.

An operator may provision an explicit `MekoContractPin` after independently
reviewing provider semantics, scope isolation, receipt behavior and deployment.
The pin uses trusted endpoint, datapack, existing conversation ID, mode and
the sorted (expected tool name, digest) pairs. Supply it as
`MekoConfig.contract_pin` for the read adapter (including PostgreSQL) or the
optional `contract_pin` constructor argument of the existing local write
gateway. A pin is not generated from a runtime response automatically; each
new MCP session must present the same exact compatible schemas before any
tool call. A changed schema requires renewed independent review. Existing
offline candidate configurations without pins retain their prior behavior;
real installed-provider activation requires explicit pins and separate
semantic acceptance. The current write gateway still requires
`contract_approved=True` and the existing native review checks.

This does not prove that the installed service returns the candidate result
or receipt shapes, has no hidden side effects, performs correct deduplication,
honors isolation, or satisfies real provider receipt and deletion evidence.
The reported `semantic_receipts_verified` and `live_acceptance_verified` are
always false. The earlier cloud smoke did not create an isolated datapack;
the temporary token was revoked. No new real provider calls, paid API,
production grants, credential storage or cloud endpoint relaxation were made
for this increment. Distributed fencing, native PostgreSQL dispatch wiring and
real two-agent acceptance remain gates.
