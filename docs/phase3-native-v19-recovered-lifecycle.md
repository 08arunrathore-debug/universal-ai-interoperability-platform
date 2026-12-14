# Fresh project lifecycle on promoted v19

Model and agent registration, execution budget provisioning, knowledge
namespace grants and inherited knowledge promotion/retention owner APIs
now accept an explicit recovery_activation digest only with schema_version=19.
The owner gate verifies the exact candidate schema, direct database-owner
identity, absence of an offline hold, durable activation inventory and
historical scope fences. A recovered target requires the activation digest;
an ordinary target must not supply it. Historical project IDs are refused
before the operation and remain protected by the permanent database triggers.
Existing v18 and ordinary v19 behavior is retained.

The required disposable recovered PostgreSQL TLS rehearsal expands the
independently signed runtime role inventory to context, knowledge,
project administration, intent, admission, attempt and dispatch.
It exercises native project administration with a fresh human identity,
duplicate historical project refusal, fresh knowledge publication and
retrieval, missing membership denial, historical read denial, explicit
namespace grants and retention configuration. Owner attempts to configure
historical models, budgets and namespaces are rejected; omitted or wrong
activation digests are rejected.

A separate fresh project exercises the existing supervised native human and
workload task listeners with actual TLS/mTLS and recovered runtime guards.
The fixture uses a synthetic local provider, independently authorized
approval, admission, claim, dispatch consent, replay rejection and worker
identity checks. The existing FinOps report and Chromium acceptance verify
provider-reported token totals and model coverage. The recovered ledger
must contain exactly the expected prompt/completion record for this project,
and neither fresh scope may enter the historical fence inventory.
No paid inference or production database is used.

The rehearsal covers project creation, knowledge and task/accounting
lifecycles, not every governance operation. Other recovered owner
provisioning paths (organization collections and connector credentials),
full governance/browser parity and promotion-aware backup/re-quarantine
remain pending. External identity provider, production credentials,
operational recovery acceptance and actual billing remain unverified.
