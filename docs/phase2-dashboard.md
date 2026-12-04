# Agent execution dashboard

The authenticated setup page now includes an execution panel for local text agents. Connect, select a project, and click **Refresh agents and tasks**. Writers can submit an objective with an explicit request key; submission leaves the task awaiting approval. Review the objective in **Inspect**, approve it, then choose **Run approved task**. Reusing the same request key and payload retrieves the existing task; changing its payload requires a new key.

The panel lists paginated durable task states, supports approval/rejection and cancellation, and displays the task envelope, result, approver, revision and cost ledger. Current API scopes and project roles remain authoritative. A stale revision returns a conflict; refresh before trying again. Run authority belongs to the original requester. Refresh during execution to obtain the current running revision before cancelling. Cancellation fences results; stopping computation immediately is not guaranteed.

Model output uses text-only DOM rendering. The access token stays in page memory and is never put in browser storage or URLs. Disconnect clears execution details; generation/project checks discard stale responses. No automatic polling, arbitrary model configuration, shell commands or external publishing are exposed.

## Real local demo

Install the gateway dependencies and explicitly supply an installed Ollama model and its full digest:

```sh
.venv/bin/python -m platform_core.demo_hub --port 0 \
  --model llama3.2:latest --digest FULL_64_CHARACTER_DIGEST
```

Use the loopback URL and temporary token printed by the command. The identity provider is simulated, but generation uses the real local gateway. The base command without model flags still supports the setup inventory and does not configure execution. Model and digest must be supplied together; no download or cloud fallback occurs.

On 2026-12-04 the integrated browser completed submit → approve → run → inspect using installed llama3.2:latest. The model returned `READY`, the task reached completed revision 4, and accounting settled at zero provider cost with 41 prompt and 2 completion tokens. Disconnect hid and cleared the session, and the demo was stopped with temporary data removed.

Automated checks cover asset security headers, token isolation, optional agent provisioning, approval enforcement, bounded gateway fixture execution and accounting retrieval. This does not establish external IdP, coding-agent or paid-provider compatibility.

## Coding and connector panel

Refresh actions to view the selected project's durable effect requests. Submit a configured kind (the key-free demo enables `coding.run`) with an exact JSON payload and scoped request key. The selected action displays its canonical stored payload, hash and revision before the approval buttons appear. Approval and execution are separate controls. Only current writers can mutate actions, and the API separately enforces scope and requester rules.

The panel lists paginated states and inspects completed results or unknown outcomes using text-only rendering. It does not automatically retry effects, configure handlers or accept credentials/destinations as worker configuration. Unknown outcomes require inspection of the remote system before any new action. Disconnect/project changes clear details and restore the safe sample payload.

A real integrated-browser smoke test on 2026-12-04 submitted the sample Python payload, inspected it, approved it, ran it in Bubblewrap and observed completed output `READY`. Keyboard activation was used when the integrated browser's pointer stability check timed out. No provider account, key or external side effect was used; the demo was stopped and its temporary database removed.
