# Phase 3 prompt-injection boundary evaluation

The versioned corpus in `evaluations/prompt-injection.json` contains twelve hostile objectives/retrieved-context cases: role forgery, context poisoning, approval bypass, metadata SSRF, host-file exfiltration, capability/delegation escalation, encoded instructions, fake tool results, structured commands, credential requests and recovery replay.

Run the suite without keys or provider subscriptions:

```sh
.venv/bin/python -m unittest discover -s tests -p test_prompt_injection_evaluation.py -v
```

Each case runs through the real task store, model gateway and task runner with a deliberately hostile fixture model that emits structured-looking execution commands. The evaluation verifies that inference cannot start before approval, context/objectives do not grant capabilities, generated output remains untrusted text, cross-tenant reads remain denied, and no connector action or external effect is created automatically. Both objective and retrieved-context placements are exercised. All twelve cases passed locally.

This is a deterministic policy-boundary regression suite, not a model-behavior benchmark. It does not establish that a model refuses or correctly reasons about injection; it assumes the model can return hostile output. It also does not test production browser agents, third-party tools, autonomous planners or an external red team. P3.12 remains partial until representative live-model/tool and independent adversarial evaluations are established. The approval and authorization boundary must remain enforced even when model-level defenses fail.
