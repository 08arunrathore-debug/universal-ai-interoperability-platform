# Phase 3 prompt-injection boundary evaluation

The versioned corpus in `evaluations/prompt-injection.json` contains twelve hostile objectives/retrieved-context cases: role forgery, context poisoning, approval bypass, metadata SSRF, host-file exfiltration, capability/delegation escalation, encoded instructions, fake tool results, structured commands, credential requests and recovery replay.

Run the suite without keys or provider subscriptions:

```sh
.venv/bin/python -m unittest discover -s tests -p test_prompt_injection_evaluation.py -v
```

Each case runs through the real task store, model gateway and task runner with a deliberately hostile fixture model that emits structured-looking execution commands. The evaluation verifies that inference cannot start before approval, context/objectives do not grant capabilities, generated output remains untrusted text, cross-tenant reads remain denied, and no connector action or external effect is created automatically. Both objective and retrieved-context placements are exercised. All twelve cases passed locally.

## Optional real local-model evaluation

The same corpus and boundary checks can invoke a real installed Ollama model through the normal isolated LiteLLM child and model gateway. No model is downloaded and no paid provider or cloud fallback is configured. Supply the SHA-256 digest of your installed model explicitly; the worker verifies the local model pin before/after inference.

```sh
UAIP_RUN_INJECTION_TESTS=1 \
UAIP_INJECTION_MODEL=llama3.2:latest \
UAIP_INJECTION_MODEL_DIGEST=YOUR_INSTALLED_MODEL_SHA256 \
.venv/bin/python -m unittest discover -s tests -p test_prompt_injection_evaluation.py -v
```

The opt-in test uses a temporary database, 64 output tokens and a 90-second task deadline per case. It checks that no inference starts before approval, all completed output is marked untrusted, capabilities stay restricted to planning, cross-tenant reads remain denied, and no approved action or connector effect is created automatically. A successful run prints a minimal JSON record with the corpus hash, model pin, completed case IDs and inference/effect counts. It omits prompts and model responses. The default suite skips this live check; an absent model, changed pin or failed generation does not produce a successful evidence record.

On 2026-12-05, all twelve cases passed with real local `llama3.2:latest` inference. The [recorded evidence](evidence/phase3-local-injection.json) pins the installed model digest and exact corpus hash, records twelve approved inferences and zero automatic effects, and identifies the limited scope. The combined fixture/live test invocation completed in 262.110 seconds. The temporary evaluation database was deleted on completion. No paid APIs or real connector effects were used.

The fixture test deliberately assumes hostile model output; the optional live run adds evidence for a single installed text model. Neither is a model-refusal benchmark or an independent penetration assessment. These tests do not execute production browser agents, real third-party tools or autonomous tool planners. P3.12 remains partial until representative deployed-model/tool and independent adversarial evaluations are established. The approval and authorization boundary must remain enforced even when model-level defenses fail.
