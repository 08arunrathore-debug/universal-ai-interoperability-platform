"""Sanitized diagnostics for the Guardian's bounded review stages."""
import json
import urllib.error

MESSAGES = {
    "MODEL_UNAVAILABLE": "Pinned local model is unavailable or failed identity verification.",
    "MODEL_TIMEOUT": "Local review exceeded its request timeout.",
    "MODEL_HTTP": "Local model HTTP request failed.",
    "MODEL_RESPONSE": "Local model returned an invalid response envelope.",
    "MODEL_TRUNCATED": "Local model reached its generation limit before completing the review.",
    "MODEL_INCOMPLETE": "Local model did not confirm a complete response.",
    "REVIEW_JSON": "Model output was not valid JSON.",
    "REVIEW_SCHEMA": "Model output did not satisfy the required review schema.",
    "REVIEW_EVIDENCE": "A model finding lacked exact changed-patch evidence.",
    "CONTEXT_SECRET": "Review context contains a recognized credential pattern.",
    "PATCH_SCOPE": "PR contains an unsupported, oversized or missing patch.",
    "PATCH_BUDGET": "Unified diff cannot be completely partitioned within the review budget.",
    "PATCH_INCOMPLETE": "PR patch line counts do not match GitHub's change inventory.",
    "SOURCE_UNAVAILABLE": "Required bounded source snapshot is unavailable.",
    "LINTER_UNAVAILABLE": "Pinned Ruff analysis failed, was unavailable or returned invalid diagnostics.",
    "METRICS_UNAVAILABLE": "Bandit or Radon analysis failed or returned incomplete diagnostics.",
    "STATIC_ANALYSIS": "Deterministic source or syntax analysis could not finish.",
    "MODEL_SETUP": "Local model setup failed before inference.",
    "INTERNAL_REVIEW": "Unexpected review-stage error; inspect Guardian configuration.",
}


class ReviewDiagnostic(RuntimeError):
    """Only trusted codes are public; never include exception text or model output."""
    def __init__(self, code, path=None):
        if code not in MESSAGES:
            raise ValueError("unknown diagnostic code")
        self.code = code
        self.path = path
        super().__init__(MESSAGES[code])

    def message(self):
        return "["+self.code+"] "+MESSAGES[self.code]+(
            " File: "+self.path if self.path else "")


def request_diagnostic(exc, path=None):
    if isinstance(exc, TimeoutError) or (
            isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError)):
        return ReviewDiagnostic("MODEL_TIMEOUT",path)
    if isinstance(exc,(urllib.error.URLError,OSError)):
        return ReviewDiagnostic("MODEL_HTTP",path)
    if isinstance(exc,(json.JSONDecodeError,ValueError,TypeError,KeyError)):
        return ReviewDiagnostic("MODEL_RESPONSE",path)
    return ReviewDiagnostic("INTERNAL_REVIEW",path)


REVIEW_SCHEMA = {
    "type":"object",
    "additionalProperties":False,
    "required":["checks","findings"],
    "properties":{
        "checks":{"type":"object","additionalProperties":False,
                  "required":["business_logic","correctness","security","performance",
                              "maintainability","tests","architecture"],
                  "properties":{name:{"type":"string","enum":["pass","concern","uncertain"]}
                                for name in ("business_logic","correctness","security","performance",
                                             "maintainability","tests","architecture")}},
        "findings":{"type":"array","maxItems":12,"items":{
            "type":"object","additionalProperties":False,
            "required":["severity","evidence","explanation","suggestion"],
            "properties":{
                "severity":{"type":"string","enum":["critical","high","medium","low"]},
                **{name:{"type":"string","minLength":1,"maxLength":600}
                   for name in ("evidence","explanation","suggestion")}
            }
        }}
    }
}
