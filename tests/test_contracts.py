import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]


def validator(name):
    schema = json.loads((ROOT / "contracts" / name).read_text())
    Draft202012Validator.check_schema(schema)
    if "date-time" not in FormatChecker.checkers:
        raise RuntimeError("Install requirements-dev.txt to enable date-time validation")
    return Draft202012Validator(schema, format_checker=FormatChecker())


CONTEXT = {
    "context_id": "ctx_1", "tenant_id": "org_1", "project_id": "project_1",
    "source": {"provider": "cursor", "agent_id": "agent_1", "session_id": "session_1", "user_id": "user_1"},
    "type": "decision", "summary": "Use PostgreSQL", "content_ref": "artifact_1",
    "classification": "internal", "trust_level": "agent_generated", "version": 1,
    "previous_version": None, "visibility": "project_members",
    "content_hash": "sha256:" + "a" * 64, "created_at": "2026-11-26T08:00:00Z",
}
TASK = {
    "task_id": "task_1", "trace_id": "trace_1", "parent_task_id": None,
    "tenant_id": "org_1", "project_id": "project_1", "requested_by": "user_1",
    "source_agent": "cursor", "target_agent": "codex", "objective": "Implement a change",
    "context_refs": ["ctx_1"], "allowed_capabilities": ["repository.read"], "status": "queued",
    "hop_count": 1, "idempotency_key": "idem_1", "policy_version": "v1",
    "authorization_ref": "grant_1", "budget": {"max_tokens": 50000, "max_cost_usd": 5, "max_runtime_seconds": 900},
}


class ContractTests(unittest.TestCase):
    def test_valid_examples(self):
        for name, example in [("context-packet.schema.json", CONTEXT), ("task-envelope.schema.json", TASK)]:
            with self.subTest(name=name):
                validator(name).validate(example)

    def test_invalid_contexts(self):
        cases = []
        for field, value in [("tenant_id", " "), ("content_hash", "sha256:bad"), ("content_hash", "sha256:" + "a" * 64 + "\n"), ("created_at", "yesterday"), ("version", 0)]:
            case = copy.deepcopy(CONTEXT)
            case[field] = value
            cases.append(case)
        case = copy.deepcopy(CONTEXT)
        del case["source"]["user_id"]
        cases.append(case)
        for case in cases:
            self.assertFalse(validator("context-packet.schema.json").is_valid(case))

    def test_invalid_tasks(self):
        cases = []
        for field, value in [("status", "unknown"), ("hop_count", -1), ("authorization_ref", ""), ("allowed_capabilities", ["read", "read"])]:
            case = copy.deepcopy(TASK)
            case[field] = value
            cases.append(case)
        case = copy.deepcopy(TASK)
        case["budget"]["max_runtime_seconds"] = 0
        cases.append(case)
        case = copy.deepcopy(TASK)
        case["access_token"] = "secret"
        cases.append(case)
        for case in cases:
            self.assertFalse(validator("task-envelope.schema.json").is_valid(case))


if __name__ == "__main__":
    unittest.main()
