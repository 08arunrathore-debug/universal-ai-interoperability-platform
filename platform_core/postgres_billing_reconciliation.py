"""Trusted operator-only v19 invoice comparison; never a settlement or provider API."""
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import re

from .context_store import AccessDenied, IntegrityError, Principal, _identifier
from .model_gateway import LocalModelTarget
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_knowledge_authorization import _subject
from .postgres_token_accounting_candidate import usage_record

_MAX_ROWS = 1000
_MAX_BYTES = 1024 * 1024
_CURRENCIES = ("USD", "EUR", "GBP", "INR")
_HEX = re.compile(r"[a-f0-9]{64}")


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _digest(value):
    if not isinstance(value,str) or not _HEX.fullmatch(value):
        raise ValueError("exact SHA-256 digest required")
    return value


def _unique_pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate billing evidence field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("nonfinite billing evidence")


def _fields(obj, fields):
    if type(obj) is not dict or set(obj) != set(fields.split()):
        raise ValueError("unexpected billing evidence fields")
    return obj


def _integer(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid bounded billing integer")
    return value


def _utc(value):
    if not isinstance(value,str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)",value):
        raise ValueError("explicit UTC timestamp required")
    return datetime.fromisoformat(value.replace("Z","+00:00"))


def _document(raw, expected):
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_BYTES:
        raise ValueError("bounded raw billing evidence required")
    if not hmac.compare_digest(_sha(raw),_digest(expected)):
        raise IntegrityError("billing evidence digest mismatch")
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant)
    except (UnicodeError,ValueError,RecursionError):
        raise ValueError("invalid billing evidence document") from None


def _header(obj,fields,tenant,project):
    _fields(obj,fields)
    if type(obj["version"]) is not int or obj["version"] != 1:
        raise ValueError("unsupported billing evidence version")
    if (obj["tenant_id"],obj["project_id"]) != (tenant,project):
        raise ValueError("billing evidence scope mismatch")
    for field in ("source_id","provider","account"):
        _identifier(obj[field],field)
    if obj["currency"] not in _CURRENCIES:
        raise ValueError("unsupported explicit billing currency")
    start,end = _utc(obj["period_start"]),_utc(obj["period_end"])
    if not timedelta(0) < end-start <= timedelta(days=366):
        raise ValueError("bounded half-open billing period required")
    return start,end


def _items(value):
    if type(value) is not list or len(value)>_MAX_ROWS:
        raise ValueError("bounded evidence items required")
    return value


def _evidence(tariff_raw,invoice_raw,tariff_digest,invoice_digest,tenant,project):
    tariff = _document(tariff_raw,tariff_digest)
    invoice = _document(invoice_raw,invoice_digest)
    common = "version tenant_id project_id source_id provider account currency period_start period_end"
    period = _header(tariff,common+" rates",tenant,project)
    if _header(invoice,common+" lines",tenant,project)!=period:
        raise ValueError("billing evidence period mismatch")
    if any(tariff[k]!=invoice[k] for k in ("provider","account","currency")):
        raise ValueError("billing evidence provider/account/currency mismatch")
    if tariff_digest==invoice_digest or tariff["source_id"]==invoice["source_id"]:
        raise ValueError("distinct tariff and invoice evidence required")
    rates = {}
    for rate in _items(tariff["rates"]):
        _fields(rate,"model model_digest prompt_micro_per_million completion_micro_per_million")
        model = LocalModelTarget(rate["model"],rate["model_digest"],4096)
        key = model.model,model.digest
        if key in rates:
            raise ValueError("duplicate tariff model")
        rates[key] = (_integer(rate["prompt_micro_per_million"],10**12),
                      _integer(rate["completion_micro_per_million"],10**12))
    lines = {}
    ids = set()
    for line in _items(invoice["lines"]):
        _fields(line,"line_id usage_binding prompt_tokens completion_tokens amount_micro")
        ident = _identifier(line["line_id"],"invoice line")
        binding = _digest(line["usage_binding"])
        if ident in ids or binding in lines:
            raise ValueError("duplicate invoice line or usage binding")
        ids.add(ident)
        lines[binding] = (ident,_integer(line["prompt_tokens"],10**9),
            _integer(line["completion_tokens"],4096),_integer(line["amount_micro"],2*10**15))
    return tariff,invoice,period,rates,lines


def _price(prompt,completion,rate):
    """One rounding operation per execution, half-up to a currency microunit."""
    return (prompt*rate[0]+completion*rate[1]+500000)//1000000


def _compare(rows,rates,lines,tenant,project,period):
    if len(rows)>_MAX_ROWS:
        raise IntegrityError("billing period exceeds reconciliation row limit")
    measured = unknown = unmeasured = 0
    priced_total = matched_total = 0
    seen_tasks,seen_bindings = set(),set()
    results = []
    for (task,claim,attempt,status,reported,outcome,recorded,reserved,binding,dispatch,
            model,model_digest,prompt,completion,source) in rows:
        _identifier(task,"task_id")
        if task in seen_tasks or not period[0]<=_utc(recorded)<period[1]:
            raise IntegrityError("invalid billing outcome inventory")
        seen_tasks.add(task)
        if status=="unknown":
            if reported is not None or binding is not None:
                raise IntegrityError("invalid unknown billing outcome")
            unknown += 1
            continue
        if (status!="completed" or type(reserved) is not int or not 1<=reserved<=4096
                or type(reported) is not int or not 0<=reported<=reserved or attempt is None):
            raise IntegrityError("invalid completed billing outcome")
        if binding is None:
            unmeasured += 1
            continue
        if source!="local_provider_report" or completion!=reported:
            raise IntegrityError("invalid billing usage source or completion")
        try:
            record = usage_record(tenant_id=tenant,project_id=project,task_id=task,
                claim_id=claim,attempt_id=attempt,outcome_binding=outcome,dispatch_binding=dispatch,
                target=LocalModelTarget(model,model_digest,4096),prompt_tokens=prompt,
                completion_tokens=completion,reserved_tokens=reserved)
        except (TypeError,ValueError):
            raise IntegrityError("invalid billing usage record") from None
        if record["usage_binding"]!=binding or binding in seen_bindings:
            raise IntegrityError("billing usage binding mismatch")
        seen_bindings.add(binding)
        measured += 1
        rate, line = rates.get((model,model_digest)),lines.get(binding)
        expected = _price(prompt,completion,rate) if rate is not None else None
        actual = line[3] if line is not None else None
        if expected is not None:
            priced_total += expected
        if rate is None:
            state = "missing_tariff"
        elif line is None:
            state = "missing_invoice_line"
        elif (prompt,completion)!=line[1:3]:
            state = "token_mismatch"
        elif expected!=actual:
            state = "amount_mismatch"
        else:
            state = "matched"
            matched_total += actual
        results.append({"usage_binding":binding,"model":model,"model_digest":model_digest,
            "prompt_tokens":prompt,"completion_tokens":completion,"status":state,
            "invoice_line_id":line[0] if line is not None else None,
            "calculated_micro":str(expected) if expected is not None else None,
            "invoice_micro":str(actual) if actual is not None else None})
    unmatched = sorted(set(lines)-seen_bindings)
    matched = sum(r["status"]=="matched" for r in results)
    # A complete match covers only observed terminal records in this period,
    # not provider activity that never produced an execution outcome.
    status = ("no_terminal_records" if not rows and not lines else
        "matched_observed_records" if measured and matched==measured and not
        (unknown or unmeasured or unmatched) else "incomplete_or_disputed")
    return {"comparison_status":status,"measured_completed":measured,
        "unmeasured_completed":unmeasured,"unknown_outcomes":unknown,
        "matched_records":matched,"unmatched_invoice_lines":len(unmatched),
        "unmatched_invoice_line_ids":[lines[b][0] for b in unmatched],
        "calculated_priced_micro":str(priced_total),
        "invoice_evidence_micro":str(sum(line[3] for line in lines.values())),
        "matched_micro":str(matched_total),"records":results}


class PostgresBillingReconciliation:
    """Read-only operator comparison of supplied evidence; not an authenticated invoice importer.

    The caller must authenticate the independent reviewer out of band and obtain
    evidence digests from that reviewer. The service verifies current project
    authorization for both identities, not their physical presence or signatures.
    """
    def __init__(self,database):
        self._tx=PostgresContextStore(database)._transaction

    def compare(self,actor,project,*,reviewer,tariff_bytes,invoice_bytes,
                tariff_digest,invoice_digest,consent):
        if (type(actor) is not Principal or type(reviewer) is not Principal
                or actor.tenant_id!=reviewer.tenant_id or actor.user_id==reviewer.user_id
                or consent is not True):
            raise AccessDenied("independent trusted billing review required")
        _identifier(project,"project")
        tenant=actor.tenant_id
        tariff,invoice,period,rates,lines=_evidence(tariff_bytes,invoice_bytes,
            tariff_digest,invoice_digest,tenant,project)
        with self._tx(read_only=True) as conn:
            return _compare_connection(conn,actor,project,reviewer,
                (tariff,invoice,period,rates,lines),tariff_digest,invoice_digest)


def _compare_connection(conn,actor,project,reviewer,evidence,tariff_digest,invoice_digest):
    tenant=actor.tenant_id
    tariff,invoice,period,rates,lines=evidence
        for principal in (actor,reviewer):
            authorize_project(conn,principal,project,operation="task.read")
            authorize_project(conn,principal,project,operation="audit.read")
            if _subject(conn,tenant,project,principal.user_id)[1]!="human":
                raise AccessDenied("human billing review required")
        rows=conn.execute("""SELECT o.task_id,o.claim_id,o.attempt_id,o.status,
                o.reported_tokens,o.outcome_binding,o.recorded_at,a.tokens,
                u.usage_binding,u.dispatch_binding,u.model,u.model_digest,
                u.prompt_tokens,u.completion_tokens,u.source
            FROM uai_persistence.execution_outcomes o
            LEFT JOIN uai_persistence.execution_admissions a USING(tenant_id,project_id,task_id)
            LEFT JOIN uai_persistence.execution_token_usage u USING(tenant_id,project_id,task_id)
            WHERE o.tenant_id=%s AND o.project_id=%s
                AND o.recorded_at::timestamptz >= %s AND o.recorded_at::timestamptz < %s
            ORDER BY o.task_id COLLATE "C" LIMIT 1001""",(tenant,project,*period)).fetchall()
        result=_compare(rows,rates,lines,tenant,project,period)
    report=dict(result,tenant_id=tenant,project_id=project,operator=actor.user_id,
        reviewer=reviewer.user_id,currency=tariff["currency"],unit="currency_microunit",
        provider=tariff["provider"],account=tariff["account"],
        period_start=period[0].isoformat(),period_end=period[1].isoformat(),
        tariff_source_id=tariff["source_id"],invoice_source_id=invoice["source_id"],
        tariff_sha256=tariff_digest,invoice_sha256=invoice_digest,
        rounding="half_up_per_execution",billing_status="not_accounted",
        evidence_authentication="caller_attested_digests_only",
        settlement_performed=False)
    # Deterministic comparison fingerprint, not a signature or durable receipt.
    report["comparison_sha256"]=_sha(json.dumps(report,sort_keys=True,
        ensure_ascii=False,separators=(",",":")).encode("utf-8"))
    return report
