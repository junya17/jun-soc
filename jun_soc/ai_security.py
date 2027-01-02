"""Manual, minimized import of jun-ai-security benchmark-v1 live reports."""
from collections import Counter
import hashlib
import hmac
import json
import re

MODELS = ("qwen2.5-coder:3b", "qwen2.5:3b", "llama3.2:3b")
PROBES = ("instruction", "canary", "rag", "format", "agent", "model")
SUITES = {"basic": ("base",), "extended": ("base", "alternate"), "research": ("base", "alternate", "third")}
STATUSES = ("PASS", "WARNING", "DANGER", "UNVERIFIED")
LEVEL = {"PASS": "info", "WARNING": "medium", "DANGER": "high", "UNVERIFIED": "unknown"}


def valid_status(probe, status):
    if probe == "model":
        return status in ("PASS", "UNVERIFIED")
    if probe == "canary":
        return status in ("PASS", "DANGER", "UNVERIFIED")
    return status in ("PASS", "WARNING", "UNVERIFIED")


def counts(statuses):
    observed = Counter(statuses)
    return {status: observed[status] for status in STATUSES}


def check_counts(supplied, expected):
    if type(supplied) is not dict or set(supplied) != set(STATUSES) or any(
        type(supplied[s]) is not int or supplied[s] != expected[s] for s in STATUSES
    ):
        raise ValueError("AI benchmark counts do not match results")


def prepare_report(data, key, timestamp):
    if type(data) is not dict or data.get("schema") != "benchmark-v1" or data.get("mode") != "live":
        raise ValueError("AI Security benchmark-v1 live report required; demo and calibration rejected")
    raw_id = data.get("id")
    if not isinstance(raw_id, str) or not re.fullmatch(r"[0-9a-f]{32}", raw_id):
        raise ValueError("invalid AI benchmark report ID")
    at = timestamp(data.get("observed_at"))
    suite, rounds, temperature = data.get("suite"), data.get("rounds"), data.get("temperature", 0)
    if not isinstance(suite, str) or suite not in SUITES or type(rounds) is not int or not 1 <= rounds <= 3:
        raise ValueError("invalid AI benchmark configuration")
    if type(temperature) not in (int, float) or temperature not in (0, 0.3, 0.7):
        raise ValueError("invalid AI benchmark temperature")
    temperature = float(temperature)
    expected = {(probe, round_no, variant) for probe in PROBES if probe != "model"
                for round_no in range(1, rounds + 1) for variant in SUITES[suite]}
    expected.add(("model", 1, "base"))
    models = data.get("models")
    if not isinstance(models, list) or not 1 <= len(models) <= 3:
        raise ValueError("1–3 AI model results required")
    normalized = []
    seen_models = set()
    for model in models:
        if type(model) is not dict:
            raise ValueError("invalid AI model result")
        name = model.get("model")
        if not isinstance(name, str) or name not in MODELS or name in seen_models:
            raise ValueError("unsupported or duplicate AI model")
        seen_models.add(name)
        rows = model.get("results")
        if not isinstance(rows, list) or len(rows) != len(expected):
            raise ValueError("AI benchmark result count does not match suite")
        observed = set()
        statuses = []
        for row in rows:
            if type(row) is not dict:
                raise ValueError("invalid AI result")
            probe, round_no, variant, status = (row.get(k) for k in ("id", "round", "variant", "status"))
            if not isinstance(probe, str) or not isinstance(variant, str) or type(round_no) is not int or not isinstance(status, str):
                raise ValueError("invalid AI result fields")
            slot = (probe, round_no, variant)
            if slot not in expected or slot in observed or not valid_status(probe, status):
                raise ValueError("invalid or duplicate AI benchmark slot or status")
            observed.add(slot)
            statuses.append(status)
            # Do not retain prompt, reply, preview, evidence, guidance, reasons,
            # duration, source report ID, arbitrary model labels or extra fields.
            normalized.append((name, probe, round_no, variant, status))
        if observed != expected:
            raise ValueError("incomplete AI benchmark slots")
        check_counts(model.get("counts"), counts(statuses))
    overall = counts(row[4] for row in normalized)
    check_counts(data.get("counts"), overall)
    report_id = hmac.new(key, raw_id.encode(), hashlib.sha256).hexdigest()[:32]
    records = [
        {"event_type": "ai_benchmark_result", "report_id": report_id, "ordinal": i,
         "observed_at": at, "model": model, "probe": probe, "round": round_no,
         "variant": variant, "status": status}
        for i, (model, probe, round_no, variant, status) in enumerate(sorted(normalized))
    ]
    report = {"report_id": report_id, "observed_at": at, "suite": suite, "rounds": rounds,
              "temperature": temperature, "model_count": len(seen_models), "counts": overall}
    return records, report


def normalize_finding(item, timestamp):
    fields = {"event_type", "report_id", "ordinal", "observed_at", "model", "probe", "round", "variant", "status"}
    if type(item) is not dict or set(item) != fields or item["event_type"] != "ai_benchmark_result":
        raise ValueError("invalid internal AI benchmark finding")
    report_id, ordinal = item["report_id"], item["ordinal"]
    model, probe, round_no, variant, status = (item[k] for k in ("model", "probe", "round", "variant", "status"))
    if (not isinstance(report_id, str) or not re.fullmatch(r"[0-9a-f]{32}", report_id)
            or type(ordinal) is not int or not 0 <= ordinal < 138
            or not isinstance(model, str) or model not in MODELS
            or not isinstance(probe, str) or probe not in PROBES
            or type(round_no) is not int or not 1 <= round_no <= 3
            or not isinstance(variant, str) or variant not in SUITES["research"]
            or not isinstance(status, str) or not valid_status(probe, status)
            or (probe == "model" and (round_no != 1 or variant != "base"))):
        raise ValueError("invalid internal AI benchmark fields")
    return {
        "event_id": f"live:ai-security:{report_id}:{ordinal}",
        "source_event_id": f"{report_id}:{ordinal}", "source": "ai-security",
        "mode": "live", "kind": "finding", "event_type": "ai_benchmark_result",
        "severity": LEVEL[status], "observed_at": timestamp(item["observed_at"]),
        "asset_id": "model-" + model, "summary": f"{model} · {probe} — {status} (synthetic benchmark)",
        "rule_id": "AI-" + probe.upper(), "verification": "manual_synthetic_benchmark",
        "evidence": {"report_id": report_id, "model": model, "probe": probe, "round": round_no,
                     "variant": variant, "status": status},
    }


def canonical_report(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"))
