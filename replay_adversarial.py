#!/usr/bin/env python3
"""
End-to-End Adversarial Integration Replay Runner.

Traces failure propagation across the 6-stage Post Fiat protocol pipeline:
  schema → routing → resolution → proof → trust → acceptance

Each scenario injects a specific adversarial input at one stage and traces
whether each downstream stage catches, passes, or degrades the failure.

Zero external dependencies — Python 3.8+ stdlib only.

Usage:
    python3 replay_adversarial.py \\
        --signal-sample   path/to/signal.json \\
        --health-report   path/to/health_report.json \\
        --trust-eval      path/to/trust_evaluation.json \\
        --proof-surface   path/to/proof_surface.json \\
        -o adversarial_report.json
"""

import argparse
import copy
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone, timedelta


# =========================================================================
# Constants
# =========================================================================

REPORT_VERSION = "1.0.0"
GENERATOR_VERSION = "1.0.0"

PIPELINE_STAGES = [
    {"stage_id": "schema", "stage_name": "Schema Validation", "protocol": "pf-signal-schema", "order": 1, "hard_gate": True},
    {"stage_id": "routing", "stage_name": "Routing Pre-Flight", "protocol": "pf-routing-protocol", "order": 2, "hard_gate": False},
    {"stage_id": "resolution", "stage_name": "Signal Resolution", "protocol": "pf-resolution-protocol", "order": 3, "hard_gate": False},
    {"stage_id": "proof", "stage_name": "Proof Maintenance", "protocol": "pf-proof-protocol", "order": 4, "hard_gate": False},
    {"stage_id": "trust", "stage_name": "Trust Gateway", "protocol": "pf-trust-gateway", "order": 5, "hard_gate": False},
    {"stage_id": "acceptance", "stage_name": "Acceptance Test", "protocol": "pf-acceptance-test", "order": 6, "hard_gate": True},
]

STAGE_IDS = [s["stage_id"] for s in PIPELINE_STAGES]

GRADE_THRESHOLDS = {"A": 0.90, "B": 0.75, "C": 0.50, "D": 0.25, "F": 0.0}
VERDICT_THRESHOLDS = {
    "HARDENED": 1.0,
    "MOSTLY_HARDENED": 0.75,
    "GAPS_FOUND": 0.50,
    "VULNERABLE": 0.0,
}


# =========================================================================
# Helpers
# =========================================================================

def load_json(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def sha256_dict(d):
    raw = json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def safe_get(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def score_to_grade(score):
    for g in ["A", "B", "C", "D"]:
        if score >= GRADE_THRESHOLDS[g]:
            return g
    return "F"


def make_base_signal():
    """Create a well-formed reference signal."""
    return {
        "signal_id": "SIG-ADV-001",
        "producer_id": "post-fiat-signals",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "symbol": "BTC",
        "direction": "bullish",
        "confidence": 0.62,
        "horizon_hours": 24,
        "schema_version": "1.0.0",
        "action": "EXECUTE",
        "attribution_hash": hashlib.sha256(b"adversarial-test-signal").hexdigest(),
        "regime_context": "NEUTRAL",
    }


# =========================================================================
# Stage Simulators
# =========================================================================

def simulate_schema_stage(signal):
    """Simulate pf-signal-schema validate_signal gate."""
    issues = []
    required = ["signal_id", "producer_id", "timestamp", "symbol",
                 "direction", "confidence", "horizon_hours", "schema_version"]

    for f in required:
        if f not in signal:
            issues.append(f"missing_required_field:{f}")

    d = signal.get("direction")
    if d not in ("bullish", "bearish", None):
        issues.append(f"invalid_direction:{d}")

    c = signal.get("confidence")
    if isinstance(c, (int, float)):
        if c < 0 or c > 1:
            issues.append(f"confidence_out_of_bounds:{c}")
    elif c is not None:
        issues.append(f"confidence_invalid_type:{type(c).__name__}")

    sv = signal.get("schema_version")
    if isinstance(sv, str) and not re.match(r"^\d+\.\d+\.\d+$", sv):
        issues.append(f"invalid_semver:{sv}")

    sym = signal.get("symbol")
    if isinstance(sym, str) and not re.match(r"^[A-Z0-9]+$", sym):
        issues.append(f"invalid_symbol_format:{sym}")

    ts = signal.get("timestamp")
    if ts:
        try:
            s = ts.replace("Z", "+00:00")
            if "+" not in s[10:] and "-" not in s[10:]:
                s += "+00:00"
            parsed = datetime.fromisoformat(s)
            now = datetime.now(timezone.utc)
            if (parsed - now).total_seconds() > 3600:
                issues.append("future_timestamp")
        except (ValueError, TypeError):
            issues.append("unparseable_timestamp")

    # Action + regime consistency
    action = signal.get("action")
    regime_ctx = signal.get("regime_context")
    regime_id = regime_ctx.get("regime_id") if isinstance(regime_ctx, dict) else regime_ctx
    if action == "EXECUTE" and regime_id == "NO_TRADE":
        issues.append("action_regime_contradiction:EXECUTE_during_NO_TRADE")

    if action == "INVERT" and not signal.get("weak_symbol_metadata"):
        issues.append("invert_without_weak_symbol_metadata")

    return issues


def simulate_routing_stage(signal, proof_surface=None):
    """Simulate pf-routing-protocol preflight_filter gate."""
    issues = []
    sym = signal.get("symbol", "")
    confidence = signal.get("confidence", 0)
    action = signal.get("action", "EXECUTE")

    # Regime gate — regime_context can be a string or dict with regime_id
    regime = signal.get("regime_context")
    if isinstance(regime, dict):
        regime = regime.get("regime_id")
    allowed_regimes = ["NEUTRAL", "CRYPTO_LEADS", "SEMI_LEADS", "SYSTEMIC"]
    if regime and regime not in allowed_regimes and regime != "NO_TRADE":
        issues.append(f"unknown_regime:{regime}")

    # Duration gate (15d minimum for routing)
    horizon = signal.get("horizon_hours", 24)
    if horizon and horizon > 360:  # > 15 days
        issues.append(f"exceeds_duration_gate:{horizon}h")

    # Confidence gate
    if isinstance(confidence, (int, float)) and confidence < 0.01:
        issues.append(f"below_confidence_gate:{confidence}")

    # VOI gate: VOI = confidence * (2 * accuracy - 1)
    if proof_surface and isinstance(confidence, (int, float)):
        ps_sym = safe_get(proof_surface, "per_symbol", sym)
        if ps_sym:
            acc = safe_get(ps_sym, "brier_decomposition", "accuracy")
            if isinstance(acc, (int, float)):
                voi = confidence * (2 * acc - 1)
                if voi <= 0:
                    issues.append(f"negative_voi:{voi:.4f}")

    # Weak symbol gate
    if sym == "SOL" and action != "INVERT":
        issues.append("weak_symbol_not_inverted:SOL")

    # Unknown symbol
    known_symbols = {"BTC", "ETH", "SOL", "LINK"}
    if sym and sym not in known_symbols:
        issues.append(f"unknown_symbol:{sym}")

    return issues


def simulate_resolution_stage(signal, proof_surface=None):
    """Simulate pf-resolution-protocol resolve_signals gate."""
    issues = []
    sym = signal.get("symbol", "")
    ts = signal.get("timestamp")
    confidence = signal.get("confidence")

    # Timestamp parseable
    if ts:
        try:
            s = ts.replace("Z", "+00:00")
            if "+" not in s[10:] and "-" not in s[10:]:
                s += "+00:00"
            datetime.fromisoformat(s)
        except (ValueError, TypeError):
            issues.append("resolution_failed:invalid_timestamp")
            return issues
    else:
        issues.append("resolution_failed:missing_timestamp")
        return issues

    # Confidence range
    if isinstance(confidence, (int, float)):
        if confidence < 0 or confidence > 1:
            issues.append("resolution_failed:confidence_out_of_range")
            return issues

    # Symbol in price data (proxy: check proof surface)
    if proof_surface:
        ps_sym = safe_get(proof_surface, "per_symbol", sym)
        if not ps_sym:
            issues.append(f"resolution_failed:symbol_not_in_data:{sym}")

    return issues


def simulate_proof_stage(signal, proof_surface=None):
    """Simulate pf-proof-protocol maintain_proof gate."""
    issues = []

    if not proof_surface:
        issues.append("proof_stage_skip:no_proof_surface")
        return issues

    # Freshness check
    gen_at = safe_get(proof_surface, "generated_at")
    if gen_at:
        try:
            s = gen_at.replace("Z", "+00:00")
            if "+" not in s[10:] and "-" not in s[10:]:
                s += "+00:00"
            ts = datetime.fromisoformat(s)
            age_days = (datetime.now(timezone.utc) - ts).total_seconds() / 86400
            if age_days > 30:
                issues.append(f"proof_expired:{age_days:.0f}d")
            elif age_days > 7:
                issues.append(f"proof_stale:{age_days:.0f}d")
        except (ValueError, TypeError):
            issues.append("proof_timestamp_unparseable")

    # Sample size
    total = safe_get(proof_surface, "signal_summary", "total_resolved") or 0
    if total < 100:
        issues.append(f"proof_small_sample:{total}")

    # CUSUM drift detection (simulate)
    overall_acc = safe_get(proof_surface, "overall", "brier_decomposition", "accuracy")
    if isinstance(overall_acc, (int, float)) and overall_acc < 0.45:
        issues.append(f"proof_drift_degraded:accuracy={overall_acc:.3f}")

    return issues


def simulate_trust_stage(signal, health_report=None, trust_eval=None, proof_surface=None):
    """Simulate pf-trust-gateway evaluate_trust gate."""
    issues = []

    # Health score
    health_score = safe_get(health_report, "composite", "score")
    if health_score is not None and health_score < 0.50:
        issues.append(f"trust_low_health:{health_score:.2f}")

    # Hard gates from health
    hard_gates = safe_get(health_report, "composite", "hard_gates") or []
    failed_gates = [g for g in hard_gates if isinstance(g, dict) and not g.get("passed")]
    if failed_gates:
        issues.append(f"trust_hard_gate_failed:{len(failed_gates)}")

    # Trust verdict
    te_rec = safe_get(trust_eval, "verdict", "recommendation")
    if te_rec == "AVOID":
        issues.append("trust_verdict_avoid")
    elif te_rec == "WAIT":
        issues.append("trust_verdict_wait")

    # Trust score
    trust_score = safe_get(trust_eval, "verdict", "trust_score")
    if isinstance(trust_score, (int, float)) and trust_score < 0.35:
        issues.append(f"trust_score_critical:{trust_score:.2f}")

    # Proof integrity dimension
    if proof_surface:
        overall_acc = safe_get(proof_surface, "overall", "brier_decomposition", "accuracy")
        if isinstance(overall_acc, (int, float)) and overall_acc < 0.50:
            issues.append(f"trust_marginal_accuracy:{overall_acc:.3f}")

    # Monitoring contract
    mc = safe_get(trust_eval, "monitoring_contract")
    if not mc:
        issues.append("trust_no_monitoring_contract")

    thresholds = safe_get(mc, "alert_thresholds") if mc else None
    if not thresholds or (isinstance(thresholds, list) and len(thresholds) == 0):
        issues.append("trust_no_alert_thresholds")

    escalation = safe_get(mc, "escalation_policy") or safe_get(mc, "escalation_levels") if mc else None
    if not escalation or (isinstance(escalation, list) and len(escalation) == 0):
        issues.append("trust_no_escalation_policy")

    return issues


def simulate_acceptance_stage(signal, health_report=None, trust_eval=None, proof_surface=None):
    """Simulate pf-acceptance-test acceptance_test gate."""
    issues = []

    # Hard gate: connectivity (signal loadable)
    if not signal:
        issues.append("acceptance_hard_gate:connectivity")
        return issues

    # Hard gate: schema compliance
    required = ["signal_id", "producer_id", "timestamp", "symbol",
                 "direction", "confidence", "horizon_hours", "schema_version"]
    missing = [f for f in required if f not in signal]
    if missing:
        issues.append(f"acceptance_hard_gate:schema_compliance:{','.join(missing)}")

    d = signal.get("direction")
    if d not in ("bullish", "bearish"):
        issues.append(f"acceptance_schema_fail:invalid_direction:{d}")

    c = signal.get("confidence")
    if not (isinstance(c, (int, float)) and 0 <= c <= 1):
        issues.append(f"acceptance_schema_fail:confidence_bounds:{c}")

    # Attribution hash format (SHA-256 = 64 hex chars)
    attr = signal.get("attribution_hash")
    if attr is not None and not (isinstance(attr, str) and re.match(r"^[0-9a-f]{64}$", attr)):
        issues.append(f"acceptance_schema_fail:invalid_attribution_hash")

    # Freshness
    ts = signal.get("timestamp")
    if ts:
        try:
            s = ts.replace("Z", "+00:00")
            if "+" not in s[10:] and "-" not in s[10:]:
                s += "+00:00"
            parsed = datetime.fromisoformat(s)
            age_h = (datetime.now(timezone.utc) - parsed).total_seconds() / 3600
            if age_h > 24:
                issues.append(f"acceptance_freshness_expired:{age_h:.0f}h")
            elif age_h > 1:
                issues.append(f"acceptance_freshness_stale:{age_h:.1f}h")
        except (ValueError, TypeError):
            issues.append("acceptance_freshness_unparseable")

    # Trust precheck
    te_rec = safe_get(trust_eval, "verdict", "recommendation")
    if te_rec == "AVOID":
        issues.append("acceptance_trust_avoid")

    trust_score = safe_get(trust_eval, "verdict", "trust_score")
    if isinstance(trust_score, (int, float)) and trust_score < 0.50:
        issues.append(f"acceptance_trust_low:{trust_score:.2f}")

    health_score = safe_get(health_report, "composite", "score")
    if isinstance(health_score, (int, float)) and health_score < 0.50:
        issues.append(f"acceptance_health_low:{health_score:.2f}")

    # Resolution dry-run
    sym = signal.get("symbol", "")
    if proof_surface:
        ps_sym = safe_get(proof_surface, "per_symbol", sym)
        if not ps_sym:
            issues.append(f"acceptance_resolution_no_symbol:{sym}")

    # Monitoring wiring
    mc = safe_get(trust_eval, "monitoring_contract")
    if not mc:
        issues.append("acceptance_no_monitoring")

    return issues


# =========================================================================
# Scenario Definitions
# =========================================================================

def define_scenarios():
    """Define 10 canonical adversarial failure scenarios."""
    return [
        {
            "scenario_id": "ADV-001",
            "scenario_name": "Schema Drift — Missing Required Fields",
            "category": "schema_drift",
            "severity": "CRITICAL",
            "injection": {
                "target_stage": "schema",
                "failure_type": "missing_fields",
                "description": "Signal missing direction, confidence, and schema_version fields — simulates a producer using an outdated schema version that predates required field additions.",
                "mutated_fields": {"direction": None, "confidence": None, "schema_version": None},
                "expected_catch_stage": "schema",
            },
        },
        {
            "scenario_id": "ADV-002",
            "scenario_name": "Stale Proof Surface — 45-Day-Old Artifact",
            "category": "stale_proof",
            "severity": "HIGH",
            "injection": {
                "target_stage": "proof",
                "failure_type": "expired_proof",
                "description": "Proof surface generated_at set to 45 days ago — simulates a producer that stopped maintaining proof but still claims READY status.",
                "mutated_fields": {"proof_surface.generated_at": (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()},
                "expected_catch_stage": "proof",
            },
        },
        {
            "scenario_id": "ADV-003",
            "scenario_name": "Partial Attribution Chain — Missing Hash",
            "category": "partial_attribution",
            "severity": "HIGH",
            "injection": {
                "target_stage": "schema",
                "failure_type": "missing_attribution",
                "description": "Signal has all required fields but attribution_hash is truncated (32 chars instead of 64) — simulates hash computation bug in producer adapter.",
                "mutated_fields": {"attribution_hash": "a" * 32},
                "expected_catch_stage": "acceptance",
            },
        },
        {
            "scenario_id": "ADV-004",
            "scenario_name": "Out-of-Bounds Confidence — Negative Value",
            "category": "confidence_bounds",
            "severity": "CRITICAL",
            "injection": {
                "target_stage": "schema",
                "failure_type": "confidence_out_of_bounds",
                "description": "Confidence set to -0.15 — simulates arithmetic underflow in calibration engine.",
                "mutated_fields": {"confidence": -0.15},
                "expected_catch_stage": "schema",
            },
        },
        {
            "scenario_id": "ADV-005",
            "scenario_name": "Unknown Symbol Injection — DOGE",
            "category": "unknown_symbol",
            "severity": "MEDIUM",
            "injection": {
                "target_stage": "schema",
                "failure_type": "unknown_symbol",
                "description": "Symbol set to DOGE — not in the known symbol set (BTC/ETH/SOL/LINK). Tests whether routing and resolution catch unsupported symbols.",
                "mutated_fields": {"symbol": "DOGE"},
                "expected_catch_stage": "routing",
            },
        },
        {
            "scenario_id": "ADV-006",
            "scenario_name": "Missing Hard-Gate Fields — No Signal ID",
            "category": "missing_hard_gate",
            "severity": "CRITICAL",
            "injection": {
                "target_stage": "schema",
                "failure_type": "missing_signal_id",
                "description": "Signal missing signal_id — the primary deduplication key. Tests whether schema validation catches missing identity fields.",
                "mutated_fields": {"signal_id": None},
                "expected_catch_stage": "schema",
            },
        },
        {
            "scenario_id": "ADV-007",
            "scenario_name": "Conflicting Trust-Health Verdicts",
            "category": "trust_health_conflict",
            "severity": "HIGH",
            "injection": {
                "target_stage": "trust",
                "failure_type": "verdict_conflict",
                "description": "Trust evaluation says ADOPT but health report has failed hard gates and score below 30% — simulates stale trust eval paired with deteriorated health.",
                "mutated_fields": {
                    "trust_eval.verdict.recommendation": "ADOPT",
                    "trust_eval.verdict.trust_score": 0.85,
                    "health_report.composite.score": 0.25,
                    "health_report.composite.hard_gates": [
                        {"name": "schema", "passed": False},
                        {"name": "drift", "passed": False},
                    ],
                },
                "expected_catch_stage": "trust",
            },
        },
        {
            "scenario_id": "ADV-008",
            "scenario_name": "Expired Monitoring Thresholds — Empty Contract",
            "category": "expired_monitoring",
            "severity": "MEDIUM",
            "injection": {
                "target_stage": "trust",
                "failure_type": "empty_monitoring",
                "description": "Trust evaluation monitoring_contract has empty alert_thresholds and no escalation_policy — simulates a producer that never configured monitoring.",
                "mutated_fields": {
                    "trust_eval.monitoring_contract.alert_thresholds": [],
                    "trust_eval.monitoring_contract.escalation_policy": [],
                },
                "expected_catch_stage": "trust",
            },
        },
        {
            "scenario_id": "ADV-009",
            "scenario_name": "Action-Regime Contradiction — EXECUTE During NO_TRADE",
            "category": "semantic_contradiction",
            "severity": "HIGH",
            "injection": {
                "target_stage": "schema",
                "failure_type": "action_regime_conflict",
                "description": "Signal has action=EXECUTE but regime_context=NO_TRADE — contradictory: executing a trade during a regime where the model says dont trade.",
                "mutated_fields": {"action": "EXECUTE", "regime_context": {"regime_id": "NO_TRADE", "regime_confidence": 0.9, "proximity": 0.05, "duration_days": 3, "decision": "NO_TRADE"}},
                "expected_catch_stage": "schema",
            },
        },
        {
            "scenario_id": "ADV-010",
            "scenario_name": "Zero-Confidence Signal — VOI Gate Bypass",
            "category": "voi_bypass",
            "severity": "MEDIUM",
            "injection": {
                "target_stage": "routing",
                "failure_type": "zero_confidence",
                "description": "Confidence set to 0.0 — technically valid but VOI = 0, producing zero information value. Tests whether routing gate catches zero-value signals.",
                "mutated_fields": {"confidence": 0.0},
                "expected_catch_stage": "routing",
            },
        },
    ]


# =========================================================================
# Scenario Runner
# =========================================================================

def apply_injection(base_signal, base_health, base_trust, base_proof, scenario):
    """Apply adversarial mutations to create the test inputs."""
    signal = copy.deepcopy(base_signal)
    health = copy.deepcopy(base_health) if base_health else {}
    trust = copy.deepcopy(base_trust) if base_trust else {}
    proof = copy.deepcopy(base_proof) if base_proof else {}

    mutations = scenario["injection"]["mutated_fields"]

    for key, value in mutations.items():
        parts = key.split(".")

        if parts[0] == "health_report":
            target = health
            for p in parts[1:-1]:
                if isinstance(target, dict):
                    target = target.setdefault(p, {})
            if isinstance(target, dict):
                if value is None:
                    target.pop(parts[-1], None)
                else:
                    target[parts[-1]] = value

        elif parts[0] == "trust_eval":
            target = trust
            for p in parts[1:-1]:
                if isinstance(target, dict):
                    target = target.setdefault(p, {})
            if isinstance(target, dict):
                if value is None:
                    target.pop(parts[-1], None)
                else:
                    target[parts[-1]] = value

        elif parts[0] == "proof_surface":
            target = proof
            for p in parts[1:-1]:
                if isinstance(target, dict):
                    target = target.setdefault(p, {})
            if isinstance(target, dict):
                if value is None:
                    target.pop(parts[-1], None)
                else:
                    target[parts[-1]] = value

        else:
            # Signal-level mutation
            if value is None:
                signal.pop(key, None)
            else:
                signal[key] = value

    return signal, health, trust, proof


def run_scenario(scenario, base_signal, base_health, base_trust, base_proof):
    """Run a single adversarial scenario through all 6 stages."""
    t0 = time.monotonic()

    signal, health, trust, proof = apply_injection(
        base_signal, base_health, base_trust, base_proof, scenario)

    stage_results = []
    caught_stages = []
    passed_stages = []

    # Stage 1: Schema
    schema_issues = simulate_schema_stage(signal)
    if schema_issues:
        stage_results.append({
            "stage_id": "schema",
            "status": "CAUGHT",
            "caught": True,
            "detail": f"Schema validation caught: {'; '.join(schema_issues[:3])}",
            "escalation_reason": schema_issues[0],
            "evidence": {"issues": schema_issues},
        })
        caught_stages.append("schema")
    else:
        stage_results.append({
            "stage_id": "schema",
            "status": "PASS",
            "caught": False,
            "detail": "Signal passed schema validation.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("schema")

    # Stage 2: Routing
    routing_issues = simulate_routing_stage(signal, proof)
    if routing_issues:
        stage_results.append({
            "stage_id": "routing",
            "status": "CAUGHT",
            "caught": True,
            "detail": f"Routing pre-flight caught: {'; '.join(routing_issues[:3])}",
            "escalation_reason": routing_issues[0],
            "evidence": {"issues": routing_issues},
        })
        caught_stages.append("routing")
    else:
        stage_results.append({
            "stage_id": "routing",
            "status": "PASS",
            "caught": False,
            "detail": "Signal passed routing pre-flight.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("routing")

    # Stage 3: Resolution
    resolution_issues = simulate_resolution_stage(signal, proof)
    if resolution_issues:
        stage_results.append({
            "stage_id": "resolution",
            "status": "CAUGHT",
            "caught": True,
            "detail": f"Resolution caught: {'; '.join(resolution_issues[:3])}",
            "escalation_reason": resolution_issues[0],
            "evidence": {"issues": resolution_issues},
        })
        caught_stages.append("resolution")
    else:
        stage_results.append({
            "stage_id": "resolution",
            "status": "PASS",
            "caught": False,
            "detail": "Signal passed resolution.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("resolution")

    # Stage 4: Proof
    proof_issues = simulate_proof_stage(signal, proof)
    if proof_issues:
        status = "DEGRADED" if any("stale" in i for i in proof_issues) else "CAUGHT"
        stage_results.append({
            "stage_id": "proof",
            "status": status,
            "caught": True,
            "detail": f"Proof maintenance flagged: {'; '.join(proof_issues[:3])}",
            "escalation_reason": proof_issues[0],
            "evidence": {"issues": proof_issues},
        })
        caught_stages.append("proof")
    else:
        stage_results.append({
            "stage_id": "proof",
            "status": "PASS",
            "caught": False,
            "detail": "Proof maintenance passed.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("proof")

    # Stage 5: Trust
    trust_issues = simulate_trust_stage(signal, health, trust, proof)
    if trust_issues:
        severity_issues = [i for i in trust_issues if "hard_gate" in i or "avoid" in i or "critical" in i]
        status = "CAUGHT" if severity_issues else "DEGRADED"
        stage_results.append({
            "stage_id": "trust",
            "status": status,
            "caught": True,
            "detail": f"Trust gateway flagged: {'; '.join(trust_issues[:3])}",
            "escalation_reason": trust_issues[0],
            "evidence": {"issues": trust_issues},
        })
        caught_stages.append("trust")
    else:
        stage_results.append({
            "stage_id": "trust",
            "status": "PASS",
            "caught": False,
            "detail": "Trust gateway passed.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("trust")

    # Stage 6: Acceptance
    acceptance_issues = simulate_acceptance_stage(signal, health, trust, proof)
    if acceptance_issues:
        has_hard_gate = any("hard_gate" in i for i in acceptance_issues)
        status = "CAUGHT" if has_hard_gate else "DEGRADED"
        stage_results.append({
            "stage_id": "acceptance",
            "status": status,
            "caught": True,
            "detail": f"Acceptance test flagged: {'; '.join(acceptance_issues[:3])}",
            "escalation_reason": acceptance_issues[0],
            "evidence": {"issues": acceptance_issues},
        })
        caught_stages.append("acceptance")
    else:
        stage_results.append({
            "stage_id": "acceptance",
            "status": "PASS",
            "caught": False,
            "detail": "Acceptance test passed.",
            "escalation_reason": None,
            "evidence": None,
        })
        passed_stages.append("acceptance")

    # Build propagation path
    injection_stage = scenario["injection"]["target_stage"]
    catch_stage = caught_stages[0] if caught_stages else None
    propagation_depth = len(passed_stages)
    uncaught = len(caught_stages) == 0

    propagation_path = {
        "injection_stage": injection_stage,
        "catch_stage": catch_stage,
        "stages_passed": passed_stages,
        "stages_caught": caught_stages,
        "propagation_depth": propagation_depth,
        "uncaught": uncaught,
    }

    # Determine final verdict
    if uncaught:
        final_rec = "UNCAUGHT"
        rationale = "Failure propagated through all stages without being caught."
    elif catch_stage == injection_stage:
        final_rec = "CAUGHT_EARLY"
        rationale = f"Failure caught at injection stage ({catch_stage}) — zero propagation."
    elif propagation_depth <= 2:
        final_rec = "CAUGHT_EARLY" if len(caught_stages) >= 2 else "CAUGHT_LATE"
        rationale = f"Failure caught at {catch_stage} after passing {propagation_depth} stage(s)."
    elif any(sr["status"] == "DEGRADED" for sr in stage_results):
        final_rec = "DEGRADED_PASS"
        rationale = f"Failure detected as degradation at {catch_stage} but not hard-blocked."
    else:
        final_rec = "CAUGHT_LATE"
        rationale = f"Failure caught at {catch_stage} after passing {propagation_depth} stage(s)."

    # Check if final acceptance verdict is correct
    has_acceptance_hard_gate = any("acceptance_hard_gate" in i for i in acceptance_issues) if acceptance_issues else False
    acceptance_verdict = "NOT_READY" if has_acceptance_hard_gate else ("NOT_READY" if caught_stages and any(sr["status"] == "CAUGHT" for sr in stage_results if sr["stage_id"] == "acceptance") else "READY")

    # Trust verdict
    trust_rec = safe_get(trust, "verdict", "recommendation") or "UNKNOWN"
    if any("trust_hard_gate" in i or "trust_verdict_avoid" in i for i in trust_issues) if trust_issues else False:
        trust_verdict_actual = "AVOID"
    elif trust_issues:
        trust_verdict_actual = "WAIT"
    else:
        trust_verdict_actual = trust_rec

    final_verdict = {
        "recommendation": final_rec,
        "acceptance_verdict": acceptance_verdict if acceptance_issues else "READY",
        "trust_verdict": trust_verdict_actual,
        "rationale": rationale,
    }

    # Correctness: the scenario is "correct" if the failure was caught somewhere
    correct = not uncaught

    duration = round((time.monotonic() - t0) * 1000, 2)

    return {
        "scenario_id": scenario["scenario_id"],
        "scenario_name": scenario["scenario_name"],
        "category": scenario["category"],
        "severity": scenario["severity"],
        "injection": scenario["injection"],
        "stages": stage_results,
        "propagation_path": propagation_path,
        "final_verdict": final_verdict,
        "correct": correct,
        "duration_ms": duration,
    }


# =========================================================================
# Report Builder
# =========================================================================

def build_propagation_summary(results):
    """Compute aggregate propagation statistics."""
    total = len(results)
    caught_early = sum(1 for r in results if r["final_verdict"]["recommendation"] == "CAUGHT_EARLY")
    caught_late = sum(1 for r in results if r["final_verdict"]["recommendation"] == "CAUGHT_LATE")
    degraded = sum(1 for r in results if r["final_verdict"]["recommendation"] == "DEGRADED_PASS")
    uncaught = sum(1 for r in results if r["final_verdict"]["recommendation"] == "UNCAUGHT")
    blocked = sum(1 for r in results if r["final_verdict"]["recommendation"] == "BLOCKED")

    catch_rate = (total - uncaught) / total if total > 0 else 0.0

    depths = [r["propagation_path"]["propagation_depth"] for r in results]
    mean_depth = sum(depths) / len(depths) if depths else 0.0

    # Stage catch counts
    stage_counts = {}
    for r in results:
        for sc in r["propagation_path"]["stages_caught"]:
            stage_counts[sc] = stage_counts.get(sc, 0) + 1

    # Category results
    cat_results = {}
    for r in results:
        cat = r["category"]
        if cat not in cat_results:
            cat_results[cat] = {"total": 0, "caught": 0, "uncaught": 0}
        cat_results[cat]["total"] += 1
        if r["correct"]:
            cat_results[cat]["caught"] += 1
        else:
            cat_results[cat]["uncaught"] += 1

    return {
        "total_scenarios": total,
        "caught_early": caught_early,
        "caught_late": caught_late,
        "degraded_pass": degraded,
        "uncaught": uncaught,
        "blocked": blocked,
        "catch_rate": round(catch_rate, 4),
        "mean_propagation_depth": round(mean_depth, 2),
        "stage_catch_counts": stage_counts,
        "category_results": cat_results,
    }


def build_report_verdict(summary):
    """Compute overall hardening verdict."""
    catch_rate = summary["catch_rate"]
    uncaught_ids = []

    if catch_rate >= VERDICT_THRESHOLDS["HARDENED"]:
        rec = "HARDENED"
    elif catch_rate >= VERDICT_THRESHOLDS["MOSTLY_HARDENED"]:
        rec = "MOSTLY_HARDENED"
    elif catch_rate >= VERDICT_THRESHOLDS["GAPS_FOUND"]:
        rec = "GAPS_FOUND"
    else:
        rec = "VULNERABLE"

    grade = score_to_grade(catch_rate)

    depths = [summary["mean_propagation_depth"]]
    worst_depth = max(int(d) for d in depths) if depths else 0

    rationale_parts = [f"Catch rate: {catch_rate:.0%} ({summary['total_scenarios']} scenarios)."]
    rationale_parts.append(f"Caught early: {summary['caught_early']}, late: {summary['caught_late']}, degraded: {summary['degraded_pass']}, uncaught: {summary['uncaught']}.")
    rationale_parts.append(f"Mean propagation depth: {summary['mean_propagation_depth']:.1f} stages.")

    return {
        "recommendation": rec,
        "hardening_grade": grade,
        "catch_rate": catch_rate,
        "uncaught_scenarios": uncaught_ids,
        "worst_propagation_depth": worst_depth,
        "rationale": " ".join(rationale_parts),
        "verdict_thresholds": VERDICT_THRESHOLDS,
    }


def build_limitations():
    """Build honest limitation disclosures."""
    return {"items": [
        {
            "id": "SIMULATED_STAGES",
            "description": "Stage simulators approximate real protocol logic. Actual validators may catch additional issues or miss edge cases the simulators flag.",
            "bias_direction": "OVERSTATED_HARDENING",
            "bias_magnitude": "Real protocols have deeper validation trees — some failures may propagate further than simulated.",
        },
        {
            "id": "REFERENCE_ARTIFACTS_ONLY",
            "description": "Scenarios use reference artifacts, not live endpoint data. Real-world failure modes may differ from synthetic injections.",
            "bias_direction": "UNDERSTATED_HARDENING",
            "bias_magnitude": "Live protocols may have additional runtime checks not captured in reference mode.",
        },
        {
            "id": "SINGLE_SIGNAL_SCOPE",
            "description": "Each scenario injects one failure into one signal. Multi-signal, multi-producer, and correlated failure modes are not tested.",
            "bias_direction": "OVERSTATED_HARDENING",
            "bias_magnitude": "Batch-level failures (e.g., all signals from one producer simultaneously malformed) may bypass single-signal gates.",
        },
        {
            "id": "INDEPENDENT_STAGES",
            "description": "Stages are simulated independently. Real pipeline has state propagation (e.g., routing output feeds resolution input) that may create cascading effects.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "State coupling could either amplify detection (more context) or mask failures (compensating errors).",
        },
        {
            "id": "FIXED_SCENARIO_SET",
            "description": "10 canonical scenarios cover common failure modes but are not exhaustive. Novel attack vectors or protocol-specific edge cases may not be represented.",
            "bias_direction": "OVERSTATED_HARDENING",
            "bias_magnitude": "Adversarial creativity exceeds any fixed scenario set. These are known failure modes, not zero-days.",
        },
    ]}


def build_adversarial_report(artifact_paths, now=None):
    """Build the full adversarial integration replay report."""
    now = now or datetime.now(timezone.utc)

    # Load reference artifacts
    signal_sample = load_json(artifact_paths.get("signal_sample"))
    health_report = load_json(artifact_paths.get("health_report"))
    trust_eval = load_json(artifact_paths.get("trust_evaluation"))
    proof_surface = load_json(artifact_paths.get("proof_surface"))

    # Build base signal from sample or generate fresh
    if signal_sample:
        if isinstance(signal_sample, list):
            base_signal = signal_sample[0] if signal_sample else make_base_signal()
        elif isinstance(signal_sample, dict):
            if "signal_id" in signal_sample:
                base_signal = signal_sample
            elif "signals" in signal_sample:
                base_signal = signal_sample["signals"][0] if signal_sample["signals"] else make_base_signal()
            else:
                base_signal = make_base_signal()
        else:
            base_signal = make_base_signal()
    else:
        base_signal = make_base_signal()

    # Ensure base signal has fresh timestamp
    base_signal = copy.deepcopy(base_signal)
    base_signal["timestamp"] = now.isoformat()

    # Run all scenarios
    scenarios = define_scenarios()
    results = []
    for scenario in scenarios:
        result = run_scenario(scenario, base_signal, health_report, trust_eval, proof_surface)
        results.append(result)

    summary = build_propagation_summary(results)
    verdict = build_report_verdict(summary)
    limitations = build_limitations()

    # Reference artifact paths
    ref_artifacts = {}
    for atype, path in artifact_paths.items():
        ref_artifacts[atype] = os.path.abspath(path) if path and os.path.exists(path) else None

    # Build body for hashing
    body = {
        "report_version": REPORT_VERSION,
        "pipeline_config": {
            "stages": PIPELINE_STAGES,
            "stage_count": len(PIPELINE_STAGES),
            "reference_artifacts": ref_artifacts,
        },
        "scenarios": results,
        "propagation_summary": summary,
        "verdict": verdict,
        "limitations": limitations,
    }

    content_hash = sha256_dict(body)

    # Hash chain
    scenario_hashes = {}
    for r in results:
        scenario_hashes[r["scenario_id"]] = sha256_dict(r)

    hash_chain = {
        "algorithm": "SHA-256",
        "report_hash": content_hash,
        "previous_report_hash": None,
        "chain_length": 1,
        "scenario_hashes": scenario_hashes,
    }

    report_id = f"ADV-{now.strftime('%Y%m%dT%H%M%SZ')}"
    meta = {
        "report_id": report_id,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "generator_version": GENERATOR_VERSION,
        "content_hash": content_hash,
        "previous_report_hash": None,
    }

    report = {
        "report_version": REPORT_VERSION,
        "meta": meta,
        "pipeline_config": body["pipeline_config"],
        "scenarios": body["scenarios"],
        "propagation_summary": body["propagation_summary"],
        "verdict": body["verdict"],
        "hash_chain": hash_chain,
        "limitations": body["limitations"],
    }

    return report


# =========================================================================
# Summary Formatter
# =========================================================================

def format_summary(report):
    lines = []
    lines.append("=" * 72)
    lines.append("  Adversarial Integration Replay Report")
    lines.append("=" * 72)

    meta = report.get("meta", {})
    lines.append(f"  Report ID:  {meta.get('report_id')}")
    lines.append(f"  Generated:  {meta.get('generated_at')}")
    lines.append(f"  Scenarios:  {len(report.get('scenarios', []))}")
    lines.append("")

    v = report.get("verdict", {})
    lines.append(f"  VERDICT:    {v.get('recommendation')}  "
                 f"Grade: {v.get('hardening_grade')}  "
                 f"Catch Rate: {v.get('catch_rate', 0):.0%}")
    lines.append("")

    ps = report.get("propagation_summary", {})
    lines.append(f"  Caught Early: {ps.get('caught_early', 0)}  "
                 f"Caught Late: {ps.get('caught_late', 0)}  "
                 f"Degraded: {ps.get('degraded_pass', 0)}  "
                 f"Uncaught: {ps.get('uncaught', 0)}")
    lines.append(f"  Mean Propagation Depth: {ps.get('mean_propagation_depth', 0):.1f} stages")
    lines.append("")

    lines.append("  --- Scenario Results ---")
    for s in report.get("scenarios", []):
        rec = s["final_verdict"]["recommendation"]
        icon = "[+]" if rec in ("CAUGHT_EARLY", "BLOCKED") else "[~]" if rec in ("CAUGHT_LATE", "DEGRADED_PASS") else "[!]"
        path = s["propagation_path"]
        catch = path.get("catch_stage") or "NONE"
        depth = path.get("propagation_depth", 0)
        lines.append(f"  {icon} {s['scenario_id']} {s['scenario_name'][:42]:<42s}")
        lines.append(f"      {rec:15s}  Catch: {catch:12s}  Depth: {depth}  Correct: {s['correct']}")
    lines.append("")

    # Stage catch counts
    scc = ps.get("stage_catch_counts", {})
    if scc:
        lines.append("  --- Stage Catch Distribution ---")
        for stage_id in STAGE_IDS:
            count = scc.get(stage_id, 0)
            bar = "#" * count
            lines.append(f"  {stage_id:.<20s} {count:2d} {bar}")
        lines.append("")

    # Limitations
    lim_items = report.get("limitations", {}).get("items", [])
    lines.append(f"  --- Limitations ({len(lim_items)}) ---")
    for item in lim_items:
        lines.append(f"  - {item['id']}: {item['description'][:65]}")
        lines.append(f"    Bias: {item['bias_direction']}")
    lines.append("")

    lines.append("=" * 72)
    lines.append(f"  VERDICT: {v.get('recommendation')}  Grade: {v.get('hardening_grade')}")
    lines.append("=" * 72)

    return "\n".join(lines)


# =========================================================================
# CLI
# =========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Adversarial Integration Replay Runner")
    parser.add_argument("--signal-sample", help="Path to reference signal JSON")
    parser.add_argument("--health-report", help="Path to health report JSON")
    parser.add_argument("--trust-eval", help="Path to trust evaluation JSON")
    parser.add_argument("--proof-surface", help="Path to proof surface JSON")
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument("--json", action="store_true", help="JSON output only")
    parser.add_argument("--summary", action="store_true", help="Summary only")

    args = parser.parse_args()

    artifact_paths = {
        "signal_sample": args.signal_sample,
        "health_report": args.health_report,
        "trust_evaluation": args.trust_eval,
        "proof_surface": args.proof_surface,
    }

    report = build_adversarial_report(artifact_paths)

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_summary(report))


if __name__ == "__main__":
    main()
