#!/usr/bin/env python3
"""
Comprehensive test suite for the Adversarial Integration Replay Pack.

Tests cover:
  - Schema structural compliance
  - Stage simulators (6 stages)
  - Scenario definitions (10 canonical failures)
  - Report builder (propagation summary, verdict, hash chain)
  - Verifier categories (16)
  - CLI integration
  - Edge cases and malformed inputs

Zero external dependencies — Python 3.8+ stdlib only.
"""

import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import unittest
from datetime import datetime, timezone, timedelta

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import replay_adversarial as ra
import verify_adversarial as va


# =========================================================================
# Fixtures
# =========================================================================

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "adversarial_integration_schema.json")
EXAMPLE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "examples", "adversarial_report.json")


def load_schema():
    with open(SCHEMA_PATH) as f:
        return json.load(f)


def load_example():
    with open(EXAMPLE_PATH) as f:
        return json.load(f)


def make_signal(**overrides):
    sig = ra.make_base_signal()
    sig.update(overrides)
    return sig


def make_minimal_report():
    """Build a minimal valid report via the runner."""
    return ra.build_adversarial_report({})


# =========================================================================
# 1. Schema Structural Tests
# =========================================================================

class TestSchemaStructure(unittest.TestCase):

    def setUp(self):
        self.schema = load_schema()

    def test_schema_is_dict(self):
        self.assertIsInstance(self.schema, dict)

    def test_schema_has_defs(self):
        self.assertIn("$defs", self.schema)

    def test_schema_version(self):
        self.assertEqual(self.schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")

    def test_required_top_level(self):
        required = self.schema["required"]
        for field in ["report_version", "meta", "pipeline_config", "scenarios",
                      "propagation_summary", "verdict", "hash_chain", "limitations"]:
            self.assertIn(field, required)

    def test_no_additional_properties(self):
        self.assertFalse(self.schema.get("additionalProperties", True))

    def test_report_meta_def(self):
        defs = self.schema["$defs"]
        self.assertIn("report_meta", defs)
        meta = defs["report_meta"]
        self.assertIn("report_id", meta["required"])
        self.assertIn("content_hash", meta["required"])

    def test_scenario_def(self):
        defs = self.schema["$defs"]
        self.assertIn("scenario", defs)
        scenario = defs["scenario"]
        for field in ["scenario_id", "scenario_name", "category", "injection",
                      "stages", "propagation_path", "final_verdict", "correct"]:
            self.assertIn(field, scenario["required"])

    def test_stage_result_def(self):
        defs = self.schema["$defs"]
        self.assertIn("stage_result", defs)
        sr = defs["stage_result"]
        self.assertEqual(sr["properties"]["status"]["enum"],
                         ["PASS", "CAUGHT", "DEGRADED", "BYPASSED", "NOT_APPLICABLE"])

    def test_propagation_path_def(self):
        defs = self.schema["$defs"]
        pp = defs["propagation_path"]
        for field in ["injection_stage", "catch_stage", "stages_passed",
                      "stages_caught", "propagation_depth"]:
            self.assertIn(field, pp["required"])

    def test_final_verdict_enum(self):
        defs = self.schema["$defs"]
        fv = defs["final_verdict"]
        self.assertEqual(fv["properties"]["recommendation"]["enum"],
                         ["CAUGHT_EARLY", "CAUGHT_LATE", "DEGRADED_PASS", "UNCAUGHT", "BLOCKED"])

    def test_report_verdict_enum(self):
        defs = self.schema["$defs"]
        rv = defs["report_verdict"]
        self.assertEqual(rv["properties"]["recommendation"]["enum"],
                         ["HARDENED", "MOSTLY_HARDENED", "GAPS_FOUND", "VULNERABLE"])

    def test_hardening_grade_enum(self):
        defs = self.schema["$defs"]
        rv = defs["report_verdict"]
        self.assertEqual(rv["properties"]["hardening_grade"]["enum"],
                         ["A", "B", "C", "D", "F"])

    def test_bias_direction_enum(self):
        defs = self.schema["$defs"]
        lim_item = defs["limitations"]["properties"]["items"]["items"]
        self.assertEqual(lim_item["properties"]["bias_direction"]["enum"],
                         ["OVERSTATED_HARDENING", "UNDERSTATED_HARDENING", "INDETERMINATE"])

    def test_hash_chain_algorithm_const(self):
        defs = self.schema["$defs"]
        hc = defs["hash_chain"]
        self.assertEqual(hc["properties"]["algorithm"]["const"], "SHA-256")

    def test_severity_enum(self):
        defs = self.schema["$defs"]
        scenario = defs["scenario"]
        self.assertEqual(scenario["properties"]["severity"]["enum"],
                         ["CRITICAL", "HIGH", "MEDIUM", "LOW"])

    def test_report_id_pattern(self):
        defs = self.schema["$defs"]
        meta = defs["report_meta"]
        self.assertIn("pattern", meta["properties"]["report_id"])

    def test_content_hash_pattern(self):
        defs = self.schema["$defs"]
        meta = defs["report_meta"]
        self.assertEqual(meta["properties"]["content_hash"]["pattern"], "^[0-9a-f]{64}$")


# =========================================================================
# 2. Stage Simulator Tests
# =========================================================================

class TestSchemaStage(unittest.TestCase):

    def test_valid_signal_passes(self):
        sig = make_signal()
        issues = ra.simulate_schema_stage(sig)
        self.assertEqual(issues, [])

    def test_missing_direction(self):
        sig = make_signal()
        del sig["direction"]
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("missing_required_field:direction" in i for i in issues))

    def test_missing_confidence(self):
        sig = make_signal()
        del sig["confidence"]
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("missing_required_field:confidence" in i for i in issues))

    def test_negative_confidence(self):
        sig = make_signal(confidence=-0.5)
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("confidence_out_of_bounds" in i for i in issues))

    def test_confidence_above_one(self):
        sig = make_signal(confidence=1.5)
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("confidence_out_of_bounds" in i for i in issues))

    def test_invalid_direction(self):
        sig = make_signal(direction="sideways")
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("invalid_direction" in i for i in issues))

    def test_invalid_semver(self):
        sig = make_signal(schema_version="abc")
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("invalid_semver" in i for i in issues))

    def test_action_regime_contradiction(self):
        sig = make_signal(action="EXECUTE", regime_context="NO_TRADE")
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("action_regime_contradiction" in i for i in issues))

    def test_action_regime_contradiction_dict(self):
        sig = make_signal(
            action="EXECUTE",
            regime_context={"regime_id": "NO_TRADE", "regime_confidence": 0.9}
        )
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("action_regime_contradiction" in i for i in issues))

    def test_invalid_symbol_format(self):
        sig = make_signal(symbol="btc-usd")
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("invalid_symbol_format" in i for i in issues))

    def test_confidence_string_type(self):
        sig = make_signal(confidence="high")
        issues = ra.simulate_schema_stage(sig)
        self.assertTrue(any("confidence_invalid_type" in i for i in issues))

    def test_multiple_missing_fields(self):
        sig = make_signal()
        for f in ["direction", "confidence", "schema_version"]:
            del sig[f]
        issues = ra.simulate_schema_stage(sig)
        self.assertGreaterEqual(len(issues), 3)


class TestRoutingStage(unittest.TestCase):

    def test_valid_signal_passes(self):
        sig = make_signal()
        issues = ra.simulate_routing_stage(sig)
        self.assertEqual(issues, [])

    def test_unknown_symbol(self):
        sig = make_signal(symbol="DOGE")
        issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("unknown_symbol:DOGE" in i for i in issues))

    def test_unknown_regime(self):
        sig = make_signal(regime_context="INVALID_REGIME")
        issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("unknown_regime" in i for i in issues))

    def test_regime_dict_format(self):
        sig = make_signal(regime_context={"regime_id": "NEUTRAL", "regime_confidence": 0.9})
        issues = ra.simulate_routing_stage(sig)
        # NEUTRAL is valid
        self.assertFalse(any("unknown_regime" in i for i in issues))

    def test_zero_confidence(self):
        sig = make_signal(confidence=0.0)
        issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("below_confidence_gate" in i for i in issues))

    def test_weak_symbol_sol_not_inverted(self):
        sig = make_signal(symbol="SOL", action="EXECUTE")
        issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("weak_symbol_not_inverted" in i for i in issues))

    def test_weak_symbol_sol_inverted(self):
        sig = make_signal(symbol="SOL", action="INVERT")
        issues = ra.simulate_routing_stage(sig)
        self.assertFalse(any("weak_symbol_not_inverted" in i for i in issues))

    def test_exceeds_duration_gate(self):
        sig = make_signal(horizon_hours=500)
        issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("exceeds_duration_gate" in i for i in issues))


class TestResolutionStage(unittest.TestCase):

    def test_valid_signal_passes(self):
        sig = make_signal()
        issues = ra.simulate_resolution_stage(sig)
        self.assertEqual(issues, [])

    def test_missing_timestamp(self):
        sig = make_signal()
        del sig["timestamp"]
        issues = ra.simulate_resolution_stage(sig)
        self.assertTrue(any("missing_timestamp" in i for i in issues))

    def test_out_of_range_confidence(self):
        sig = make_signal(confidence=-1.0)
        issues = ra.simulate_resolution_stage(sig)
        self.assertTrue(any("confidence_out_of_range" in i for i in issues))

    def test_unknown_symbol_with_proof(self):
        sig = make_signal(symbol="XYZ")
        proof = {"per_symbol": {"BTC": {}}}
        issues = ra.simulate_resolution_stage(sig, proof_surface=proof)
        self.assertTrue(any("symbol_not_in_data" in i for i in issues))


class TestProofStage(unittest.TestCase):

    def test_no_proof_surface(self):
        sig = make_signal()
        issues = ra.simulate_proof_stage(sig)
        self.assertTrue(any("no_proof_surface" in i for i in issues))

    def test_stale_proof(self):
        sig = make_signal()
        old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        proof = {"generated_at": old_ts, "signal_summary": {"total_resolved": 500},
                 "overall": {"brier_decomposition": {"accuracy": 0.55}}}
        issues = ra.simulate_proof_stage(sig, proof)
        self.assertTrue(any("proof_stale" in i for i in issues))

    def test_expired_proof(self):
        sig = make_signal()
        old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
        proof = {"generated_at": old_ts, "signal_summary": {"total_resolved": 500},
                 "overall": {"brier_decomposition": {"accuracy": 0.55}}}
        issues = ra.simulate_proof_stage(sig, proof)
        self.assertTrue(any("proof_expired" in i for i in issues))

    def test_small_sample(self):
        sig = make_signal()
        proof = {"generated_at": datetime.now(timezone.utc).isoformat(),
                 "signal_summary": {"total_resolved": 50},
                 "overall": {"brier_decomposition": {"accuracy": 0.55}}}
        issues = ra.simulate_proof_stage(sig, proof)
        self.assertTrue(any("proof_small_sample" in i for i in issues))

    def test_drift_degraded(self):
        sig = make_signal()
        proof = {"generated_at": datetime.now(timezone.utc).isoformat(),
                 "signal_summary": {"total_resolved": 500},
                 "overall": {"brier_decomposition": {"accuracy": 0.40}}}
        issues = ra.simulate_proof_stage(sig, proof)
        self.assertTrue(any("proof_drift_degraded" in i for i in issues))


class TestTrustStage(unittest.TestCase):

    def test_no_health_no_trust(self):
        sig = make_signal()
        issues = ra.simulate_trust_stage(sig)
        # Should flag missing monitoring contract
        self.assertTrue(any("trust_no_monitoring_contract" in i for i in issues))

    def test_low_health_score(self):
        sig = make_signal()
        health = {"composite": {"score": 0.3, "hard_gates": []}}
        issues = ra.simulate_trust_stage(sig, health_report=health)
        self.assertTrue(any("trust_low_health" in i for i in issues))

    def test_failed_hard_gates(self):
        sig = make_signal()
        health = {"composite": {"score": 0.8, "hard_gates": [{"name": "schema", "passed": False}]}}
        issues = ra.simulate_trust_stage(sig, health_report=health)
        self.assertTrue(any("trust_hard_gate_failed" in i for i in issues))

    def test_avoid_verdict(self):
        sig = make_signal()
        trust = {"verdict": {"recommendation": "AVOID", "trust_score": 0.2},
                 "monitoring_contract": {"alert_thresholds": [1], "escalation_policy": [1]}}
        issues = ra.simulate_trust_stage(sig, trust_eval=trust)
        self.assertTrue(any("trust_verdict_avoid" in i for i in issues))

    def test_empty_monitoring_thresholds(self):
        sig = make_signal()
        trust = {"verdict": {"recommendation": "ADOPT", "trust_score": 0.8},
                 "monitoring_contract": {"alert_thresholds": [], "escalation_policy": []}}
        issues = ra.simulate_trust_stage(sig, trust_eval=trust)
        self.assertTrue(any("trust_no_alert_thresholds" in i for i in issues))
        self.assertTrue(any("trust_no_escalation_policy" in i for i in issues))


class TestAcceptanceStage(unittest.TestCase):

    def test_valid_signal_minimal(self):
        sig = make_signal()
        issues = ra.simulate_acceptance_stage(sig)
        # Should flag missing monitoring (no trust eval)
        self.assertTrue(any("acceptance_no_monitoring" in i for i in issues))

    def test_null_signal(self):
        issues = ra.simulate_acceptance_stage(None)
        self.assertTrue(any("acceptance_hard_gate:connectivity" in i for i in issues))

    def test_missing_schema_fields(self):
        sig = make_signal()
        del sig["signal_id"]
        issues = ra.simulate_acceptance_stage(sig)
        self.assertTrue(any("acceptance_hard_gate:schema_compliance" in i for i in issues))

    def test_invalid_direction(self):
        sig = make_signal(direction="sideways")
        issues = ra.simulate_acceptance_stage(sig)
        self.assertTrue(any("acceptance_schema_fail:invalid_direction" in i for i in issues))

    def test_confidence_out_of_bounds(self):
        sig = make_signal(confidence=1.5)
        issues = ra.simulate_acceptance_stage(sig)
        self.assertTrue(any("acceptance_schema_fail:confidence_bounds" in i for i in issues))

    def test_truncated_attribution_hash(self):
        sig = make_signal(attribution_hash="a" * 32)
        issues = ra.simulate_acceptance_stage(sig)
        self.assertTrue(any("acceptance_schema_fail:invalid_attribution_hash" in i for i in issues))

    def test_valid_attribution_hash(self):
        sig = make_signal(attribution_hash="a" * 64)
        issues = ra.simulate_acceptance_stage(sig)
        self.assertFalse(any("invalid_attribution_hash" in i for i in issues))

    def test_trust_avoid_propagates(self):
        sig = make_signal()
        trust = {"verdict": {"recommendation": "AVOID", "trust_score": 0.3},
                 "monitoring_contract": {"alert_thresholds": [1]}}
        issues = ra.simulate_acceptance_stage(sig, trust_eval=trust)
        self.assertTrue(any("acceptance_trust_avoid" in i for i in issues))


# =========================================================================
# 3. Scenario Definition Tests
# =========================================================================

class TestScenarioDefinitions(unittest.TestCase):

    def setUp(self):
        self.scenarios = ra.define_scenarios()

    def test_at_least_10_scenarios(self):
        self.assertGreaterEqual(len(self.scenarios), 10)

    def test_unique_ids(self):
        ids = [s["scenario_id"] for s in self.scenarios]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_have_required_fields(self):
        for s in self.scenarios:
            self.assertIn("scenario_id", s)
            self.assertIn("scenario_name", s)
            self.assertIn("category", s)
            self.assertIn("severity", s)
            self.assertIn("injection", s)

    def test_all_have_injection_fields(self):
        for s in self.scenarios:
            inj = s["injection"]
            self.assertIn("target_stage", inj)
            self.assertIn("failure_type", inj)
            self.assertIn("description", inj)
            self.assertIn("mutated_fields", inj)

    def test_valid_severities(self):
        for s in self.scenarios:
            self.assertIn(s["severity"], ["CRITICAL", "HIGH", "MEDIUM", "LOW"])

    def test_valid_target_stages(self):
        for s in self.scenarios:
            self.assertIn(s["injection"]["target_stage"], ra.STAGE_IDS)

    def test_unique_categories(self):
        cats = set(s["category"] for s in self.scenarios)
        self.assertGreaterEqual(len(cats), 5)

    def test_scenario_names_descriptive(self):
        for s in self.scenarios:
            self.assertGreater(len(s["scenario_name"]), 10)


# =========================================================================
# 4. Report Builder Tests
# =========================================================================

class TestReportBuilder(unittest.TestCase):

    def setUp(self):
        self.report = make_minimal_report()

    def test_report_is_dict(self):
        self.assertIsInstance(self.report, dict)

    def test_has_required_keys(self):
        for key in ["report_version", "meta", "pipeline_config", "scenarios",
                     "propagation_summary", "verdict", "hash_chain", "limitations"]:
            self.assertIn(key, self.report)

    def test_version_correct(self):
        self.assertEqual(self.report["report_version"], "1.0.0")

    def test_meta_report_id_format(self):
        rid = self.report["meta"]["report_id"]
        self.assertTrue(re.match(r"^ADV-\d{8}T\d{6}Z$", rid))

    def test_meta_content_hash_format(self):
        ch = self.report["meta"]["content_hash"]
        self.assertTrue(re.match(r"^[0-9a-f]{64}$", ch))

    def test_pipeline_has_6_stages(self):
        stages = self.report["pipeline_config"]["stages"]
        self.assertEqual(len(stages), 6)

    def test_stage_count_matches(self):
        pc = self.report["pipeline_config"]
        self.assertEqual(pc["stage_count"], len(pc["stages"]))

    def test_10_scenarios(self):
        self.assertEqual(len(self.report["scenarios"]), 10)

    def test_all_scenarios_correct(self):
        for s in self.report["scenarios"]:
            self.assertTrue(s["correct"], f"{s['scenario_id']} was not caught")

    def test_each_scenario_has_6_stages(self):
        for s in self.report["scenarios"]:
            self.assertEqual(len(s["stages"]), 6, f"{s['scenario_id']} has {len(s['stages'])} stages")

    def test_propagation_summary_total(self):
        ps = self.report["propagation_summary"]
        self.assertEqual(ps["total_scenarios"], 10)

    def test_catch_rate_one(self):
        self.assertEqual(self.report["propagation_summary"]["catch_rate"], 1.0)

    def test_verdict_hardened(self):
        self.assertEqual(self.report["verdict"]["recommendation"], "HARDENED")

    def test_verdict_grade_a(self):
        self.assertEqual(self.report["verdict"]["hardening_grade"], "A")

    def test_hash_chain_sha256(self):
        self.assertEqual(self.report["hash_chain"]["algorithm"], "SHA-256")

    def test_hash_chain_length(self):
        self.assertEqual(self.report["hash_chain"]["chain_length"], 1)

    def test_report_hash_matches_content_hash(self):
        self.assertEqual(self.report["hash_chain"]["report_hash"],
                         self.report["meta"]["content_hash"])

    def test_scenario_hashes_present(self):
        sh = self.report["hash_chain"]["scenario_hashes"]
        for s in self.report["scenarios"]:
            self.assertIn(s["scenario_id"], sh)

    def test_scenario_hashes_correct(self):
        sh = self.report["hash_chain"]["scenario_hashes"]
        for s in self.report["scenarios"]:
            expected = hashlib.sha256(
                json.dumps(s, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            self.assertEqual(sh[s["scenario_id"]], expected,
                             f"{s['scenario_id']} hash mismatch")

    def test_content_hash_integrity(self):
        body = {}
        for key in ["report_version", "pipeline_config", "scenarios",
                     "propagation_summary", "verdict", "limitations"]:
            body[key] = self.report[key]
        expected = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(self.report["meta"]["content_hash"], expected)

    def test_limitations_non_empty(self):
        items = self.report["limitations"]["items"]
        self.assertGreaterEqual(len(items), 3)

    def test_limitations_have_bias(self):
        for item in self.report["limitations"]["items"]:
            self.assertIn(item["bias_direction"],
                          ["OVERSTATED_HARDENING", "UNDERSTATED_HARDENING", "INDETERMINATE"])

    def test_simulated_stages_disclosure(self):
        ids = [i["id"] for i in self.report["limitations"]["items"]]
        self.assertIn("SIMULATED_STAGES", ids)


class TestPropagationSummary(unittest.TestCase):

    def test_catch_counts_sum(self):
        report = make_minimal_report()
        ps = report["propagation_summary"]
        total = (ps["caught_early"] + ps["caught_late"] +
                 ps["degraded_pass"] + ps["uncaught"] + ps["blocked"])
        self.assertEqual(total, ps["total_scenarios"])

    def test_stage_catch_counts_non_negative(self):
        report = make_minimal_report()
        for stage, count in report["propagation_summary"]["stage_catch_counts"].items():
            self.assertGreaterEqual(count, 0)

    def test_category_results_complete(self):
        report = make_minimal_report()
        cats = set(s["category"] for s in report["scenarios"])
        summary_cats = set(report["propagation_summary"]["category_results"].keys())
        self.assertEqual(cats, summary_cats)


class TestVerdictLogic(unittest.TestCase):

    def test_hardened_at_full_catch(self):
        summary = {"catch_rate": 1.0, "total_scenarios": 10, "caught_early": 8,
                   "caught_late": 0, "degraded_pass": 2, "uncaught": 0,
                   "blocked": 0, "mean_propagation_depth": 3.0,
                   "stage_catch_counts": {}, "category_results": {}}
        v = ra.build_report_verdict(summary)
        self.assertEqual(v["recommendation"], "HARDENED")
        self.assertEqual(v["hardening_grade"], "A")

    def test_mostly_hardened_at_90(self):
        summary = {"catch_rate": 0.90, "total_scenarios": 10, "caught_early": 7,
                   "caught_late": 2, "degraded_pass": 0, "uncaught": 1,
                   "blocked": 0, "mean_propagation_depth": 3.0,
                   "stage_catch_counts": {}, "category_results": {}}
        v = ra.build_report_verdict(summary)
        self.assertEqual(v["recommendation"], "MOSTLY_HARDENED")
        self.assertEqual(v["hardening_grade"], "A")

    def test_gaps_found_at_60(self):
        summary = {"catch_rate": 0.60, "total_scenarios": 10, "caught_early": 4,
                   "caught_late": 2, "degraded_pass": 0, "uncaught": 4,
                   "blocked": 0, "mean_propagation_depth": 4.0,
                   "stage_catch_counts": {}, "category_results": {}}
        v = ra.build_report_verdict(summary)
        self.assertEqual(v["recommendation"], "GAPS_FOUND")
        self.assertEqual(v["hardening_grade"], "C")

    def test_vulnerable_at_30(self):
        summary = {"catch_rate": 0.30, "total_scenarios": 10, "caught_early": 2,
                   "caught_late": 1, "degraded_pass": 0, "uncaught": 7,
                   "blocked": 0, "mean_propagation_depth": 5.0,
                   "stage_catch_counts": {}, "category_results": {}}
        v = ra.build_report_verdict(summary)
        self.assertEqual(v["recommendation"], "VULNERABLE")
        self.assertEqual(v["hardening_grade"], "D")

    def test_score_to_grade_boundary(self):
        self.assertEqual(ra.score_to_grade(1.0), "A")
        self.assertEqual(ra.score_to_grade(0.90), "A")
        self.assertEqual(ra.score_to_grade(0.89), "B")
        self.assertEqual(ra.score_to_grade(0.75), "B")
        self.assertEqual(ra.score_to_grade(0.74), "C")
        self.assertEqual(ra.score_to_grade(0.50), "C")
        self.assertEqual(ra.score_to_grade(0.49), "D")
        self.assertEqual(ra.score_to_grade(0.25), "D")
        self.assertEqual(ra.score_to_grade(0.24), "F")
        self.assertEqual(ra.score_to_grade(0.0), "F")


# =========================================================================
# 5. Individual Scenario Trace Tests
# =========================================================================

class TestScenarioTraces(unittest.TestCase):

    def setUp(self):
        self.report = make_minimal_report()
        self.by_id = {s["scenario_id"]: s for s in self.report["scenarios"]}

    def test_adv001_caught_at_schema(self):
        s = self.by_id["ADV-001"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "schema")
        self.assertIn("schema", s["propagation_path"]["stages_caught"])

    def test_adv002_caught_at_proof(self):
        s = self.by_id["ADV-002"]
        self.assertIn("proof", s["propagation_path"]["stages_caught"])

    def test_adv003_caught_at_acceptance(self):
        s = self.by_id["ADV-003"]
        self.assertIn("acceptance", s["propagation_path"]["stages_caught"])

    def test_adv004_caught_at_schema(self):
        s = self.by_id["ADV-004"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "schema")

    def test_adv005_caught_at_routing(self):
        s = self.by_id["ADV-005"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "routing")

    def test_adv006_caught_at_schema(self):
        s = self.by_id["ADV-006"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "schema")

    def test_adv009_caught_at_schema(self):
        s = self.by_id["ADV-009"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "schema")

    def test_adv010_caught_at_routing(self):
        s = self.by_id["ADV-010"]
        self.assertEqual(s["propagation_path"]["catch_stage"], "routing")

    def test_all_scenarios_have_duration(self):
        for s in self.report["scenarios"]:
            self.assertIsNotNone(s.get("duration_ms"))
            self.assertGreater(s["duration_ms"], 0)

    def test_no_uncaught_scenarios(self):
        for s in self.report["scenarios"]:
            self.assertFalse(s["propagation_path"]["uncaught"],
                             f"{s['scenario_id']} was uncaught")


# =========================================================================
# 6. Verifier Tests
# =========================================================================

class TestVerifierOnExampleReport(unittest.TestCase):

    def setUp(self):
        self.report = load_example()
        self.schema = load_schema()

    def test_all_checks_pass(self):
        v = va.AdversarialVerifier(self.report, schema=self.schema)
        summary = v.verify_all()
        self.assertTrue(summary["all_pass"],
                        f"Failures: {summary['failures']}")

    def test_1000_plus_checks(self):
        v = va.AdversarialVerifier(self.report, schema=self.schema)
        summary = v.verify_all()
        self.assertGreaterEqual(summary["total_checks"], 1000)

    def test_16_categories(self):
        v = va.AdversarialVerifier(self.report, schema=self.schema)
        summary = v.verify_all()
        self.assertEqual(summary["category_count"], 16)


class TestVerifierOnMinimalReport(unittest.TestCase):

    def setUp(self):
        self.report = make_minimal_report()

    def test_all_checks_pass_without_schema(self):
        v = va.AdversarialVerifier(self.report)
        summary = v.verify_all()
        self.assertTrue(summary["all_pass"],
                        f"Failures: {summary['failures']}")

    def test_15_categories_without_schema(self):
        v = va.AdversarialVerifier(self.report)
        summary = v.verify_all()
        self.assertEqual(summary["category_count"], 15)


class TestVerifierMalformedInputs(unittest.TestCase):

    def test_empty_dict(self):
        v = va.AdversarialVerifier({})
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])
        self.assertGreater(summary["failed"], 0)

    def test_list_report(self):
        v = va.AdversarialVerifier([])
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_null_report(self):
        v = va.AdversarialVerifier(None)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_wrong_version(self):
        report = make_minimal_report()
        report["report_version"] = "2.0.0"
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_missing_scenarios(self):
        report = make_minimal_report()
        del report["scenarios"]
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_tampered_content_hash(self):
        report = make_minimal_report()
        report["meta"]["content_hash"] = "0" * 64
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])
        failures = [f["name"] for f in summary["failures"]]
        self.assertTrue(any("content_hash" in f for f in failures))

    def test_tampered_scenario_hash(self):
        report = make_minimal_report()
        sid = report["scenarios"][0]["scenario_id"]
        report["hash_chain"]["scenario_hashes"][sid] = "f" * 64
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_extra_top_level_key(self):
        report = make_minimal_report()
        report["extra_field"] = True
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_scenario_with_wrong_stage_count(self):
        report = make_minimal_report()
        report["scenarios"][0]["stages"] = report["scenarios"][0]["stages"][:3]
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_invalid_severity(self):
        report = make_minimal_report()
        report["scenarios"][0]["severity"] = "EXTREME"
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_duplicate_scenario_ids(self):
        report = make_minimal_report()
        report["scenarios"][1]["scenario_id"] = report["scenarios"][0]["scenario_id"]
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_invalid_stage_status(self):
        report = make_minimal_report()
        report["scenarios"][0]["stages"][0]["status"] = "INVALID"
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])

    def test_mismatch_catch_rate(self):
        report = make_minimal_report()
        report["propagation_summary"]["catch_rate"] = 0.5
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        self.assertFalse(summary["all_pass"])


# =========================================================================
# 7. Helper Function Tests
# =========================================================================

class TestHelpers(unittest.TestCase):

    def test_sha256_dict_deterministic(self):
        d = {"b": 2, "a": 1}
        h1 = ra.sha256_dict(d)
        h2 = ra.sha256_dict(d)
        self.assertEqual(h1, h2)

    def test_sha256_dict_different_for_different_inputs(self):
        self.assertNotEqual(ra.sha256_dict({"a": 1}), ra.sha256_dict({"a": 2}))

    def test_sha256_dict_key_order_irrelevant(self):
        h1 = ra.sha256_dict({"a": 1, "b": 2})
        h2 = ra.sha256_dict({"b": 2, "a": 1})
        self.assertEqual(h1, h2)

    def test_safe_get_nested(self):
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(ra.safe_get(d, "a", "b", "c"), 42)

    def test_safe_get_missing(self):
        d = {"a": {"b": 1}}
        self.assertIsNone(ra.safe_get(d, "a", "c"))

    def test_safe_get_non_dict(self):
        self.assertIsNone(ra.safe_get("string", "a"))

    def test_load_json_nonexistent(self):
        self.assertIsNone(ra.load_json("/nonexistent/file.json"))

    def test_load_json_none(self):
        self.assertIsNone(ra.load_json(None))


# =========================================================================
# 8. Apply Injection Tests
# =========================================================================

class TestApplyInjection(unittest.TestCase):

    def test_signal_level_mutation(self):
        base = make_signal()
        scenario = {"injection": {"mutated_fields": {"confidence": -0.5},
                                  "target_stage": "schema", "failure_type": "test",
                                  "description": "test"}}
        sig, _, _, _ = ra.apply_injection(base, None, None, None, scenario)
        self.assertEqual(sig["confidence"], -0.5)

    def test_signal_field_removal(self):
        base = make_signal()
        scenario = {"injection": {"mutated_fields": {"direction": None},
                                  "target_stage": "schema", "failure_type": "test",
                                  "description": "test"}}
        sig, _, _, _ = ra.apply_injection(base, None, None, None, scenario)
        self.assertNotIn("direction", sig)

    def test_health_report_mutation(self):
        health = {"composite": {"score": 0.9}}
        scenario = {"injection": {"mutated_fields": {"health_report.composite.score": 0.2},
                                  "target_stage": "trust", "failure_type": "test",
                                  "description": "test"}}
        _, h, _, _ = ra.apply_injection(make_signal(), health, None, None, scenario)
        self.assertEqual(h["composite"]["score"], 0.2)

    def test_trust_eval_mutation(self):
        trust = {"verdict": {"recommendation": "ADOPT"}}
        scenario = {"injection": {"mutated_fields": {"trust_eval.verdict.recommendation": "AVOID"},
                                  "target_stage": "trust", "failure_type": "test",
                                  "description": "test"}}
        _, _, t, _ = ra.apply_injection(make_signal(), None, trust, None, scenario)
        self.assertEqual(t["verdict"]["recommendation"], "AVOID")

    def test_proof_surface_mutation(self):
        proof = {"generated_at": "2025-01-01T00:00:00Z"}
        scenario = {"injection": {"mutated_fields": {"proof_surface.generated_at": "2024-01-01T00:00:00Z"},
                                  "target_stage": "proof", "failure_type": "test",
                                  "description": "test"}}
        _, _, _, p = ra.apply_injection(make_signal(), None, None, proof, scenario)
        self.assertEqual(p["generated_at"], "2024-01-01T00:00:00Z")

    def test_does_not_mutate_original(self):
        base = make_signal()
        orig_confidence = base["confidence"]
        scenario = {"injection": {"mutated_fields": {"confidence": -1.0},
                                  "target_stage": "schema", "failure_type": "test",
                                  "description": "test"}}
        ra.apply_injection(base, None, None, None, scenario)
        self.assertEqual(base["confidence"], orig_confidence)


# =========================================================================
# 9. Propagation Path Tests
# =========================================================================

class TestPropagationPaths(unittest.TestCase):

    def setUp(self):
        self.report = make_minimal_report()

    def test_all_paths_have_6_stages(self):
        for s in self.report["scenarios"]:
            pp = s["propagation_path"]
            total = len(pp["stages_passed"]) + len(pp["stages_caught"])
            self.assertEqual(total, 6, f"{s['scenario_id']}: {total} != 6")

    def test_no_stage_overlap(self):
        for s in self.report["scenarios"]:
            pp = s["propagation_path"]
            overlap = set(pp["stages_passed"]) & set(pp["stages_caught"])
            self.assertEqual(len(overlap), 0, f"{s['scenario_id']}: overlap {overlap}")

    def test_depth_equals_passed_count(self):
        for s in self.report["scenarios"]:
            pp = s["propagation_path"]
            self.assertEqual(pp["propagation_depth"], len(pp["stages_passed"]),
                             f"{s['scenario_id']}: depth mismatch")

    def test_catch_stage_in_caught_list(self):
        for s in self.report["scenarios"]:
            pp = s["propagation_path"]
            if pp["catch_stage"]:
                self.assertIn(pp["catch_stage"], pp["stages_caught"],
                              f"{s['scenario_id']}: catch_stage not in stages_caught")


# =========================================================================
# 10. Format & CLI Tests
# =========================================================================

class TestFormatSummary(unittest.TestCase):

    def test_format_returns_string(self):
        report = make_minimal_report()
        text = ra.format_summary(report)
        self.assertIsInstance(text, str)

    def test_format_contains_verdict(self):
        report = make_minimal_report()
        text = ra.format_summary(report)
        self.assertIn("HARDENED", text)

    def test_format_contains_all_scenario_ids(self):
        report = make_minimal_report()
        text = ra.format_summary(report)
        for s in report["scenarios"]:
            self.assertIn(s["scenario_id"], text)

    def test_format_contains_catch_rate(self):
        report = make_minimal_report()
        text = ra.format_summary(report)
        self.assertIn("100%", text)


class TestVerifierFormat(unittest.TestCase):

    def test_format_verification_returns_string(self):
        report = make_minimal_report()
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        text = va.format_verification(summary)
        self.assertIsInstance(text, str)
        self.assertIn("VERIFIED", text)

    def test_format_shows_categories(self):
        report = make_minimal_report()
        v = va.AdversarialVerifier(report)
        summary = v.verify_all()
        text = va.format_verification(summary)
        self.assertIn("structure", text)
        self.assertIn("hash_chain", text)


class TestCLIIntegration(unittest.TestCase):

    def test_replay_cli_runs(self):
        result = subprocess.run(
            [sys.executable, "replay_adversarial.py", "--summary"],
            capture_output=True, text=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("HARDENED", result.stdout)

    def test_replay_cli_json_output(self):
        result = subprocess.run(
            [sys.executable, "replay_adversarial.py", "--json"],
            capture_output=True, text=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.assertEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertIn("verdict", report)

    def test_verify_cli_runs(self):
        result = subprocess.run(
            [sys.executable, "verify_adversarial.py",
             "examples/adversarial_report.json",
             "--schema", "adversarial_integration_schema.json"],
            capture_output=True, text=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("VERIFIED", result.stdout)

    def test_verify_cli_json_output(self):
        result = subprocess.run(
            [sys.executable, "verify_adversarial.py",
             "examples/adversarial_report.json", "--json"],
            capture_output=True, text=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.assertEqual(result.returncode, 0)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["all_pass"])


# =========================================================================
# 11. Edge Case & Regression Tests
# =========================================================================

class TestEdgeCases(unittest.TestCase):

    def test_regime_context_string_neutral(self):
        sig = make_signal(regime_context="NEUTRAL")
        issues = ra.simulate_schema_stage(sig)
        self.assertFalse(any("action_regime_contradiction" in i for i in issues))

    def test_regime_context_dict_neutral(self):
        sig = make_signal(regime_context={"regime_id": "NEUTRAL", "regime_confidence": 0.9})
        issues = ra.simulate_routing_stage(sig)
        self.assertFalse(any("unknown_regime" in i for i in issues))

    def test_confidence_exactly_zero(self):
        sig = make_signal(confidence=0.0)
        schema_issues = ra.simulate_schema_stage(sig)
        self.assertFalse(any("confidence_out_of_bounds" in i for i in schema_issues))
        routing_issues = ra.simulate_routing_stage(sig)
        self.assertTrue(any("below_confidence_gate" in i for i in routing_issues))

    def test_confidence_exactly_one(self):
        sig = make_signal(confidence=1.0)
        issues = ra.simulate_schema_stage(sig)
        self.assertFalse(any("confidence_out_of_bounds" in i for i in issues))

    def test_empty_string_symbol(self):
        sig = make_signal(symbol="")
        routing_issues = ra.simulate_routing_stage(sig)
        # Empty string = not in known symbols, but won't match
        self.assertFalse(any("unknown_symbol:" in i for i in routing_issues))

    def test_all_known_symbols_pass_routing(self):
        for sym in ["BTC", "ETH", "SOL", "LINK"]:
            sig = make_signal(symbol=sym, action="INVERT" if sym == "SOL" else "EXECUTE")
            issues = ra.simulate_routing_stage(sig)
            self.assertFalse(any("unknown_symbol" in i for i in issues),
                             f"{sym} flagged as unknown")

    def test_build_report_deterministic_structure(self):
        now = datetime(2025, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
        r1 = ra.build_adversarial_report({}, now=now)
        r2 = ra.build_adversarial_report({}, now=now)
        # Structure should match (same scenario count, same verdict)
        self.assertEqual(r1["verdict"]["recommendation"], r2["verdict"]["recommendation"])
        self.assertEqual(len(r1["scenarios"]), len(r2["scenarios"]))
        self.assertEqual(r1["meta"]["report_id"], r2["meta"]["report_id"])
        # Note: content_hash may differ due to datetime.now() in define_scenarios()

    def test_verifier_build_summary_structure(self):
        v = va.AdversarialVerifier(make_minimal_report())
        summary = v.verify_all()
        self.assertIn("total_checks", summary)
        self.assertIn("passed", summary)
        self.assertIn("failed", summary)
        self.assertIn("pass_rate", summary)
        self.assertIn("all_pass", summary)
        self.assertIn("categories", summary)
        self.assertIn("failures", summary)


# =========================================================================
# Run
# =========================================================================

if __name__ == "__main__":
    unittest.main()
