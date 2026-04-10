#!/usr/bin/env python3
"""
Zero-trust verifier for Adversarial Integration Replay reports.

Validates structure, scenario completeness, propagation path consistency,
verdict recomputation, hash chain integrity, and cross-scenario coherence.

Zero external dependencies — Python 3.8+ stdlib only.

Usage:
    python3 verify_adversarial.py adversarial_report.json
    python3 verify_adversarial.py adversarial_report.json --json
    python3 verify_adversarial.py adversarial_report.json --schema adversarial_integration_schema.json
"""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone


# =========================================================================
# Constants (must match replay_adversarial.py)
# =========================================================================

REPORT_VERSION = "1.0.0"

REQUIRED_TOP_LEVEL = [
    "report_version", "meta", "pipeline_config", "scenarios",
    "propagation_summary", "verdict", "hash_chain", "limitations",
]

REQUIRED_STAGES = ["schema", "routing", "resolution", "proof", "trust", "acceptance"]

VALID_STAGE_STATUSES = ["PASS", "CAUGHT", "DEGRADED", "BYPASSED", "NOT_APPLICABLE"]
VALID_FINAL_VERDICTS = ["CAUGHT_EARLY", "CAUGHT_LATE", "DEGRADED_PASS", "UNCAUGHT", "BLOCKED"]
VALID_REPORT_VERDICTS = ["HARDENED", "MOSTLY_HARDENED", "GAPS_FOUND", "VULNERABLE"]
VALID_GRADES = ["A", "B", "C", "D", "F"]
VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
VALID_BIAS_DIRECTIONS = ["OVERSTATED_HARDENING", "UNDERSTATED_HARDENING", "INDETERMINATE"]

GRADE_THRESHOLDS = {"A": 0.90, "B": 0.75, "C": 0.50, "D": 0.25, "F": 0.0}
VERDICT_THRESHOLDS = {"HARDENED": 1.0, "MOSTLY_HARDENED": 0.75, "GAPS_FOUND": 0.50, "VULNERABLE": 0.0}


# =========================================================================
# Verifier
# =========================================================================

class AdversarialVerifier:
    def __init__(self, report, schema=None):
        self.report = report
        self.schema = schema
        self.results = []
        self.categories = {}

    def _record(self, category, name, passed, detail):
        entry = {"category": category, "name": name, "passed": passed, "detail": detail}
        self.results.append(entry)
        self.categories.setdefault(category, []).append(entry)
        return passed

    # --- Category 1: Structure ---
    def verify_structure(self):
        cat = "structure"
        r = self.report
        self._record(cat, "report_is_dict", isinstance(r, dict), f"Type: {type(r).__name__}")
        if not isinstance(r, dict):
            return
        for key in REQUIRED_TOP_LEVEL:
            self._record(cat, f"has_{key}", key in r, f"'{key}': {'present' if key in r else 'MISSING'}")
        extra = set(r.keys()) - set(REQUIRED_TOP_LEVEL)
        self._record(cat, "no_extra_keys", len(extra) == 0,
                     f"Extra: {sorted(extra)}" if extra else "No extra keys")

    # --- Category 2: Version ---
    def verify_version(self):
        cat = "version"
        if not isinstance(self.report, dict):
            return
        rv = self.report.get("report_version")
        self._record(cat, "report_version_present", rv is not None, f"report_version: {rv}")
        self._record(cat, "report_version_correct", rv == REPORT_VERSION, f"Expected {REPORT_VERSION}, got {rv}")
        gv = (self.report.get("meta") or {}).get("generator_version")
        self._record(cat, "generator_version_semver",
                     isinstance(gv, str) and bool(re.match(r"^\d+\.\d+\.\d+$", gv or "")),
                     f"generator_version: {gv}")

    # --- Category 3: Meta ---
    def verify_meta(self):
        cat = "meta"
        if not isinstance(self.report, dict):
            return
        meta = self.report.get("meta", {})
        for field in ["report_id", "generated_at", "generator_version", "content_hash"]:
            self._record(cat, f"has_{field}", field in meta, f"meta.{field}: {'present' if field in meta else 'MISSING'}")
        rid = meta.get("report_id", "")
        self._record(cat, "report_id_format", bool(re.match(r"^ADV-\d{8}T\d{6}Z$", rid)), f"report_id: {rid}")
        ch = meta.get("content_hash") or ""
        ch_valid = isinstance(ch, str) and bool(re.match(r"^[0-9a-f]{64}$", ch))
        self._record(cat, "content_hash_format", ch_valid, f"content_hash: {'valid' if ch_valid else 'INVALID'}")
        gen = meta.get("generated_at", "")
        parseable = False
        try:
            datetime.fromisoformat(gen.replace("Z", "+00:00"))
            parseable = True
        except (ValueError, TypeError, AttributeError):
            pass
        self._record(cat, "generated_at_parseable", parseable, f"generated_at: {gen}")

    # --- Category 4: Pipeline Config ---
    def verify_pipeline_config(self):
        cat = "pipeline_config"
        if not isinstance(self.report, dict):
            return
        pc = self.report.get("pipeline_config", {})
        self._record(cat, "pipeline_config_is_dict", isinstance(pc, dict), f"Type: {type(pc).__name__}")
        if not isinstance(pc, dict):
            return
        stages = pc.get("stages", [])
        self._record(cat, "has_stages", isinstance(stages, list) and len(stages) >= 6,
                     f"Stage count: {len(stages) if isinstance(stages, list) else 0}")
        sc = pc.get("stage_count")
        self._record(cat, "stage_count_matches", sc == len(stages) if isinstance(stages, list) else False,
                     f"Declared: {sc}, Actual: {len(stages) if isinstance(stages, list) else 0}")
        # Validate each stage
        if isinstance(stages, list):
            stage_ids = []
            for i, s in enumerate(stages):
                if not isinstance(s, dict):
                    self._record(cat, f"stage_{i}_is_dict", False, f"stages[{i}] not a dict")
                    continue
                for field in ["stage_id", "stage_name", "protocol", "order"]:
                    self._record(cat, f"stage_{i}_has_{field}", field in s, f"stages[{i}].{field}")
                sid = s.get("stage_id")
                stage_ids.append(sid)
                self._record(cat, f"stage_{i}_order_correct", s.get("order") == i + 1,
                             f"stages[{i}].order: {s.get('order')}, expected: {i+1}")
            # All required stages present
            for sid in REQUIRED_STAGES:
                self._record(cat, f"has_stage_{sid}", sid in stage_ids,
                             f"Stage '{sid}': {'present' if sid in stage_ids else 'MISSING'}")

    # --- Category 5: Scenarios Structure ---
    def verify_scenarios_structure(self):
        cat = "scenarios_structure"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        self._record(cat, "scenarios_is_list", isinstance(scenarios, list), f"Type: {type(scenarios).__name__}")
        self._record(cat, "minimum_scenarios", isinstance(scenarios, list) and len(scenarios) >= 8,
                     f"Count: {len(scenarios) if isinstance(scenarios, list) else 0}")
        if not isinstance(scenarios, list):
            return
        ids = []
        for i, s in enumerate(scenarios):
            if not isinstance(s, dict):
                self._record(cat, f"scenario_{i}_is_dict", False, f"scenarios[{i}] not a dict")
                continue
            for field in ["scenario_id", "scenario_name", "category", "injection",
                          "stages", "propagation_path", "final_verdict", "correct"]:
                self._record(cat, f"scenario_{i}_has_{field}", field in s,
                             f"scenarios[{i}].{field}: {'present' if field in s else 'MISSING'}")
            sid = s.get("scenario_id")
            ids.append(sid)
            sev = s.get("severity")
            if sev is not None:
                self._record(cat, f"scenario_{i}_severity_valid", sev in VALID_SEVERITIES,
                             f"scenarios[{i}].severity: {sev}")
            self._record(cat, f"scenario_{i}_correct_is_bool",
                         isinstance(s.get("correct"), bool),
                         f"scenarios[{i}].correct: {s.get('correct')}")
        # Unique IDs
        self._record(cat, "scenario_ids_unique", len(ids) == len(set(ids)),
                     f"IDs: {len(ids)}, Unique: {len(set(ids))}")

    # --- Category 6: Injection Validation ---
    def verify_injections(self):
        cat = "injections"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        if not isinstance(scenarios, list):
            return
        for i, s in enumerate(scenarios):
            if not isinstance(s, dict):
                continue
            inj = s.get("injection", {})
            if not isinstance(inj, dict):
                self._record(cat, f"scenario_{i}_injection_dict", False, "injection not a dict")
                continue
            for field in ["target_stage", "failure_type", "description", "mutated_fields"]:
                self._record(cat, f"scenario_{i}_inj_has_{field}", field in inj,
                             f"injection.{field}: {'present' if field in inj else 'MISSING'}")
            ts = inj.get("target_stage")
            self._record(cat, f"scenario_{i}_target_stage_valid",
                         ts in REQUIRED_STAGES,
                         f"target_stage: {ts}")
            mf = inj.get("mutated_fields")
            self._record(cat, f"scenario_{i}_mutated_fields_dict",
                         isinstance(mf, dict),
                         f"mutated_fields type: {type(mf).__name__}")
            desc = inj.get("description", "")
            self._record(cat, f"scenario_{i}_description_non_empty",
                         isinstance(desc, str) and len(desc) > 10,
                         f"description length: {len(desc) if isinstance(desc, str) else 0}")

    # --- Category 7: Stage Results ---
    def verify_stage_results(self):
        cat = "stage_results"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        if not isinstance(scenarios, list):
            return
        for i, s in enumerate(scenarios):
            if not isinstance(s, dict):
                continue
            stages = s.get("stages", [])
            self._record(cat, f"scenario_{i}_has_6_stages",
                         isinstance(stages, list) and len(stages) >= 6,
                         f"Stage count: {len(stages) if isinstance(stages, list) else 0}")
            if not isinstance(stages, list):
                continue
            for j, st in enumerate(stages):
                if not isinstance(st, dict):
                    continue
                for field in ["stage_id", "status", "caught", "detail"]:
                    self._record(cat, f"scenario_{i}_stage_{j}_has_{field}",
                                 field in st,
                                 f"stages[{j}].{field}")
                status = st.get("status")
                self._record(cat, f"scenario_{i}_stage_{j}_status_valid",
                             status in VALID_STAGE_STATUSES,
                             f"stages[{j}].status: {status}")
                caught = st.get("caught")
                self._record(cat, f"scenario_{i}_stage_{j}_caught_bool",
                             isinstance(caught, bool),
                             f"stages[{j}].caught: {caught}")
                # Status-caught consistency
                if status == "PASS":
                    self._record(cat, f"scenario_{i}_stage_{j}_pass_not_caught",
                                 caught is False,
                                 f"PASS but caught={caught}")
                elif status in ("CAUGHT", "DEGRADED"):
                    self._record(cat, f"scenario_{i}_stage_{j}_caught_flagged",
                                 caught is True,
                                 f"{status} but caught={caught}")

    # --- Category 8: Propagation Paths ---
    def verify_propagation_paths(self):
        cat = "propagation_paths"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        if not isinstance(scenarios, list):
            return
        for i, s in enumerate(scenarios):
            if not isinstance(s, dict):
                continue
            pp = s.get("propagation_path", {})
            if not isinstance(pp, dict):
                self._record(cat, f"scenario_{i}_path_dict", False, "Not a dict")
                continue
            for field in ["injection_stage", "catch_stage", "stages_passed",
                          "stages_caught", "propagation_depth", "uncaught"]:
                self._record(cat, f"scenario_{i}_has_{field}", field in pp,
                             f"propagation_path.{field}")
            # Injection stage valid
            inj_stage = pp.get("injection_stage")
            self._record(cat, f"scenario_{i}_inj_stage_valid",
                         inj_stage in REQUIRED_STAGES,
                         f"injection_stage: {inj_stage}")
            # Catch stage valid or null
            cs = pp.get("catch_stage")
            self._record(cat, f"scenario_{i}_catch_stage_valid",
                         cs is None or cs in REQUIRED_STAGES,
                         f"catch_stage: {cs}")
            # stages_passed + stages_caught = all stages
            sp = pp.get("stages_passed", [])
            sc = pp.get("stages_caught", [])
            self._record(cat, f"scenario_{i}_stages_complete",
                         len(sp) + len(sc) == 6,
                         f"passed={len(sp)}, caught={len(sc)}, total={len(sp)+len(sc)}")
            # No overlap
            overlap = set(sp) & set(sc)
            self._record(cat, f"scenario_{i}_no_overlap",
                         len(overlap) == 0,
                         f"Overlap: {sorted(overlap)}" if overlap else "No overlap")
            # Depth matches stages_passed count
            depth = pp.get("propagation_depth", -1)
            self._record(cat, f"scenario_{i}_depth_matches_passed",
                         depth == len(sp),
                         f"depth={depth}, len(passed)={len(sp)}")
            # Uncaught consistency
            uncaught = pp.get("uncaught")
            self._record(cat, f"scenario_{i}_uncaught_consistent",
                         uncaught == (len(sc) == 0),
                         f"uncaught={uncaught}, caught_count={len(sc)}")
            # catch_stage is first in stages_caught
            if sc and cs:
                self._record(cat, f"scenario_{i}_catch_stage_is_first",
                             sc[0] == cs,
                             f"First caught: {sc[0]}, catch_stage: {cs}")
            # Cross-check with stage results
            stages = s.get("stages", [])
            if isinstance(stages, list):
                result_caught = [st["stage_id"] for st in stages
                                 if isinstance(st, dict) and st.get("caught")]
                result_passed = [st["stage_id"] for st in stages
                                 if isinstance(st, dict) and not st.get("caught")]
                self._record(cat, f"scenario_{i}_path_matches_results",
                             set(result_caught) == set(sc) and set(result_passed) == set(sp),
                             f"Path matches stage results: {set(result_caught) == set(sc)}")

    # --- Category 9: Final Verdicts ---
    def verify_final_verdicts(self):
        cat = "final_verdicts"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        if not isinstance(scenarios, list):
            return
        for i, s in enumerate(scenarios):
            if not isinstance(s, dict):
                continue
            fv = s.get("final_verdict", {})
            if not isinstance(fv, dict):
                self._record(cat, f"scenario_{i}_verdict_dict", False, "Not a dict")
                continue
            for field in ["recommendation", "rationale"]:
                self._record(cat, f"scenario_{i}_has_{field}", field in fv,
                             f"final_verdict.{field}")
            rec = fv.get("recommendation")
            self._record(cat, f"scenario_{i}_recommendation_valid",
                         rec in VALID_FINAL_VERDICTS,
                         f"recommendation: {rec}")
            rat = fv.get("rationale", "")
            self._record(cat, f"scenario_{i}_rationale_non_empty",
                         isinstance(rat, str) and len(rat) > 5,
                         f"rationale length: {len(rat) if isinstance(rat, str) else 0}")
            # Correct flag consistency
            correct = s.get("correct")
            pp = s.get("propagation_path", {})
            uncaught = pp.get("uncaught", True)
            if isinstance(correct, bool):
                self._record(cat, f"scenario_{i}_correct_matches_caught",
                             correct == (not uncaught),
                             f"correct={correct}, uncaught={uncaught}")
            # UNCAUGHT should have null catch_stage
            if rec == "UNCAUGHT":
                cs = pp.get("catch_stage")
                self._record(cat, f"scenario_{i}_uncaught_no_catch",
                             cs is None,
                             f"UNCAUGHT with catch_stage={cs}")

    # --- Category 10: Propagation Summary ---
    def verify_propagation_summary(self):
        cat = "propagation_summary"
        if not isinstance(self.report, dict):
            return
        ps = self.report.get("propagation_summary", {})
        scenarios = self.report.get("scenarios", [])
        self._record(cat, "summary_is_dict", isinstance(ps, dict), f"Type: {type(ps).__name__}")
        if not isinstance(ps, dict) or not isinstance(scenarios, list):
            return
        for field in ["total_scenarios", "caught_early", "caught_late", "degraded_pass",
                      "uncaught", "blocked", "catch_rate", "mean_propagation_depth",
                      "stage_catch_counts", "category_results"]:
            self._record(cat, f"has_{field}", field in ps, f"{field}: {'present' if field in ps else 'MISSING'}")
        # Total matches
        self._record(cat, "total_matches", ps.get("total_scenarios") == len(scenarios),
                     f"Declared: {ps.get('total_scenarios')}, Actual: {len(scenarios)}")
        # Recompute catch counts
        caught_early = sum(1 for s in scenarios if isinstance(s, dict) and
                           s.get("final_verdict", {}).get("recommendation") == "CAUGHT_EARLY")
        caught_late = sum(1 for s in scenarios if isinstance(s, dict) and
                          s.get("final_verdict", {}).get("recommendation") == "CAUGHT_LATE")
        degraded = sum(1 for s in scenarios if isinstance(s, dict) and
                       s.get("final_verdict", {}).get("recommendation") == "DEGRADED_PASS")
        uncaught = sum(1 for s in scenarios if isinstance(s, dict) and
                       s.get("final_verdict", {}).get("recommendation") == "UNCAUGHT")
        self._record(cat, "caught_early_recomputed", ps.get("caught_early") == caught_early,
                     f"Reported: {ps.get('caught_early')}, Recomputed: {caught_early}")
        self._record(cat, "caught_late_recomputed", ps.get("caught_late") == caught_late,
                     f"Reported: {ps.get('caught_late')}, Recomputed: {caught_late}")
        self._record(cat, "degraded_recomputed", ps.get("degraded_pass") == degraded,
                     f"Reported: {ps.get('degraded_pass')}, Recomputed: {degraded}")
        self._record(cat, "uncaught_recomputed", ps.get("uncaught") == uncaught,
                     f"Reported: {ps.get('uncaught')}, Recomputed: {uncaught}")
        # Catch rate recomputation
        total = len(scenarios)
        expected_rate = round((total - uncaught) / total, 4) if total > 0 else 0.0
        self._record(cat, "catch_rate_recomputed",
                     abs((ps.get("catch_rate", -1)) - expected_rate) < 0.01,
                     f"Reported: {ps.get('catch_rate')}, Recomputed: {expected_rate}")
        # Mean depth recomputation
        depths = [s.get("propagation_path", {}).get("propagation_depth", 0)
                  for s in scenarios if isinstance(s, dict)]
        expected_mean = round(sum(depths) / len(depths), 2) if depths else 0
        self._record(cat, "mean_depth_recomputed",
                     abs(ps.get("mean_propagation_depth", -1) - expected_mean) < 0.1,
                     f"Reported: {ps.get('mean_propagation_depth')}, Recomputed: {expected_mean}")
        # Stage catch counts
        scc = ps.get("stage_catch_counts", {})
        recomputed_scc = {}
        for s in scenarios:
            if not isinstance(s, dict):
                continue
            for sid in s.get("propagation_path", {}).get("stages_caught", []):
                recomputed_scc[sid] = recomputed_scc.get(sid, 0) + 1
        self._record(cat, "stage_catch_counts_match",
                     scc == recomputed_scc,
                     f"Reported: {scc}, Recomputed: {recomputed_scc}")
        # Category results
        cr = ps.get("category_results", {})
        recomputed_cr = {}
        for s in scenarios:
            if not isinstance(s, dict):
                continue
            c = s.get("category")
            if c not in recomputed_cr:
                recomputed_cr[c] = {"total": 0, "caught": 0, "uncaught": 0}
            recomputed_cr[c]["total"] += 1
            if s.get("correct"):
                recomputed_cr[c]["caught"] += 1
            else:
                recomputed_cr[c]["uncaught"] += 1
        self._record(cat, "category_results_match", cr == recomputed_cr,
                     f"Categories match: {cr == recomputed_cr}")

    # --- Category 11: Report Verdict ---
    def verify_report_verdict(self):
        cat = "report_verdict"
        if not isinstance(self.report, dict):
            return
        v = self.report.get("verdict", {})
        ps = self.report.get("propagation_summary", {})
        self._record(cat, "verdict_is_dict", isinstance(v, dict), f"Type: {type(v).__name__}")
        if not isinstance(v, dict):
            return
        for field in ["recommendation", "hardening_grade", "catch_rate", "rationale"]:
            self._record(cat, f"has_{field}", field in v, f"verdict.{field}")
        rec = v.get("recommendation")
        self._record(cat, "recommendation_valid", rec in VALID_REPORT_VERDICTS, f"recommendation: {rec}")
        gr = v.get("hardening_grade")
        self._record(cat, "grade_valid", gr in VALID_GRADES, f"grade: {gr}")
        cr = v.get("catch_rate")
        self._record(cat, "catch_rate_bounded",
                     isinstance(cr, (int, float)) and 0 <= cr <= 1, f"catch_rate: {cr}")
        # Recompute recommendation
        if isinstance(cr, (int, float)):
            if cr >= VERDICT_THRESHOLDS["HARDENED"]:
                expected_rec = "HARDENED"
            elif cr >= VERDICT_THRESHOLDS["MOSTLY_HARDENED"]:
                expected_rec = "MOSTLY_HARDENED"
            elif cr >= VERDICT_THRESHOLDS["GAPS_FOUND"]:
                expected_rec = "GAPS_FOUND"
            else:
                expected_rec = "VULNERABLE"
            self._record(cat, "recommendation_recomputed", rec == expected_rec,
                         f"Reported: {rec}, Recomputed: {expected_rec}")
        # Grade recomputation
        if isinstance(cr, (int, float)):
            expected_grade = "F"
            for g in ["A", "B", "C", "D"]:
                if cr >= GRADE_THRESHOLDS[g]:
                    expected_grade = g
                    break
            self._record(cat, "grade_recomputed", gr == expected_grade,
                         f"Reported: {gr}, Recomputed: {expected_grade}")
        # Catch rate matches summary
        summary_cr = ps.get("catch_rate") if isinstance(ps, dict) else None
        if summary_cr is not None:
            self._record(cat, "catch_rate_matches_summary",
                         abs((cr or 0) - summary_cr) < 0.01,
                         f"Verdict: {cr}, Summary: {summary_cr}")
        # Verdict thresholds present
        vt = v.get("verdict_thresholds", {})
        if isinstance(vt, dict):
            for label, expected in VERDICT_THRESHOLDS.items():
                self._record(cat, f"threshold_{label}", vt.get(label) == expected,
                             f"{label}: {vt.get(label)}")
        # Rationale non-empty
        rat = v.get("rationale", "")
        self._record(cat, "rationale_non_empty",
                     isinstance(rat, str) and len(rat) > 10, f"rationale length: {len(rat) if isinstance(rat, str) else 0}")

    # --- Category 12: Hash Chain ---
    def verify_hash_chain(self):
        cat = "hash_chain"
        if not isinstance(self.report, dict):
            return
        hc = self.report.get("hash_chain", {})
        self._record(cat, "hash_chain_is_dict", isinstance(hc, dict), f"Type: {type(hc).__name__}")
        if not isinstance(hc, dict):
            return
        for field in ["algorithm", "report_hash", "previous_report_hash", "chain_length"]:
            self._record(cat, f"has_{field}", field in hc, f"hash_chain.{field}")
        self._record(cat, "algorithm_sha256", hc.get("algorithm") == "SHA-256",
                     f"algorithm: {hc.get('algorithm')}")
        rh = hc.get("report_hash")
        meta_ch = (self.report.get("meta") or {}).get("content_hash")
        self._record(cat, "report_hash_matches_content_hash", rh == meta_ch,
                     f"report_hash={rh}, content_hash={meta_ch}")
        rh_valid = isinstance(rh, str) and bool(re.match(r"^[0-9a-f]{64}$", rh or ""))
        self._record(cat, "report_hash_format", rh_valid, "report_hash format valid")
        cl = hc.get("chain_length")
        self._record(cat, "chain_length_positive", isinstance(cl, int) and cl >= 1, f"chain_length: {cl}")
        # Scenario hashes
        sh = hc.get("scenario_hashes", {})
        if isinstance(sh, dict):
            scenarios = self.report.get("scenarios", [])
            scenario_ids = [s.get("scenario_id") for s in scenarios if isinstance(s, dict)]
            for sid in scenario_ids:
                h = sh.get(sid)
                self._record(cat, f"scenario_hash_{sid}_present", h is not None, f"{sid}: {'present' if h else 'MISSING'}")
                if h:
                    self._record(cat, f"scenario_hash_{sid}_format",
                                 bool(re.match(r"^[0-9a-f]{64}$", h)),
                                 f"{sid}: {'valid' if re.match(r'^[0-9a-f]{64}$', h) else 'INVALID'}")
            # Verify scenario hashes
            for s in scenarios:
                if not isinstance(s, dict):
                    continue
                sid = s.get("scenario_id")
                expected_hash = hashlib.sha256(
                    json.dumps(s, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                actual_hash = sh.get(sid)
                self._record(cat, f"scenario_hash_{sid}_recomputed",
                             actual_hash == expected_hash,
                             f"{sid}: match={actual_hash == expected_hash}")

    # --- Category 13: Content Hash Integrity ---
    def verify_content_hash(self):
        cat = "content_hash_integrity"
        if not isinstance(self.report, dict):
            return
        meta_ch = (self.report.get("meta") or {}).get("content_hash")
        if not meta_ch:
            self._record(cat, "content_hash_present", False, "No content hash")
            return
        body = {}
        for key in ["report_version", "pipeline_config", "scenarios",
                     "propagation_summary", "verdict", "limitations"]:
            if key in self.report:
                body[key] = self.report[key]
        recomputed = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self._record(cat, "content_hash_recomputed", meta_ch == recomputed,
                     f"Reported: {meta_ch[:16]}..., Recomputed: {recomputed[:16]}...")

    # --- Category 14: Limitations ---
    def verify_limitations(self):
        cat = "limitations"
        if not isinstance(self.report, dict):
            return
        lim = self.report.get("limitations", {})
        self._record(cat, "limitations_is_dict", isinstance(lim, dict), f"Type: {type(lim).__name__}")
        if not isinstance(lim, dict):
            return
        items = lim.get("items", [])
        self._record(cat, "has_items", isinstance(items, list) and len(items) >= 1,
                     f"Count: {len(items) if isinstance(items, list) else 0}")
        for i, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            for field in ["id", "description", "bias_direction", "bias_magnitude"]:
                self._record(cat, f"item_{i}_has_{field}", field in item,
                             f"items[{i}].{field}")
            bd = item.get("bias_direction")
            self._record(cat, f"item_{i}_bias_valid", bd in VALID_BIAS_DIRECTIONS,
                         f"items[{i}].bias_direction: {bd}")
            lid = item.get("id", "")
            self._record(cat, f"item_{i}_id_format",
                         isinstance(lid, str) and lid == lid.upper() and len(lid) > 3,
                         f"items[{i}].id: {lid}")
        ids = [i.get("id") for i in items if isinstance(i, dict)]
        self._record(cat, "ids_unique", len(ids) == len(set(ids)), f"IDs unique: {len(ids) == len(set(ids))}")
        # Must include SIMULATED_STAGES
        self._record(cat, "has_simulated_stages_disclosure",
                     "SIMULATED_STAGES" in ids,
                     f"SIMULATED_STAGES: {'present' if 'SIMULATED_STAGES' in ids else 'MISSING'}")

    # --- Category 15: Cross-Consistency ---
    def verify_cross_consistency(self):
        cat = "cross_consistency"
        if not isinstance(self.report, dict):
            return
        scenarios = self.report.get("scenarios", [])
        ps = self.report.get("propagation_summary", {})
        v = self.report.get("verdict", {})
        if not isinstance(scenarios, list):
            return
        # All scenarios have correct=True iff catch_rate=1.0
        all_correct = all(s.get("correct") for s in scenarios if isinstance(s, dict))
        cr = v.get("catch_rate", 0)
        self._record(cat, "all_correct_iff_full_catch",
                     all_correct == (cr == 1.0),
                     f"all_correct={all_correct}, catch_rate={cr}")
        # HARDENED iff catch_rate == 1.0
        rec = v.get("recommendation")
        if cr == 1.0:
            self._record(cat, "hardened_at_full_catch", rec == "HARDENED",
                         f"catch_rate=1.0 but verdict={rec}")
        # Category count matches unique categories
        cats_in_scenarios = set(s.get("category") for s in scenarios if isinstance(s, dict))
        cats_in_summary = set((ps.get("category_results") or {}).keys())
        self._record(cat, "categories_match",
                     cats_in_scenarios == cats_in_summary,
                     f"Scenarios: {sorted(cats_in_scenarios)}, Summary: {sorted(cats_in_summary)}")
        # Hash chain report_hash matches meta content_hash
        hc = self.report.get("hash_chain", {})
        meta = self.report.get("meta", {})
        self._record(cat, "hash_chain_meta_consistent",
                     hc.get("report_hash") == meta.get("content_hash"),
                     "hash_chain.report_hash == meta.content_hash")
        # At least 8 scenarios
        self._record(cat, "minimum_8_scenarios",
                     len(scenarios) >= 8, f"Scenarios: {len(scenarios)}")
        # At least 5 distinct categories
        self._record(cat, "minimum_5_categories",
                     len(cats_in_scenarios) >= 5,
                     f"Distinct categories: {len(cats_in_scenarios)}")

    # --- Category 16: Schema Validation ---
    def verify_schema(self):
        if not self.schema or not isinstance(self.report, dict):
            return
        cat = "schema_validation"
        required = self.schema.get("required", [])
        for r in required:
            self._record(cat, f"schema_required_{r}", r in self.report,
                         f"Required '{r}': {'present' if r in self.report else 'MISSING'}")
        if self.schema.get("additionalProperties") is False:
            allowed = set(self.schema.get("properties", {}).keys())
            extra = set(self.report.keys()) - allowed
            self._record(cat, "no_extra_properties", len(extra) == 0,
                         f"Extra: {sorted(extra)}" if extra else "No extras")
        # Scenario $ref validation
        defs = self.schema.get("$defs", {})
        scenario_def = defs.get("scenario", {})
        scenario_required = scenario_def.get("required", [])
        for i, s in enumerate(self.report.get("scenarios", [])):
            if not isinstance(s, dict):
                continue
            for field in scenario_required:
                self._record(cat, f"schema_scenario_{i}_has_{field}",
                             field in s, f"scenarios[{i}].{field}")

    # --- Run All ---
    def verify_all(self):
        self.verify_structure()
        self.verify_version()
        self.verify_meta()
        self.verify_pipeline_config()
        self.verify_scenarios_structure()
        self.verify_injections()
        self.verify_stage_results()
        self.verify_propagation_paths()
        self.verify_final_verdicts()
        self.verify_propagation_summary()
        self.verify_report_verdict()
        self.verify_hash_chain()
        self.verify_content_hash()
        self.verify_limitations()
        self.verify_cross_consistency()
        self.verify_schema()
        return self.build_summary()

    def build_summary(self):
        total = len(self.results)
        passed = sum(1 for r in self.results if r["passed"])
        cat_summary = {}
        for cat, entries in self.categories.items():
            cp = sum(1 for e in entries if e["passed"])
            ct = len(entries)
            cat_summary[cat] = {"passed": cp, "total": ct, "all_pass": cp == ct}
        failures = [r for r in self.results if not r["passed"]]
        return {
            "total_checks": total,
            "passed": passed,
            "failed": total - passed,
            "pass_rate": round(passed / total, 4) if total > 0 else 0.0,
            "all_pass": total - passed == 0,
            "categories": cat_summary,
            "category_count": len(cat_summary),
            "failures": failures,
        }


# =========================================================================
# CLI
# =========================================================================

def format_verification(summary):
    lines = []
    lines.append("=" * 64)
    lines.append("  Adversarial Integration Verification Report")
    lines.append("=" * 64)
    lines.append(f"\n  Total checks:  {summary['total_checks']}")
    lines.append(f"  Passed:        {summary['passed']}")
    lines.append(f"  Failed:        {summary['failed']}")
    lines.append(f"  Pass rate:     {summary['pass_rate']:.1%}")
    lines.append(f"  Categories:    {summary['category_count']}\n")
    lines.append("  --- Category Results ---")
    for cat, info in sorted(summary["categories"].items()):
        icon = "[+]" if info["all_pass"] else "[!]"
        lines.append(f"  {icon} {cat:.<35s} {info['passed']}/{info['total']}")
    lines.append("")
    if summary["failures"]:
        lines.append(f"  --- Failures ({len(summary['failures'])}) ---")
        for f in summary["failures"]:
            lines.append(f"  [FAIL] {f['category']}.{f['name']}: {f['detail']}")
        lines.append("")
    verdict = "VERIFIED" if summary["all_pass"] else "FAILED"
    lines.append("=" * 64)
    lines.append(f"  VERIFICATION: {verdict}")
    lines.append("=" * 64)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Verify adversarial integration report")
    parser.add_argument("report", help="Path to adversarial report JSON")
    parser.add_argument("--schema", help="Path to schema JSON")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()
    with open(args.report) as f:
        report = json.load(f)
    schema = None
    if args.schema:
        with open(args.schema) as f:
            schema = json.load(f)
    verifier = AdversarialVerifier(report, schema=schema)
    summary = verifier.verify_all()
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_verification(summary))
    sys.exit(0 if summary["all_pass"] else 1)


if __name__ == "__main__":
    main()
