# pf-adversarial-integration

Canonical end-to-end adversarial integration replay pack for the Post Fiat protocol pipeline.

Traces failure propagation across the 6-stage protocol pipeline:

```
schema → routing → resolution → proof → trust → acceptance
```

Each scenario injects one adversarial failure and traces how each downstream stage catches, passes, or degrades the failure. The output is a dated, hash-chained report showing propagation paths, catch depths, and an overall hardening grade.

## Quick Start

```bash
# Generate a fresh adversarial report (no dependencies, no artifacts needed)
python3 replay_adversarial.py -o adversarial_report.json

# Generate with real reference artifacts
python3 replay_adversarial.py \
    --signal-sample  ../pf-signal-schema/examples/execute_btc_bullish.json \
    --proof-surface  ../pf-regime-sdk/proof_surface.json \
    -o adversarial_report.json

# Verify a report (zero-trust, 1000+ checks)
python3 verify_adversarial.py adversarial_report.json \
    --schema adversarial_integration_schema.json

# Run all 162 tests
python3 -m pytest tests/ -v
```

## Scenario Matrix

| ID | Scenario | Severity | Category | Injection Stage | Expected Catch |
|----|----------|----------|----------|-----------------|----------------|
| ADV-001 | Schema Drift — Missing Required Fields | CRITICAL | schema_drift | schema | schema |
| ADV-002 | Stale Proof Surface — 45-Day-Old Artifact | HIGH | stale_proof | proof | proof |
| ADV-003 | Partial Attribution Chain — Missing Hash | HIGH | partial_attribution | schema | acceptance |
| ADV-004 | Out-of-Bounds Confidence — Negative Value | CRITICAL | confidence_bounds | schema | schema |
| ADV-005 | Unknown Symbol Injection — DOGE | MEDIUM | unknown_symbol | schema | routing |
| ADV-006 | Missing Hard-Gate Fields — No Signal ID | CRITICAL | missing_hard_gate | schema | schema |
| ADV-007 | Conflicting Trust-Health Verdicts | HIGH | trust_health_conflict | trust | trust |
| ADV-008 | Expired Monitoring Thresholds — Empty Contract | MEDIUM | expired_monitoring | trust | trust |
| ADV-009 | Action-Regime Contradiction — EXECUTE During NO_TRADE | HIGH | semantic_contradiction | schema | schema |
| ADV-010 | Zero-Confidence Signal — VOI Gate Bypass | MEDIUM | voi_bypass | routing | routing |

## Propagation Path Output

Each scenario traces through all 6 stages and reports:

- **injection_stage**: Where the adversarial mutation was applied
- **catch_stage**: First stage that detected the failure
- **stages_passed**: Stages the failure passed through undetected
- **stages_caught**: Stages that flagged the failure
- **propagation_depth**: Number of stages passed before first catch
- **uncaught**: Whether the failure escaped all 6 stages

## Verdict System

### Per-Scenario Verdicts

| Verdict | Meaning |
|---------|---------|
| CAUGHT_EARLY | Caught at or near injection stage |
| CAUGHT_LATE | Caught after propagating through multiple stages |
| DEGRADED_PASS | Detected as degradation but not hard-blocked |
| UNCAUGHT | Escaped all 6 stages |
| BLOCKED | Blocked before entering pipeline |

### Report-Level Verdicts

| Verdict | Catch Rate | Grade |
|---------|-----------|-------|
| HARDENED | 100% | A |
| MOSTLY_HARDENED | >= 75% | B+ |
| GAPS_FOUND | >= 50% | C+ |
| VULNERABLE | < 50% | D/F |

## Files

| File | Purpose |
|------|---------|
| `adversarial_integration_schema.json` | JSON Schema (draft 2020-12) — canonical contract |
| `replay_adversarial.py` | 6-stage pipeline replay runner, 10 scenarios |
| `verify_adversarial.py` | Zero-trust verifier, 16 categories, 1000+ checks |
| `examples/adversarial_report.json` | Dated example report from reference artifacts |
| `tests/test_adversarial.py` | 162 tests covering all components |

## Verifier Categories (16)

1. **structure** — Required top-level fields, no extras
2. **version** — Report version 1.0.0, generator semver
3. **meta** — Report ID format (ADV-*), content hash, timestamps
4. **pipeline_config** — 6 stages, correct order, all required stage IDs
5. **scenarios_structure** — Minimum 8 scenarios, required fields, unique IDs
6. **injections** — Target stages valid, mutated fields, descriptions
7. **stage_results** — 6 stages per scenario, valid statuses, caught consistency
8. **propagation_paths** — Depth matches, no overlap, catch stage is first caught
9. **final_verdicts** — Valid recommendations, correct flag consistency
10. **propagation_summary** — Recomputed catch counts, mean depth, stage distribution
11. **report_verdict** — Recomputed recommendation, grade, threshold validation
12. **hash_chain** — SHA-256, per-scenario hashes recomputed, chain integrity
13. **content_hash_integrity** — Full report body hash recomputation
14. **limitations** — Bias direction/magnitude, SIMULATED_STAGES disclosure
15. **cross_consistency** — HARDENED iff 100%, categories match, minimum thresholds
16. **schema_validation** — Report validates against adversarial_integration_schema.json

## Rerun Command

```bash
# Regenerate and verify in one shot
python3 replay_adversarial.py -o examples/adversarial_report.json && \
python3 verify_adversarial.py examples/adversarial_report.json \
    --schema adversarial_integration_schema.json && \
python3 -m pytest tests/ -v
```

## Test Summary

```
162 passed in 0.38s

11 test classes:
  TestSchemaStructure ........ 17 tests (JSON Schema contract)
  TestSchemaStage ............ 12 tests (schema simulator)
  TestRoutingStage ...........  8 tests (routing simulator)
  TestResolutionStage ........  4 tests (resolution simulator)
  TestProofStage .............  5 tests (proof simulator)
  TestTrustStage .............  5 tests (trust simulator)
  TestAcceptanceStage ........  8 tests (acceptance simulator)
  TestScenarioDefinitions ....  8 tests (10 canonical scenarios)
  TestReportBuilder .......... 24 tests (report assembly + hash chain)
  TestVerifier* .............. 30 tests (16-category verifier)
  Edge cases + CLI ........... 41 tests (helpers, injection, CLI, regression)
```

## Limitations

Each report includes honest limitation disclosures with bias direction and magnitude:

- **SIMULATED_STAGES** — Stage simulators approximate real protocol logic (OVERSTATED_HARDENING)
- **REFERENCE_ARTIFACTS_ONLY** — Uses reference artifacts, not live endpoints (UNDERSTATED_HARDENING)
- **SINGLE_SIGNAL_SCOPE** — One failure per scenario, no correlated failures (OVERSTATED_HARDENING)
- **INDEPENDENT_STAGES** — No state propagation between stages (INDETERMINATE)
- **FIXED_SCENARIO_SET** — 10 canonical scenarios, not exhaustive (OVERSTATED_HARDENING)

## Dependencies

None. Python 3.8+ stdlib only.
