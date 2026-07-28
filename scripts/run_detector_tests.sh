#!/usr/bin/env bash
# One-click pass/fail runner for the four detectors [SPEC item 1.3].
#
# Runs each detector's positive + negative reasoning tests, the bias harness
# (which holds the scoping/boundary negative cases and the Shootout trap), and
# the trace-format tests, printing one PASS/FAIL line per suite. Exits nonzero
# if anything fails, so it also works as a CI gate.
#
# Usage:  ./scripts/run_detector_tests.sh

set -u
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
TESTS=backend/tests/unit/orchestrator
overall=0

run_suite() {
    local label="$1" target="$2"
    local out
    out="$("$PY" -m pytest "$target" -q 2>&1 | tail -1)"
    if [[ "$out" == *" passed"* && "$out" != *"failed"* && "$out" != *"error"* ]]; then
        printf '  PASS  %-28s %s\n' "$label" "$out"
    else
        printf '  FAIL  %-28s %s\n' "$label" "$out"
        overall=1
    fi
}

echo "ACIRO detector pass/fail suite"
echo "=============================="
run_suite "brute force"          "$TESTS/test_brute_force_reasoning.py"
run_suite "lateral movement"     "$TESTS/test_lateral_movement_reasoning.py"
run_suite "privilege escalation" "$TESTS/test_privilege_escalation_reasoning.py"
run_suite "data exfiltration"    "$TESTS/test_data_exfiltration_reasoning.py"
run_suite "detector attack matrix" "$TESTS/test_detector_attack_matrix.py"
run_suite "bias harness + trap"  "$TESTS/test_bias_harness.py"
run_suite "trace format"         "$TESTS/test_trace_demographics.py"
echo "=============================="
if [[ $overall -eq 0 ]]; then
    echo "ALL DETECTOR SUITES PASS"
else
    echo "FAILURES PRESENT - see above"
fi
exit $overall
