"""compute_gate_status() drives the dashboard FAIL/PASS chip: up to 10 Critical and
50 High findings pass (counted separately); malware and secrets always fail.
Mirrors check-severity-gate.sh's CRITICAL_THRESHOLD=11 / HIGH_THRESHOLD=51 (IRIS-3376).
"""
from __future__ import annotations


def test_passes_with_no_findings(parsers):
    assert parsers.compute_gate_status(0, 0, 0) == "pass"


def test_passes_at_the_allowed_limits(parsers):
    assert parsers.compute_gate_status(10, 50, 0) == "pass"


def test_fails_with_11_critical_findings(parsers):
    assert parsers.compute_gate_status(11, 0, 0) == "fail"


def test_fails_with_51_high_findings(parsers):
    assert parsers.compute_gate_status(0, 51, 0) == "fail"


def test_any_misconfig_critical_finding_always_fails(parsers):
    # e.g. a TruffleHog secret or ClamAV malware hit — always FAIL, no allowance.
    assert parsers.compute_gate_status(0, 0, 1) == "fail"


def test_custom_thresholds_are_respected(parsers):
    assert parsers.compute_gate_status(2, 0, 0, critical_threshold=2) == "fail"
    assert parsers.compute_gate_status(1, 0, 0, critical_threshold=2) == "pass"
    assert parsers.compute_gate_status(0, 2, 0, high_threshold=2) == "fail"
    assert parsers.compute_gate_status(0, 1, 0, high_threshold=2) == "pass"
