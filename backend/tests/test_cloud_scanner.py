"""Tests for Cloud Security Configuration Assessment (Module E)."""

import json
from pathlib import Path

from app.scanners.cloud_scanner import analyze_aws_config


def test_insecure_vs_secure_aws_configs():
    repo_root = Path(__file__).resolve().parents[2]
    insecure_cfg = json.loads((repo_root / "demo" / "cloud-configs" / "insecure-aws-env.json").read_text())
    secure_cfg = json.loads((repo_root / "demo" / "cloud-configs" / "secure-aws-env.json").read_text())

    ins_findings, ins_meta = analyze_aws_config(insecure_cfg)
    assert ins_meta["failed_checks"] >= 5
    severities = {f.severity for f in ins_findings}
    assert "Critical" in severities
    assert "High" in severities

    sec_findings, sec_meta = analyze_aws_config(secure_cfg)
    assert sec_meta["failed_checks"] == 0
    assert sec_meta["passed_checks"] == sec_meta["total_checks"]
    assert len(sec_findings) == 0
