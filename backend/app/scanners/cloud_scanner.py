"""Cloud Security Configuration Assessment Module (Module E) for synthetic AWS JSON configs."""

import hashlib
import json
from typing import Any, Dict, List, Tuple

from app.risk.engine import RawFinding

SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


def _evaluate_s3_buckets(buckets: List[Dict[str, Any]]) -> Tuple[List[RawFinding], int, int]:
    """Audit synthetic S3 bucket configurations for public exposure, encryption, and logging."""
    findings: List[RawFinding] = []
    total = 0
    passed = 0

    for bucket in buckets:
        name = bucket.get("name", "unnamed-bucket")
        acl = str(bucket.get("acl", "private")).lower()
        pab = bucket.get("public_access_block", {}) or {}
        encryption = bucket.get("encryption", {}) or {}
        logging_cfg = bucket.get("logging", {}) or {}
        versioning = str(bucket.get("versioning", "Disabled")).lower()

        # Check 1: Public ACL or missing Public Access Block
        total += 1
        pab_ok = all(
            bool(pab.get(k, False))
            for k in ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
        )
        if acl in {"public-read", "public-read-write", "authenticated-read"} or not pab_ok:
            findings.append(
                RawFinding(
                    title=f"Publicly Accessible or Unblocked S3 Bucket '{name}'",
                    category="Cloud Storage Security",
                    module="cloud",
                    severity="Critical" if "public" in acl else "High",
                    confidence="Confirmed",
                    description=(
                        f"S3 bucket '{name}' has ACL '{acl}' and/or incomplete S3 Block Public Access settings."
                    ),
                    evidence=f"bucket={name}, acl={acl}, public_access_block={pab}",
                    impact=(
                        "Misconfigured public S3 buckets can expose sensitive backups, logs, or customer data "
                        "to the public internet."
                    ),
                    remediation=(
                        "Set bucket ACL to 'private' and enable all four S3 Block Public Access flags "
                        "(BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets)."
                    ),
                    references=[
                        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
                        "https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html",
                    ],
                )
            )
        else:
            passed += 1

        # Check 2: Server-Side Encryption at rest
        total += 1
        if not encryption.get("enabled", False):
            findings.append(
                RawFinding(
                    title=f"Missing Default Server-Side Encryption on S3 Bucket '{name}'",
                    category="Cloud Encryption",
                    module="cloud",
                    severity="Medium",
                    confidence="Confirmed",
                    description=f"S3 bucket '{name}' does not enforce default encryption (SSE-S3 or SSE-KMS).",
                    evidence=f"bucket={name}, encryption={encryption}",
                    impact="Objects written without explicit encryption headers may lack enforced KMS key governance.",
                    remediation="Enable default SSE-KMS (or AES-256 SSE-S3) encryption on the bucket.",
                    references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html"],
                )
            )
        else:
            passed += 1

        # Check 3: Access Logging & Versioning
        total += 1
        if not logging_cfg.get("enabled", False) or versioning != "enabled":
            findings.append(
                RawFinding(
                    title=f"Missing S3 Access Logging or Versioning on '{name}'",
                    category="Cloud Logging & Resilience",
                    module="cloud",
                    severity="Low",
                    confidence="Confirmed",
                    description=(
                        f"S3 bucket '{name}' lacks access logging ({logging_cfg.get('enabled', False)}) "
                        f"or object versioning ({versioning})."
                    ),
                    evidence=f"bucket={name}, logging={logging_cfg}, versioning={versioning}",
                    impact="Reduces forensic audit visibility and recovery capability against accidental deletion or ransomware.",
                    remediation="Enable S3 server access logging (or CloudTrail data events) and bucket versioning.",
                    references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html"],
                )
            )
        else:
            passed += 1

    return findings, total, passed


def _evaluate_iam_policies(policies: List[Dict[str, Any]]) -> Tuple[List[RawFinding], int, int]:
    """Evaluate IAM policy documents against the Principle of Least Privilege."""
    findings: List[RawFinding] = []
    total = 0
    passed = 0

    for policy in policies:
        policy_name = policy.get("name", "unnamed-policy")
        statements = policy.get("document", {}).get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        total += 1
        policy_has_issue = False
        for idx, stmt in enumerate(statements):
            effect = str(stmt.get("Effect", "")).lower()
            if effect != "allow":
                continue

            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            condition = stmt.get("Condition")

            wildcard_action = any(a == "*" or a.endswith(":*") for a in actions)
            wildcard_resource = "*" in resources

            if "*" in actions and wildcard_resource:
                policy_has_issue = True
                findings.append(
                    RawFinding(
                        title=f"Full Administrator Wildcard IAM Policy '{policy_name}'",
                        category="IAM & Least Privilege",
                        module="cloud",
                        severity="Critical",
                        confidence="Confirmed",
                        description=(
                            f"IAM policy '{policy_name}' statement #{idx + 1} grants `Action: *` on `Resource: *`, "
                            "violating the Principle of Least Privilege."
                        ),
                        evidence=f"policy={policy_name}, statement={stmt}",
                        impact=(
                            "Any compromised identity attached to this policy gains unrestricted administrative "
                            "control over the entire AWS account."
                        ),
                        remediation=(
                            "Replace wildcard permissions with explicit service actions, scoped resource ARNs, "
                            "and protective Condition keys (such as `aws:MultiFactorAuthPresent`)."
                        ),
                        references=[
                            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
                            "https://www.cisecurity.org/benchmark/amazon_web_services",
                        ],
                    )
                )
            elif wildcard_action or (wildcard_resource and not condition):
                policy_has_issue = True
                findings.append(
                    RawFinding(
                        title=f"Overly Broad IAM Permissions in Policy '{policy_name}'",
                        category="IAM & Least Privilege",
                        module="cloud",
                        severity="High" if wildcard_action else "Medium",
                        confidence="Confirmed",
                        description=(
                            f"IAM policy '{policy_name}' statement #{idx + 1} uses wildcard action(s) ({actions}) "
                            f"or unscoped resource `{resources}` without restricting conditions."
                        ),
                        evidence=f"policy={policy_name}, actions={actions}, resources={resources}",
                        impact="Broad IAM entitlements expand blast radius if credentials or roles are compromised.",
                        remediation="Scope actions to exact API operations and restrict Resource ARNs and Condition blocks.",
                        references=[
                            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"
                        ],
                    )
                )

        if not policy_has_issue:
            passed += 1

    return findings, total, passed


def _safe_port(value: Any, default: int = 0) -> int:
    """Safely parse Security Group port numbers without raising on malformed JSON."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _evaluate_security_groups(security_groups: List[Dict[str, Any]]) -> Tuple[List[RawFinding], int, int]:
    """Audit EC2 Security Group ingress rules for unrestricted 0.0.0.0/0 or ::/0 exposure."""
    findings: List[RawFinding] = []
    total = 0
    passed = 0

    for sg in security_groups:
        if not isinstance(sg, dict):
            continue
        sg_name = sg.get("name", sg.get("group_id", "unnamed-sg"))
        ingress_rules = sg.get("ingress", [])
        if not isinstance(ingress_rules, list):
            ingress_rules = []
        total += 1
        sg_issue = False

        for rule in ingress_rules:
            if not isinstance(rule, dict):
                continue
            cidrs = rule.get("cidr_blocks", [])
            if isinstance(cidrs, str):
                cidrs = [cidrs]
            if not isinstance(cidrs, list):
                continue
            is_open_world = any(c in {"0.0.0.0/0", "::/0"} for c in cidrs)
            if not is_open_world:
                continue

            from_port = _safe_port(rule.get("from_port"), 0)
            to_port = _safe_port(rule.get("to_port"), 0)
            protocol = str(rule.get("protocol", "tcp")).lower()

            if protocol == "-1" or (from_port == 0 and to_port == 65535):
                sg_issue = True
                findings.append(
                    RawFinding(
                        title=f"Unrestricted All-Traffic Ingress on Security Group '{sg_name}'",
                        category="Cloud Network Security",
                        module="cloud",
                        severity="Critical",
                        confidence="Confirmed",
                        description=f"Security Group '{sg_name}' permits all protocols/ports from {cidrs}.",
                        evidence=f"security_group={sg_name}, rule={rule}",
                        impact="Exposes every listening service on attached instances directly to the internet.",
                        remediation="Remove 0.0.0.0/0 all-traffic rules; allow only specific ports and trusted source CIDRs.",
                        references=["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"],
                    )
                )
            else:
                matched_sensitive = [
                    f"{p}/{svc}"
                    for p, svc in SENSITIVE_PORTS.items()
                    if from_port <= p <= to_port
                ]
                if matched_sensitive:
                    sg_issue = True
                    findings.append(
                        RawFinding(
                            title=f"Publicly Exposed Management/DB Port in Security Group '{sg_name}'",
                            category="Cloud Network Security",
                            module="cloud",
                            severity="High",
                            confidence="Confirmed",
                            description=(
                                f"Security Group '{sg_name}' allows {cidrs} to reach sensitive port(s): "
                                f"{', '.join(matched_sensitive)}."
                            ),
                            evidence=f"security_group={sg_name}, rule={rule}",
                            impact=(
                                "Direct internet exposure of SSH, RDP, or database ports invites brute-force "
                                "and unauthorized access attempts."
                            ),
                            remediation=(
                                "Restrict administrative access to VPN/corporate CIDRs or AWS Systems Manager "
                                "Session Manager instead of opening 0.0.0.0/0."
                            ),
                            references=["https://www.cisecurity.org/benchmark/amazon_web_services"],
                        )
                    )

        if not sg_issue:
            passed += 1

    return findings, total, passed


def _evaluate_monitoring_and_encryption(config: Dict[str, Any]) -> Tuple[List[RawFinding], int, int]:
    """Check account-level CloudTrail logging, GuardDuty monitoring, and default EBS encryption."""
    findings: List[RawFinding] = []
    total = 0
    passed = 0

    # CloudTrail check
    if "cloudtrail" in config:
        total += 1
        ct = config.get("cloudtrail", {}) or {}
        if not ct.get("enabled", False) or not ct.get("multi_region", False) or not ct.get("log_file_validation", False):
            findings.append(
                RawFinding(
                    title="Incomplete AWS CloudTrail Logging Configuration",
                    category="Cloud Logging & Monitoring",
                    module="cloud",
                    severity="High" if not ct.get("enabled", False) else "Medium",
                    confidence="Confirmed",
                    description=(
                        "CloudTrail is either disabled or lacks multi-region coverage and log file integrity validation."
                    ),
                    evidence=f"cloudtrail={ct}",
                    impact="Insufficient API audit trails hinder incident detection and forensic investigation.",
                    remediation="Enable multi-region CloudTrail with log file integrity validation and KMS encryption.",
                    references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"],
                )
            )
        else:
            passed += 1

    # GuardDuty / Security monitoring check
    if "monitoring" in config:
        total += 1
        mon = config.get("monitoring", {}) or {}
        if not mon.get("guardduty_enabled", False):
            findings.append(
                RawFinding(
                    title="Threat Detection Monitoring (GuardDuty) Disabled",
                    category="Cloud Logging & Monitoring",
                    module="cloud",
                    severity="Medium",
                    confidence="Confirmed",
                    description="Continuous threat detection monitoring is disabled in the synthetic account config.",
                    evidence=f"monitoring={mon}",
                    impact="Anomalous IAM activity, credential misuse, or unauthorized API calls may go undetected.",
                    remediation="Enable AWS GuardDuty and route findings to centralized security alerting.",
                    references=["https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html"],
                )
            )
        else:
            passed += 1

    # Default EBS / RDS encryption
    if "storage_defaults" in config:
        total += 1
        sd = config.get("storage_defaults", {}) or {}
        if not sd.get("ebs_encryption_by_default", False) or not sd.get("rds_storage_encrypted", False):
            findings.append(
                RawFinding(
                    title="Missing Default Encryption at Rest for EBS or RDS",
                    category="Cloud Encryption",
                    module="cloud",
                    severity="Medium",
                    confidence="Confirmed",
                    description="Account storage defaults do not mandate encryption at rest for EBS volumes and RDS instances.",
                    evidence=f"storage_defaults={sd}",
                    impact="Unencrypted block volumes or database snapshots increase data exposure risk.",
                    remediation="Enable EBS encryption by default in every region and enforce RDS storage encryption.",
                    references=["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html"],
                )
            )
        else:
            passed += 1

    return findings, total, passed


def analyze_aws_config(config: Dict[str, Any]) -> Tuple[List[RawFinding], Dict[str, Any]]:
    """Run all defensive cloud configuration rules against a synthetic AWS JSON dictionary."""
    all_findings: List[RawFinding] = []
    total_checks = 0
    passed_checks = 0

    for fn, key in (
        (_evaluate_s3_buckets, "s3_buckets"),
        (_evaluate_iam_policies, "iam_policies"),
        (_evaluate_security_groups, "security_groups"),
    ):
        items = config.get(key, [])
        if isinstance(items, list) and items:
            f_list, t_cnt, p_cnt = fn(items)
            all_findings.extend(f_list)
            total_checks += t_cnt
            passed_checks += p_cnt

    mon_findings, mon_total, mon_passed = _evaluate_monitoring_and_encryption(config)
    all_findings.extend(mon_findings)
    total_checks += mon_total
    passed_checks += mon_passed

    if total_checks == 0:
        all_findings.append(
            RawFinding(
                title="No Recognized AWS Resource Sections Found in Uploaded Configuration",
                category="Cloud Configuration",
                module="cloud",
                severity="Informational",
                confidence="High",
                finding_classification="Informational Observation",
                description=(
                    "The uploaded JSON did not contain recognized synthetic sections "
                    "(`s3_buckets`, `iam_policies`, `security_groups`, `cloudtrail`, `monitoring`, `storage_defaults`)."
                ),
                evidence=f"Top-level keys provided: {list(config.keys())}",
                impact="Unable to evaluate AWS security posture without recognized resource definitions.",
                remediation="Download and review the provided sample synthetic AWS JSON templates on the Cloud Security page.",
                references=["https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html"],
            )
        )

    failed_checks = max(0, total_checks - passed_checks)
    canonical = json.dumps(config, sort_keys=True).encode("utf-8")
    file_hash = hashlib.sha256(canonical).hexdigest()

    metadata = {
        "account_label": str(config.get("account_label", "synthetic-aws-lab")),
        "file_hash": file_hash,
        "total_checks": total_checks,
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
    }
    return all_findings, metadata
