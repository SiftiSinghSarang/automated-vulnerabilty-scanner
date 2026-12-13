# Cloud Security Configuration Assessment (Module E)

## 1. Purpose & Safe Lab Design
Module E (`backend/app/scanners/cloud_scanner.py`) evaluates synthetic AWS environment JSON snapshots without requiring live AWS IAM credentials, SDK calls, or access to real cloud infrastructure. This provides a safe, deterministic way to test Cloud Security Posture Management (CSPM) logic.

---

## 2. Principle of Least Privilege
The **Principle of Least Privilege** dictates that every IAM user, role, or service should be granted *only* the specific actions (`Action`), on *only* the specific resources (`Resource`), under *only* the required security conditions (`Condition`, such as `aws:SecureTransport` or MFA), needed to perform its legitimate function.

Wildcard statements such as `"Action": "*"` or `"Resource": "*"` violate least privilege because a single leaked access key or SSRF into an EC2 instance profile exposes the entire AWS account to lateral movement and data exfiltration.

---

## 3. Implemented Controls & AWS Best-Practice Mapping

| Control Area | Evaluated Condition | Severity | Reference Standard |
| :--- | :--- | :--- | :--- |
| **S3 Public Access** | `acl` is `public-read`/`public-read-write` or any `public_access_block` flag is `false` | Critical / High | AWS S3 Block Public Access; CIS AWS 2.1.5 |
| **S3 Encryption at Rest** | `encryption.enabled` is `false` | Medium | AWS Well-Architected SEC08; CIS AWS 2.1.1 |
| **S3 Logging & Versioning** | `logging.enabled` is `false` or `versioning != "Enabled"` | Low | AWS Well-Architected SEC04 |
| **IAM Admin Wildcard** | `Effect: Allow` with `Action: "*"` and `Resource: "*"` | Critical | AWS IAM Best Practices (Least Privilege); CIS AWS 1.16 |
| **IAM Broad Service Wildcard** | Service wildcards (e.g. `s3:*`) or `Resource: "*"` without `Condition` | High / Medium | AWS Well-Architected SEC03 |
| **Security Group All-Traffic** | Ingress `0.0.0.0/0` or `::/0` with `protocol: "-1"` or ports `0–65535` | Critical | CIS AWS 5.x |
| **Security Group Sensitive Ports** | Ingress `0.0.0.0/0` exposing SSH (`22`), RDP (`3389`), MySQL (`3306`), PostgreSQL (`5432`), Redis (`6379`) | High | CIS AWS 5.2 / 5.3 |
| **CloudTrail Audit Logging** | Disabled, single-region, or missing `log_file_validation` | High / Medium | CIS AWS 3.1 / 3.2 |
| **GuardDuty Monitoring** | `monitoring.guardduty_enabled` is `false` | Medium | AWS Well-Architected SEC04 |
| **Default EBS / RDS Encryption** | `ebs_encryption_by_default` or `rds_storage_encrypted` is `false` | Medium | CIS AWS 2.2.1 / 2.3.1 |

---

## 4. Insecure vs Hardened Comparison
Two sample configurations are included under `demo/cloud-configs/`:
- `insecure-aws-env.json`: Intentionally exhibits public S3 ACLs, admin wildcard IAM policies, `0.0.0.0/0` SSH/PostgreSQL ingress, disabled CloudTrail, and disabled encryption (`0` passed / `9` failed checks).
- `secure-aws-env.json`: Demonstrates private encrypted versioned S3 with all 4 Public Access Block flags, scoped `s3:GetObject` IAM policy with `aws:SecureTransport` condition, internal-only HTTPS Security Group, multi-region validated CloudTrail, GuardDuty, and default EBS/RDS encryption (`7` passed / `0` failed checks).
