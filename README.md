# AWS Cloud Attack & Detection Engineering Lab (CDR + Automated SOAR Containment)

End-to-end Cloud Detection & Response (CDR) lab simulating an AWS IAM privilege-escalation kill chain (`iam:PassRole` / `sts:AssumeRole`) and sensitive S3 data exfiltration, streaming structured AWS CloudTrail telemetry into a custom Sigma-based SIEM detection engine, and triggering automated SOAR containment (`DenyAll` quarantine policy).

## Architecture & Kill-Chain Flow

```text
[ Misconfigured IAM User ] === [ Recon: iam:ListRoles ] === [ PrivEsc: sts:AssumeRole ] === [ S3 Exfiltration ]
         (dev-intern)                  (T1087.004)               (prod-admin-role / T1078.004)         (T1530)
                                                                                                         |
[ Automated SOAR Quarantine ] === [ Sigma SIEM Detection Engine ] === [ AWS CloudTrail JSON Telemetry ] =+
```

## MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | CloudTrail Event & Detection |
| :--- | :--- | :--- | :--- |
| **Discovery** | `T1087.004` | Cloud Account / Role Discovery | `iam:ListRoles` enumeration from low-privilege user (`dev-intern`) |
| **Privilege Escalation** | `T1078.004` | Valid Accounts: Cloud Accounts | `sts:AssumeRole` into `prod-admin-role` from external IP |
| **Exfiltration** | `T1530` | Data from Cloud Storage | `s3:GetObject` targeting `corp-finance-secrets-lab/fake_ssn_export.csv` |
| **Impact / Containment** | `SOAR-01` | Automated Identity Quarantine | `iam:PutUserPolicy` attaching explicit `SOAR-Emergency-DenyAll` |

## Investigation & Detection Evidence

### 1. Vulnerable IAM Configuration (`iam:PassRole` / `sts:AssumeRole`)
![Vulnerable IAM Policy](assets/screenshot-1-vulnerable-iam.png)

### 2. Simulated Kill Chain & CloudTrail Telemetry
![Attack & CloudTrail Logs](assets/screenshot-2-attack-cloudtrail.png)

### 3. Custom Sigma SIEM Alert Engine
![SIEM Alerts](assets/screenshot-3-siem-alerts.png)

### 4. Automated SOAR Containment (`DenyAll` Quarantine)
![SOAR Containment](assets/screenshot-4-soar-containment.png)
