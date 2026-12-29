import json

with open("logs/cloudtrail_events.json") as f:
    records = json.load(f).get("Records", [])

alerts = []
for ev in records:
    name = ev.get("eventName")
    actor = ev.get("userIdentity", {}).get("arn", "unknown")
    src_ip = ev.get("sourceIPAddress", "unknown")
    params = ev.get("requestParameters", {})

    if name in ("ListRoles", "GetAccountAuthorizationDetails"):
        alerts.append(("MEDIUM", "T1087.004", "IAM Role Enumeration Detected", actor, src_ip, name))
    elif name == "AssumeRole" and "prod-admin-role" in params.get("roleArn", ""):
        alerts.append(("HIGH", "T1078.004", "Privilege Escalation via AssumeRole (prod-admin-role)", actor, src_ip, params.get("roleArn")))
    elif name == "GetObject" and params.get("bucketName") == "corp-finance-secrets-lab":
        alerts.append(("CRITICAL", "T1530", "Sensitive S3 Bucket Exfiltration", actor, src_ip, f"{params.get('bucketName')}/{params.get('key')}"))

print(f"[SIEM ENGINE] Ingested {len(records)} CloudTrail events -> Triggered {len(alerts)} Alerts:\n")
for sev, mitre, title, actor, ip, target in alerts:
    print(f"  [{sev}] ({mitre}) {title}\n      Actor: {actor} | Source IP: {ip} | Target: {target}\n")
