import subprocess, json

COMPROMISED_USER = "dev-intern"
EP = "--endpoint-url=http://localhost:4566"
DENY_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SOAREmergencyExplicitDenyAll",
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*"
    }]
})

print(f"[SOAR CONTAINMENT] Critical CloudTrail alert received for user: {COMPROMISED_USER}")
print(f"[SOAR CONTAINMENT] Attaching explicit DenyAll quarantine policy...")
subprocess.run(["aws", EP, "iam", "put-user-policy", "--user-name", COMPROMISED_USER, "--policy-name", "SOAR-Emergency-DenyAll", "--policy-document", DENY_POLICY], check=True)
print(f"[SOAR CONTAINMENT] Quarantine policy active. Verifying attached policies on {COMPROMISED_USER}:\n")
subprocess.run(["aws", EP, "iam", "list-user-policies", "--user-name", COMPROMISED_USER], check=True)
