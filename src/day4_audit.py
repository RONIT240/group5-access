import subprocess

SSH_KEY = "/home/ubuntu/.ssh/access_audit_helper"
HELPER_IP = "172.31.8.223"

checks = [
    (
        "Unapproved user",
        "sudo -n passwd -S tempguest",
        "HIGH"
    ),
    (
        "Incorrect group membership",
        "id -gn fin01",
        "MEDIUM"
    ),
    (
        "Unexpected sudo access",
        "id -nG hr01",
        "HIGH"
    ),
    (
        "Insecure folder permissions",
        "sudo -n stat -c '%a %n' /srv/finance-test",
        "HIGH"
    ),
    (
        "Incorrect file ownership",
        "sudo -n stat -c '%U:%G %n' /srv/finance-test/financial-record.txt",
        "MEDIUM"
    )
]

findings = []

print("DAY 4 - SECURITY FAULT AUDIT")
print("=" * 45)

for name, command, risk in checks:
    result = subprocess.run(
        [
            "ssh",
            "-i", SSH_KEY,
            "-o", "BatchMode=yes",
            f"ubuntu@{HELPER_IP}",
            command
        ],
        capture_output=True,
        text=True
    )

    output = result.stdout.strip()

    if name == "Unapproved user":
        detected = bool(output) and len(output.split()) > 1 and output.split()[1] != "L"
    elif name == "Incorrect group membership":
        detected = output != "finance"
    elif name == "Unexpected sudo access":
        detected = "sudo" in output.split()
    elif name == "Insecure folder permissions":
        detected = output.split()[0] == "777" if output else False
    else:
        detected = output.startswith("hr01:") if output else False

    if detected:
        message = f"[{risk}] {name}: DETECTED - {output}"
    else:
        message = f"[LOW] {name}: NOT DETECTED"

    findings.append(message)
    print(message)

report = "\n".join(findings)

with open("reports/day4_fault_report.txt", "w") as file:
    file.write("DAY 4 SECURITY FAULT REPORT\n")
    file.write("=" * 45 + "\n")
    file.write(report + "\n")

print("\nReport saved to reports/day4_fault_report.txt")
