import csv
import subprocess
from pathlib import Path

APPROVED_FILE = Path("config/approved-users.csv")
REPORT_DIR = Path("reports")
REPORT_FILE = REPORT_DIR / "audit_report.txt"

HELPER_IP = "172.31.8.223"
SSH_KEY = str(Path.home() / ".ssh" / "access_audit_helper")


def load_approved_users():
    approved = {}

    with APPROVED_FILE.open(newline="") as file:
        reader = csv.DictReader(file)
        for row in reader:
            approved[row["username"]] = {
                "group": row["group"],
                "sudo": row["sudo"].strip().lower()
            }

    return approved


def collect_helper_data():
    remote_script = r"""
getent passwd | awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' |
while IFS= read -r user; do
    [ "$user" = "ubuntu" ] && continue
    groups=$(id -nG "$user" 2>/dev/null | tr ' ' ',')
    printf 'USER|%s|%s\n' "$user" "$groups"
done

sudo_users=$(getent group sudo | awk -F: '{print $4}')
printf 'SUDO|%s\n' "$sudo_users"
"""

    result = subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes",
         f"ubuntu@{HELPER_IP}", "bash -s"],
        input=remote_script,
        text=True,
        capture_output=True,
        timeout=20
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    actual_users = {}
    sudo_users = []

    for line in result.stdout.splitlines():
        parts = line.strip().split("|")

        if parts[0] == "USER" and len(parts) == 3:
            actual_users[parts[1]] = [
                group for group in parts[2].split(",") if group
            ]

        elif parts[0] == "SUDO" and len(parts) == 2:
            sudo_users = [
                user for user in parts[1].split(",") if user
            ]

    return actual_users, sudo_users


def create_report(approved, actual, sudo_users):
    findings = []

    for username in actual:
        if username not in approved:
            findings.append(("HIGH", f"Unapproved user: {username}"))

    for username, details in approved.items():
        if username not in actual:
            findings.append(("MEDIUM", f"Missing user: {username}"))
            continue

        if details["group"] not in actual[username]:
            findings.append(("MEDIUM", f"Wrong group: {username}"))

        expected_sudo = details["sudo"] == "yes"
        has_sudo = username in sudo_users

        if has_sudo and not expected_sudo:
            findings.append(("HIGH", f"Unexpected sudo access: {username}"))
        elif expected_sudo and not has_sudo:
            findings.append(("MEDIUM", f"Missing sudo access: {username}"))

    if not findings:
        findings.append(("LOW", "No access differences found."))

    lines = [
        "ACCESS AUDIT - DAY 3 PYTHON REPORT",
        "=" * 40,
        f"Approved users: {len(approved)}",
        f"Actual users found: {len(actual)}",
        "",
        "FINDINGS",
        "-" * 40
    ]

    for level, message in findings:
        lines.append(f"[{level}] {message}")

    lines.extend([
        "",
        "CHECK SUMMARY",
        "User existence: checked",
        "Group membership: checked",
        "Sudo group membership: checked",
        "",
        "Read-only audit. No accounts or permissions changed."
    ])

    REPORT_DIR.mkdir(exist_ok=True)
    REPORT_FILE.write_text("\n".join(lines) + "\n")

    print("\n".join(lines))
    print(f"\nReport saved to: {REPORT_FILE}")


def main():
    print("Starting Day 3 Python Access Audit...")
    approved = load_approved_users()
    actual, sudo_users = collect_helper_data()
    create_report(approved, actual, sudo_users)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"AUDIT FAILED: {error}")
        raise SystemExit(1)
