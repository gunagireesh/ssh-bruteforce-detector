import re
import json
from collections import defaultdict
from datetime import datetime

# ── Configuration ──────────────────────────────────────────
LOG_FILE       = "auth.log"
ALERT_FILE     = "alerts.log"
THRESHOLD      = 5
REPORT_FILE    = "report.json"

# ── Regex Patterns ─────────────────────────────────────────
FAILED_PATTERN   = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+).*Failed password for (\S+) from (\S+)"
)
ACCEPTED_PATTERN = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+).*Accepted password for (\S+) from (\S+)"
)

def parse_logs(filename):
    failed   = defaultdict(list)
    accepted = defaultdict(list)

    with open(filename, "r") as f:
        for line in f:
            fm = FAILED_PATTERN.search(line)
            if fm:
                ts, user, ip = fm.group(1), fm.group(2), fm.group(3)
                failed[ip].append({"time": ts, "user": user})

            am = ACCEPTED_PATTERN.search(line)
            if am:
                ts, user, ip = am.group(1), am.group(2), am.group(3)
                accepted[ip].append({"time": ts, "user": user})

    return failed, accepted

def detect_bruteforce(failed, accepted, threshold):
    alerts = []
    for ip, attempts in failed.items():
        if len(attempts) >= threshold:
            success_after_fail = ip in accepted
            alerts.append({
                "ip"                  : ip,
                "failed_attempts"     : len(attempts),
                "successful_login"    : success_after_fail,
                "severity"            : "CRITICAL" if success_after_fail
                                        else "HIGH",
                "first_attempt"       : attempts[0]["time"],
                "last_attempt"        : attempts[-1]["time"],
                "targeted_users"      : list({a["user"] for a in attempts}),
            })
    alerts.sort(key=lambda x: x["failed_attempts"], reverse=True)
    return alerts

def save_alerts(alerts):
    with open(ALERT_FILE, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("   SSH BRUTE FORCE DETECTION REPORT\n")
        f.write(f"   Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")

        if not alerts:
            f.write("✅ No brute force activity detected.\n")
            return

        for a in alerts:
            f.write(f"🚨 ALERT [{a['severity']}]\n")
            f.write(f"   IP Address      : {a['ip']}\n")
            f.write(f"   Failed Attempts : {a['failed_attempts']}\n")
            f.write(f"   Successful Login: {'YES ⚠️' if a['successful_login'] else 'No'}\n")
            f.write(f"   First Attempt   : {a['first_attempt']}\n")
            f.write(f"   Last Attempt    : {a['last_attempt']}\n")
            f.write(f"   Targeted Users  : {', '.join(a['targeted_users'])}\n")
            f.write("-" * 60 + "\n")

    with open(REPORT_FILE, "w") as f:
        json.dump(alerts, f, indent=4)

def print_summary(failed, accepted, alerts):
    print("\n" + "=" * 60)
    print("   SSH BRUTE FORCE DETECTOR — SUMMARY")
    print("=" * 60)
    print(f"  Total unique IPs seen     : {len(set(list(failed) + list(accepted)))}")
    print(f"  IPs with failed attempts  : {len(failed)}")
    print(f"  Alerts triggered          : {len(alerts)}")
    print()
    if alerts:
        print("  🚨 Suspicious IPs:")
        for a in alerts:
            tag = " ← CRITICAL (got in!)" if a["successful_login"] else ""
            print(f"     {a['ip']} — {a['failed_attempts']} fails{tag}")
    else:
        print("  ✅ No threats detected.")
    print()
    print(f"  Full report saved to : {ALERT_FILE}")
    print(f"  JSON report saved to : {REPORT_FILE}")
    print("=" * 60 + "\n")

if __name__ == "__main__":
    print(f"\n🔍 Analyzing log file: {LOG_FILE}")
    failed, accepted = parse_logs(LOG_FILE)
    alerts           = detect_bruteforce(failed, accepted, THRESHOLD)
    save_alerts(alerts)
    print_summary(failed, accepted, alerts)
