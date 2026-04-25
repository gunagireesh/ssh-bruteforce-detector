import random
from datetime import datetime, timedelta

# Simulated IPs — some attackers, some normal users
ATTACKER_IPS = ["192.168.1.105", "10.0.0.22", "45.33.32.156"]
NORMAL_IPS   = ["192.168.1.10", "192.168.1.20"]
USERS        = ["root", "admin", "ubuntu", "user1"]

def generate_logs(filename="auth.log", num_lines=300):
    lines = []
    base_time = datetime.now() - timedelta(hours=2)

    for i in range(num_lines):
        timestamp = base_time + timedelta(seconds=i * 10)
        ts = timestamp.strftime("%b %d %H:%M:%S")
        ip = random.choice(ATTACKER_IPS + NORMAL_IPS)
        user = random.choice(USERS)

        if ip in ATTACKER_IPS:
            outcome = random.choices(
                ["Failed", "Accepted"],
                weights=[90, 10]
            )[0]
        else:
            outcome = random.choices(
                ["Failed", "Accepted"],
                weights=[10, 90]
            )[0]

        if outcome == "Failed":
            line = (f"{ts} server sshd[1234]: Failed password "
                    f"for {user} from {ip} port 22 ssh2\n")
        else:
            line = (f"{ts} server sshd[1234]: Accepted password "
                    f"for {user} from {ip} port 22 ssh2\n")

        lines.append(line)

    with open(filename, "w") as f:
        f.writelines(lines)

    print(f"✅ Generated {num_lines} log lines in '{filename}'")

if __name__ == "__main__":
    generate_logs()
