
from datetime import datetime, timedelta
from pathlib import Path


def generate_sample_log(output_path):

    base = datetime.now().replace(microsecond=0)

    lines = []

    # Simulated brute-force activity
    attack_ip = "203.0.113.50"

    for i in range(8):

        timestamp = base + timedelta(seconds=i * 20)

        line = (
            f"{timestamp.strftime('%b %d %H:%M:%S')} "
            f"lab-server sshd[100{i}]: "
            f"Failed password for admin from "
            f"{attack_ip} port {51000 + i} ssh2"
        )

        lines.append(line)

    # Normal failed login activity
    normal_ip = "198.51.100.25"

    for i in range(2):

        timestamp = base + timedelta(minutes=10 + i)

        line = (
            f"{timestamp.strftime('%b %d %H:%M:%S')} "
            f"lab-server sshd[200{i}]: "
            f"Failed password for developer from "
            f"{normal_ip} port {52000 + i} ssh2"
        )

        lines.append(line)

    Path(output_path).write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    return output_path
