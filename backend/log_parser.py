
import re
from datetime import datetime


FAILED_LOGIN_PATTERN = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"Failed password for "
    r"(?:(?:invalid user)\s+)?"
    r"(?P<username>\S+)\s+"
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE
)


def parse_auth_log(text, year=None):

    year = year or datetime.now().year

    events = []

    total_lines = 0
    invalid_timestamps = 0

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):

        total_lines += 1

        match = FAILED_LOGIN_PATTERN.search(line)

        if not match:
            continue

        try:
            timestamp = datetime.strptime(
                f'{year} {match.group("month")} '
                f'{match.group("day")} '
                f'{match.group("time")}',
                "%Y %b %d %H:%M:%S"
            )

        except ValueError:
            invalid_timestamps += 1
            continue

        events.append({
            "timestamp": timestamp,
            "username": match.group("username"),
            "ip_address": match.group("ip"),
            "event": "Failed Login",
            "line_number": line_number
        })

    summary = {
        "total_lines": total_lines,
        "parsed_events": len(events),
        "invalid_timestamps": invalid_timestamps
    }

    return events, summary
