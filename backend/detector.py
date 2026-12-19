
from collections import defaultdict, deque
from datetime import timedelta


def detect_brute_force(
    events,
    threshold=5,
    window_minutes=5
):

    if threshold < 2:
        raise ValueError("Threshold must be at least 2")

    if window_minutes < 1:
        raise ValueError("Window must be at least 1 minute")

    grouped_events = defaultdict(list)

    for event in events:
        grouped_events[event["ip_address"]].append(event)

    alerts = []

    window = timedelta(minutes=window_minutes)

    for ip, ip_events in grouped_events.items():

        ordered_events = sorted(
            ip_events,
            key=lambda x: x["timestamp"]
        )

        queue = deque()
        triggered = None

        for event in ordered_events:

            queue.append(event)

            while (
                queue and
                event["timestamp"] - queue[0]["timestamp"] > window
            ):
                queue.popleft()

            if len(queue) >= threshold:
                triggered = list(queue)
                break

        if triggered:

            usernames = sorted({
                item["username"] for item in triggered
            })

            alerts.append({
                "ip_address": ip,
                "failed_attempts": len(triggered),
                "window_minutes": window_minutes,
                "first_seen": triggered[0]["timestamp"],
                "last_seen": triggered[-1]["timestamp"],
                "usernames": ", ".join(usernames),
                "severity": (
                    "HIGH"
                    if len(triggered) >= threshold * 2
                    else "MEDIUM"
                ),
                "alert": "Possible brute-force attack detected"
            })

    return sorted(
        alerts,
        key=lambda x: x["failed_attempts"],
        reverse=True
    )
