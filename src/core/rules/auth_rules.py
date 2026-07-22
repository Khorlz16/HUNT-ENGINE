from datetime import datetime, timedelta


FAILED_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5


def parse_time(timestamp):

    return datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )


def detect_brute_force(events):

    alerts = []

    failed_by_ip = {}


    for event in events:

        if event.get("source") != "auth":
            continue


        if event.get("action") != "login_failed":
            continue


        ip = event.get("ip")
        timestamp = event.get("timestamp")


        if not ip or not timestamp:
            continue


        failed_by_ip.setdefault(
            ip,
            []
        )

        failed_by_ip[ip].append(event)



    for ip, attempts in failed_by_ip.items():

        attempts.sort(
            key=lambda x: x["timestamp"]
        )


        for i in range(len(attempts)):

            start = parse_time(
                attempts[i]["timestamp"]
            )


            end = start + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )


            window = []


            for event in attempts[i:]:

                event_time = parse_time(
                    event["timestamp"]
                )


                if event_time <= end:
                    window.append(event)

                else:
                    break



            if len(window) >= FAILED_THRESHOLD:

                timestamps = [
                    e["timestamp"]
                    for e in window
                ]


                severity = (
                    "HIGH"
                    if len(window) >= 10
                    else "MEDIUM"
                )


                alerts.append(
                    {
                        "rule": "BRUTE_FORCE_LOGIN",
                        "severity": severity,
                        "source_ip": ip,
                        "failed_attempts": len(window),
                        "first_seen": timestamps[0],
                        "last_seen": timestamps[-1]
                    }
                )


                break


    return alerts