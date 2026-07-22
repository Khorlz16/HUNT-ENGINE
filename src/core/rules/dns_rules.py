from collections import defaultdict


SUSPICIOUS_KEYWORDS = [
    "sync",
    "download"
]


def detect_dns_anomalies(events):

    alerts = []

    domain_count = defaultdict(int)

    domain_events = {}


    for event in events:

        if event.get("source") != "dns":
            continue

        domain = event.get("action")

        if not domain:
            continue

        domain_count[domain] += 1
        domain_events[domain] = event



    for domain, count in domain_count.items():

        domain_lower = domain.lower()

        suspicious = any(
            word in domain_lower
            for word in SUSPICIOUS_KEYWORDS
        )


        high_frequency = count > 10000


        if suspicious or high_frequency:

            event = domain_events[domain]


            severity = "MEDIUM"

            if high_frequency:
                severity = "HIGH"


            alerts.append(
                {
                    "rule": "SUSPICIOUS_DNS_ACTIVITY",
                    "severity": severity,
                    "domain": domain,
                    "frequency": count,
                    "host": event.get("host"),
                    "timestamp": event.get("timestamp"),
                    "summary": "Suspicious DNS activity detected."
                }
            )


    return alerts