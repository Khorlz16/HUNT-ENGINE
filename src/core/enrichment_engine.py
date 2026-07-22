import json


def load_alerts():

    alerts = []

    with open(
        "output/correlated_alerts.jsonl",
        "r",
        encoding="utf-8"
    ) as f:

        for line in f:

            if line.strip():

                alerts.append(
                    json.loads(line)
                )

    return alerts



def enrich(alert):

    rule = alert.get("rule")
    incident = alert.get("incident")


    severity = alert.get(
        "severity",
        "MEDIUM"
    )


    risk = 50
    priority = "P2"
    category = "General"


    if severity == "HIGH":
        risk = 80
        priority = "P1"

    elif severity == "LOW":
        risk = 30
        priority = "P3"



    if rule == "BRUTE_FORCE_LOGIN":

        category = "Credential Access"

        recommendation = (
            "Review authentication logs and investigate "
            "possible account compromise."
        )


    elif rule == "SUSPICIOUS_DNS_ACTIVITY":

        category = "Command and Control"

        recommendation = (
            "Investigate domain reputation and review "
            "outbound DNS activity."
        )


    elif rule == "SUSPICIOUS_FILE_DELETE":

        category = "Defense Evasion"

        recommendation = (
            "Investigate file deletion activity and check "
            "for anti-forensics behavior."
        )


    elif incident == "POSSIBLE_DATA_COLLECTION":

        category = "Collection"

        recommendation = (
            "Review user activity and investigate "
            "possible unauthorized data movement."
        )


    else:

        recommendation = (
            "Investigate activity and review related logs."
        )


    alert["risk_score"] = risk
    alert["priority"] = priority
    alert["category"] = category
    alert["recommendation"] = recommendation


    return alert




alerts = load_alerts()


with open(
    "output/enriched_alerts.jsonl",
    "w",
    encoding="utf-8"
) as f:


    for alert in alerts:

        enriched = enrich(alert)

        f.write(
            json.dumps(enriched)
            + "\n"
        )



print("Enrichment complete.")

print(
    f"Alerts enriched: {len(alerts)}"
)