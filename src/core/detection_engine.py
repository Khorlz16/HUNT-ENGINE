import json

from rules.auth_rules import detect_brute_force
from rules.dns_rules import detect_dns_anomalies
from rules.endpoint_rules import detect_endpoint_anomalies
from rules.network_rules import detect_network_anomalies



def load_events():

    events = []


    with open(
        "output/normalized.jsonl",
        "r",
        encoding="utf-8"
    ) as f:

        for line in f:

            try:

                events.append(
                    json.loads(line)
                )

            except json.JSONDecodeError:

                continue


    return events




events = load_events()



rules = [

    detect_brute_force,

    detect_dns_anomalies,

    detect_endpoint_anomalies,

    detect_network_anomalies

]



alerts = []



for rule in rules:

    alerts.extend(
        rule(events)
    )




with open(
    "output/alerts.jsonl",
    "w",
    encoding="utf-8"
) as f:

    for alert in alerts:

        f.write(
            json.dumps(alert) + "\n"
        )



print("Detection complete.")

print(
    f"Events analysed: {len(events)}"
)

print(
    f"Alerts generated: {len(alerts)}"
)