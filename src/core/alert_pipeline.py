import json

from risk_engine import calculate_risk



with open(
    "output/alerts.jsonl",
    "r",
    encoding="utf-8"
) as alerts, open(
    "output/final_alerts.jsonl",
    "w",
    encoding="utf-8"
) as output:


    for line in alerts:

        alert = json.loads(line)


        alert = calculate_risk(
            alert
        )


        output.write(
            json.dumps(alert)
            + "\n"
        )


print("Alert pipeline complete.")