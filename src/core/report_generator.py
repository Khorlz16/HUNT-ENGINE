import json
from collections import Counter


INPUT_FILE = "output/enriched_alerts.jsonl"
OUTPUT_FILE = "output/final_report.json"



def load_alerts():

    alerts = []

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as f:

        for line in f:

            if line.strip():

                alerts.append(
                    json.loads(line)
                )

    return alerts



def generate_report(alerts):

    severity = Counter()
    categories = Counter()
    techniques = []


    for alert in alerts:

        severity[
            alert.get("severity", "UNKNOWN")
        ] += 1


        categories[
            alert.get("category", "UNKNOWN")
        ] += 1


        mitre = alert.get("mitre")


        if isinstance(mitre, dict):

            techniques.append(mitre)


        elif isinstance(mitre, list):

            techniques.extend(mitre)



    return {

        "summary": {

            "total_alerts": len(alerts),

            "severity_breakdown":
                dict(severity),

            "category_breakdown":
                dict(categories)

        },


        "mitre_techniques":
            techniques,


        "high_priority_alerts": [

            alert

            for alert in alerts

            if alert.get("priority") == "P1"

        ]

    }



def main():

    alerts = load_alerts()

    report = generate_report(alerts)


    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            report,
            f,
            indent=4
        )


    print("Report generation complete.")

    print(
        f"Report alerts: {len(alerts)}"
    )



if __name__ == "__main__":

    main()