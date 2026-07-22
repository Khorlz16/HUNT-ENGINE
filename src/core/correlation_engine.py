import json


def load_alerts():

    alerts = []

    with open(
        "output/alerts.jsonl",
        "r",
        encoding="utf-8"
    ) as f:

        for line in f:

            if line.strip():

                alerts.append(
                    json.loads(line)
                )

    return alerts



alerts = load_alerts()



correlated = []



media_activity = None
copy_activity = None



for alert in alerts:


    rule = alert.get("rule")


    if rule == "REMOVABLE_MEDIA_ACTIVITY":

        media_activity = alert


    elif rule == "FILE_COPY_ACTIVITY":

        copy_activity = alert


    else:

        correlated.append(alert)




if media_activity and copy_activity:


    incident = {

        "incident": "POSSIBLE_DATA_COLLECTION",

        "severity": "HIGH",

        "host": media_activity.get("host"),

        "user": media_activity.get("user"),

        "related_alerts": [

            "REMOVABLE_MEDIA_ACTIVITY",

            "FILE_COPY_ACTIVITY"

        ],

        "mitre": [

            {
                "technique": "T1025",
                "name": "Data from Removable Media"
            },

            {
                "technique": "T1074",
                "name": "Data Staged"
            }

        ],

        "summary":
            "Removable media activity followed by file staging detected."

    }


    correlated.append(
        incident
    )





with open(
    "output/correlated_alerts.jsonl",
    "w",
    encoding="utf-8"
) as f:


    for alert in correlated:

        f.write(
            json.dumps(alert)
            + "\n"
        )



print("Correlation complete.")

print(
    f"Events loaded: {len(alerts)}"
)

print(
    f"Alerts correlated: {len(correlated)}"
)