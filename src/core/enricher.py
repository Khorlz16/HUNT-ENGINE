import json
from datetime import datetime, timedelta


CONTEXT_MINUTES = 5


def parse_time(value):

    if not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

    except ValueError:
        return None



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



def enrich_alert(alert, events):

    related = []

    alert_time = parse_time(
        alert.get("first_seen")
    )

    alert_ip = alert.get("source_ip")
    alert_user = alert.get("user")
    alert_host = alert.get("host")


    if alert_time:

        start = alert_time - timedelta(
            minutes=CONTEXT_MINUTES
        )

        end = alert_time + timedelta(
            minutes=CONTEXT_MINUTES
        )


        for event in events:

            event_time = parse_time(
                event.get("timestamp")
            )


            if not event_time:
                continue


            # Time boundary
            if not (start <= event_time <= end):
                continue


            match = False


            # Correlation checks

            if alert_ip and event.get("ip") == alert_ip:
                match = True


            if alert_user and event.get("user") == alert_user:
                match = True


            if alert_host and event.get("host") == alert_host:
                match = True



            if match:
                related.append(event)



    users = set()
    hosts = set()
    ips = set()
    sources = set()

    timeline = []


    for event in related:

        if event.get("user"):
            users.add(event["user"])

        if event.get("host"):
            hosts.add(event["host"])

        if event.get("ip"):
            ips.add(event["ip"])

        if event.get("source"):
            sources.add(event["source"])


        timeline.append({

            "timestamp": event.get("timestamp"),

            "source": event.get("source"),

            "action": event.get("action"),

            "ip": event.get("ip"),

            "host": event.get("host")

        })



    alert["enrichment"] = {


        "related_events": len(related),


        "users": list(users),


        "hosts": list(hosts),


        "ips": list(ips),


        "sources": list(sources),


        "timeline": timeline[:20]

    }


    return alert



events = load_events()



with open(
    "output/alerts.jsonl",
    "r",
    encoding="utf-8"
) as alerts_file, open(
    "output/enriched_alerts.jsonl",
    "w",
    encoding="utf-8"
) as output:


    for line in alerts_file:

        try:

            alert = json.loads(line)


        except json.JSONDecodeError:

            continue



        enriched = enrich_alert(
            alert,
            events
        )


        output.write(
            json.dumps(enriched) + "\n"
        )



print("Enrichment complete.")
print(f"Events loaded: {len(events)}")