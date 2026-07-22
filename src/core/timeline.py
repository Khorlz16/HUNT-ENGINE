import json
from collections import Counter
from datetime import datetime


events = []

with open("output/normalized.jsonl", "r", encoding="utf-8") as f:

    for line in f:
        try:
            event = json.loads(line)
            events.append(event)

        except json.JSONDecodeError:
            continue


print("\n=== Hunt Engine Timeline ===\n")

print(f"Total events: {len(events)}")


sources = Counter(
    event.get("source")
    for event in events
)


print("\nSources:")

for source, count in sources.items():
    print(f"{source}: {count}")


timestamps = []

for event in events:

    timestamp = event.get("timestamp")

    if timestamp:
        try:
            timestamps.append(
                datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
            )

        except ValueError:
            pass


if timestamps:

    print("\nEarliest event:")
    print(min(timestamps))

    print("\nLatest event:")
    print(max(timestamps))


print("\nFirst 10 events:\n")

for event in events[:10]:
    print(event)