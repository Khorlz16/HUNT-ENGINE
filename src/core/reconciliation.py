import json
import os


SOURCES = [
    "auth",
    "dns",
    "endpoint",
    "firewall",
    "web"
]


SOURCE_DIR = "source"
NORMALIZED_FILE = "output/normalized.jsonl"
QUARANTINE_FILE = "output/quarantine.csv"
OUTPUT_FILE = "output/reconciliation.json"


def count_jsonl(path):

    count = 0

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                count += 1

    return count


def main():

    result = {}

    total_input = 0

    for source in SOURCES:

        path = f"{SOURCE_DIR}/{source}.jsonl"

        count = count_jsonl(path)

        result[source] = {
            "input_rows": count,
            "processed_rows": 0,
            "quarantined_rows": 0
        }

        total_input += count


    # Count normalized events by source

    if os.path.exists(NORMALIZED_FILE):

        with open(
            NORMALIZED_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            for line in file:

                if not line.strip():
                    continue

                event = json.loads(line)

                source = event.get("source")

                if source in result:
                    result[source]["processed_rows"] += 1


    quarantine_total = 0

    if os.path.exists(QUARANTINE_FILE):

        with open(
            QUARANTINE_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            quarantine_total = max(
                sum(1 for _ in file) - 1,
                0
            )


    result["summary"] = {
        "total_input_rows": total_input,
        "normalized_rows": sum(
            result[source]["processed_rows"]
            for source in SOURCES
        ),
        "quarantined_rows": quarantine_total,
        "unaccounted_rows":
            total_input
            -
            sum(
                result[source]["processed_rows"]
                for source in SOURCES
            )
            -
            quarantine_total
    }


    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4
        )


    print("Reconciliation complete.")
    print(result["summary"])


if __name__ == "__main__":
    main()