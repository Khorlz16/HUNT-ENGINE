import csv
import json

from schema_maps import SCHEMA_MAPS


SOURCES = [
    "auth",
    "dns",
    "endpoint",
    "firewall",
    "web"
]


def get_nested_value(data, path):

    value = data

    for key in path.split("."):

        if not isinstance(value, dict):
            return None

        value = value.get(key)

    return value


def normalize(event, schema_map, source):

    version = event.get("schema_version")

    if version not in schema_map:
        return None

    mapping = schema_map[version]

    normalized = {
        "source": source,
        "schema_version": version
    }

    for new_field, old_field in mapping.items():
        normalized[new_field] = get_nested_value(
            event,
            old_field
        )

    return normalized


def normalize_file(source, normalized_output, writer):

    file_path = f"source/{source}.jsonl"

    printed = False

    with open(file_path, "r", encoding="utf-8") as f:

        for line in f:

            try:
                event = json.loads(line)

            except json.JSONDecodeError:

                writer.writerow([
                    source,
                    "INVALID_JSON",
                    line.strip()
                ])

                continue


            normalized = normalize(
                event,
                SCHEMA_MAPS[source],
                source
            )


            if normalized is None:

                writer.writerow([
                    source,
                    "UNSUPPORTED_SCHEMA",
                    line.strip()
                ])

                continue


            if normalized.get("timestamp") is None:

                writer.writerow([
                    source,
                    "MISSING_TIMESTAMP",
                    line.strip()
                ])

                continue


            normalized_output.write(
                json.dumps(normalized) + "\n"
            )


            if not printed:

                print(normalized)
                printed = True



quarantine = open(
    "output/quarantine.csv",
    "w",
    newline="",
    encoding="utf-8"
)


writer = csv.writer(quarantine)


writer.writerow([
    "source",
    "reason",
    "raw_line"
])


normalized_output = open(
    "output/normalized.jsonl",
    "w",
    encoding="utf-8"
)



for source in SOURCES:

    print(f"Processing {source}...")

    normalize_file(
        source,
        normalized_output,
        writer
    )


normalized_output.close()
quarantine.close()


print("Normalization complete.")