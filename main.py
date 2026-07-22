import subprocess


steps = [
    "src/core/normalizer.py",
    "src/core/detection_engine.py",
    "src/core/alert_pipeline.py",
    "src/core/correlation_engine.py",
    "src/core/enrichment_engine.py",
    "src/core/report_generator.py"
]

print("Starting Hunt Engine...\n")


for step in steps:

    print(f"Running {step}")

    result = subprocess.run(
        ["python", step]
    )

    if result.returncode != 0:

        print(
            f"Failed: {step}"
        )

        break


print("\nHunt Engine complete.")