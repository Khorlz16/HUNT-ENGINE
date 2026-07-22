from collections import defaultdict



SENSITIVE_USERS = [
    "admin",
    "svc",
    "contractor"
]


def detect_endpoint_anomalies(events):

    alerts = []

    archive_seen = set()



    for event in events:

        if event.get("source") != "endpoint":
            continue


        action = event.get("action","").lower()

        host = event.get("host")
        user = event.get("user")
        timestamp = event.get("timestamp")



        user_lower = str(user).lower()



        # File deletion

        if "delete" in action:

            alerts.append(
                {
                    "rule":"SUSPICIOUS_FILE_DELETE",
                    "severity":"HIGH",
                    "source":"endpoint",
                    "host":host,
                    "user":user,
                    "timestamp":timestamp,
                    "summary":
                    "File deletion activity detected.",
                    "mitre":
                    {
                        "technique":"T1070.004",
                        "name":"File Deletion",
                        "tactic":"Defense Evasion"
                    }
                }
            )



        # USB / removable media

        if "usb" in action or "removable" in action:

            alerts.append(
                {
                    "rule":
                    "REMOVABLE_MEDIA_ACTIVITY",
                    "severity":
                    "MEDIUM",
                    "source":
                    "endpoint",
                    "host":
                    host,
                    "user":
                    user,
                    "timestamp":
                    timestamp,
                    "summary":
                    "External media activity detected.",
                    "mitre":
                    {
                        "technique":"T1025",
                        "name":
                        "Data from Removable Media",
                        "tactic":
                        "Collection"
                    }
                }
            )



        # Copy only if suspicious

        if "copy" in action:

            if any(
                x in user_lower
                for x in SENSITIVE_USERS
            ):

                alerts.append(
                    {
                        "rule":
                        "FILE_COPY_ACTIVITY",
                        "severity":
                        "MEDIUM",
                        "host":
                        host,
                        "user":
                        user,
                        "timestamp":
                        timestamp,
                        "summary":
                        "Suspicious file staging detected.",
                        "mitre":
                        {
                            "technique":
                            "T1074",
                            "name":
                            "Data Staged",
                            "tactic":
                            "Collection"
                        }
                    }
                )


        # Archive creation
        if any(
            x in action
            for x in [
                "archive",
                "zip",
                "compress"
            ]
        ):

            suspicious_user = (
                user
                and not str(user).lower().startswith("svc-")
            )


            suspicious_host = (
                host
                and (
                    "laptop" in host.lower()
                    or "wkstn" in host.lower()
                )
            )


            if suspicious_user or suspicious_host:

                key = (
                    host,
                    user
                )


                if key not in archive_seen:

                    archive_seen.add(key)


                    alerts.append(
                        {
                            "rule":
                            "DATA_ARCHIVE_CREATED",
                            "severity":
                            "MEDIUM",
                            "source":
                            "endpoint",
                            "host":
                            host,
                            "user":
                            user,
                            "timestamp":
                            timestamp,
                            "summary":
                            "Suspicious archive creation detected.",
                            "mitre":
                            {
                                "technique":
                                "T1560",
                                "name":
                                "Archive Collected Data",
                                "tactic":
                                "Collection"
                            }
                        }
                    )


    return alerts