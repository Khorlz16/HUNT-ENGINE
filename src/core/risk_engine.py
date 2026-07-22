def calculate_risk(alert):

    score = 0


    rule = alert.get("rule")


    if rule == "BRUTE_FORCE_LOGIN":

        attempts = alert.get(
            "failed_attempts",
            0
        )


        if attempts >= 20:
            score += 80

        elif attempts >= 10:
            score += 60

        elif attempts >= 5:
            score += 40



    # boost for important accounts

    enrichment = alert.get(
        "enrichment",
        {}
    )


    users = enrichment.get(
        "users",
        []
    )


    if "admin" in users:

        score += 20


    # cap score

    if score > 100:
        score = 100



    if score >= 80:
        severity = "CRITICAL"

    elif score >= 60:
        severity = "HIGH"

    elif score >= 40:
        severity = "MEDIUM"

    else:
        severity = "LOW"



    alert["risk_score"] = score
    alert["severity"] = severity


    return alert