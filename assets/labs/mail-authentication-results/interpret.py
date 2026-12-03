"""Correlate normalized synthetic observations with independent gateway evidence."""
import csv
from collections import defaultdict
from pathlib import Path

TRUSTED_GATEWAY = "mx.receiver.test"


def read_csv(name):
    with Path(__file__).with_name(name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def explain(observations, gateway_records):
    direct = [row for row in observations if row["field"] == "Authentication-Results"]
    if not direct:
        return "no-local-report"

    # The acquisition record in this exercise independently maps an observation
    # to its source. Real gateways may not provide such a record.
    confirmed = []
    for row in direct:
        records = [
            record for record in gateway_records
            if record["observation"] == row["observation"]
        ]
        if len(records) != 1:
            continue
        record = records[0]
        if (
            record["source"] == TRUSTED_GATEWAY
            and row["authserv_id"] == TRUSTED_GATEWAY
            and record["capture_ref"] == row["capture_ref"]
            and record["dmarc"] == row["dmarc"]
            and record["dmarc"] in {"pass", "fail"}
        ):
            confirmed.append(record["dmarc"])

    if len(confirmed) == 1:
        return "confirmed-" + confirmed[0]
    if len(confirmed) > 1:
        return "review-multiple-local-reports"
    return "unconfirmed"


def main():
    messages = defaultdict(list)
    records = defaultdict(list)
    for row in read_csv("observations.csv"):
        messages[row["case"]].append(row)
    for row in read_csv("gateway-records.csv"):
        records[row["case"]].append(row)

    print("case,conclusion")
    for case, observations in messages.items():
        print(f"{case},{explain(observations, records[case])}")


if __name__ == "__main__":
    main()
