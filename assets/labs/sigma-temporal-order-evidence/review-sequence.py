"""Compare two temporal hypotheses for synthetic maintenance markers."""
import csv
from pathlib import Path
import sqlite3


def main():
    source = Path(__file__).with_name("maintenance-events.csv")
    with source.open(encoding="utf-8", newline="") as handle:
        data = list(csv.DictReader(handle))

    with sqlite3.connect(":memory:") as db:
        db.execute("""
            CREATE TABLE markers (
                case_name TEXT, asset TEXT, run_id TEXT,
                stage TEXT, event_s INTEGER, arrival_s INTEGER
            )
        """)
        db.executemany(
            "INSERT INTO markers VALUES (?, ?, ?, ?, ?, ?)",
            [
                (row["case"], row["asset"] or None, row["run_id"] or None,
                 row["stage"], int(row["event_s"]), int(row["arrival_s"]))
                for row in data
            ],
        )
        matches = {
            case: (nearby, ordered)
            for case, nearby, ordered in db.execute("""
                SELECT a.case_name, 1,
                       MAX(a.event_s < b.event_s AND b.event_s < c.event_s)
                FROM markers a
                JOIN markers b
                  ON b.case_name = a.case_name
                 AND b.asset = a.asset AND b.run_id = a.run_id
                JOIN markers c
                  ON c.case_name = a.case_name
                 AND c.asset = a.asset AND c.run_id = a.run_id
                WHERE a.stage = 'approved'
                  AND b.stage = 'applied'
                  AND c.stage = 'healthy'
                  AND MAX(a.event_s, b.event_s, c.event_s)
                    - MIN(a.event_s, b.event_s, c.event_s) <= 300
                GROUP BY a.case_name
            """)
        }
    print("case,temporal,temporal_ordered")
    for name in dict.fromkeys(row["case"] for row in data):
        nearby, ordered = matches.get(name, (0, 0))
        print(f"{name},{nearby},{ordered}")


if __name__ == "__main__":
    main()
