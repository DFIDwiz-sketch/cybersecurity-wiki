"""Compare literal JSON field presence with a SQLite extraction-null test."""

from contextlib import closing
import json
import sqlite3


def event(**fields):
    return {"EventID": 4688, **fields}


normal = event(CommandLine="example-viewer.exe sample.txt")
CASES = [
    ("A", normal, normal),
    ("B", event(CommandLine=None), event(CommandLine=None)),
    ("C", event(), event()),
    ("D", event(CommandLine=""), event(CommandLine="")),
    ("E", event(CommandLine="null"), event(CommandLine="null")),
    ("F", normal, event(ProcessCommandLine=normal["CommandLine"])),
    ("G", normal, None),
    ("H", {"EventID": 4689}, {"EventID": 4689}),
]

QUERY = """
WITH fields AS (
    SELECT case_id, indexed, json_extract(source, '$.EventID') AS event_id,
           json_type(source, '$.CommandLine') AS source_type,
           json_type(indexed, '$.CommandLine') AS indexed_type,
           json_extract(indexed, '$.CommandLine') AS indexed_value
    FROM observations
)
SELECT case_id, coalesce(source_type, 'missing'),
       CASE
         WHEN event_id <> 4688 THEN 'out-of-scope'
         WHEN indexed IS NULL THEN 'unindexed'
         WHEN indexed_type IS NULL THEN 'missing'
         WHEN indexed_type = 'null' THEN 'json-null'
         WHEN indexed_type = 'text' AND indexed_value = '' THEN 'empty'
         WHEN indexed_type = 'text' AND indexed_value = 'null' THEN 'literal-null'
         ELSE indexed_type
       END AS state,
       CASE WHEN indexed IS NULL OR event_id <> 4688 THEN 'n/a'
            WHEN indexed_type IS NOT NULL THEN 'yes' ELSE 'no' END AS present,
       CASE WHEN indexed IS NULL OR event_id <> 4688 THEN 'n/a'
            WHEN indexed_value IS NULL THEN 'yes' ELSE 'no' END AS extract_is_null
FROM fields ORDER BY case_id
"""


def main():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE observations(case_id TEXT, source TEXT, indexed TEXT)")
        inputs = [
            (key, json.dumps(source), None if indexed is None else json.dumps(indexed))
            for key, source, indexed in CASES
        ]
        db.executemany("INSERT INTO observations VALUES (?, ?, ?)", inputs)
        for key, source_type, state, present, extract_is_null in db.execute(QUERY):
            print(f"{key} source={source_type} indexed={state} presence={present} extract-null={extract_is_null}")


if __name__ == "__main__":
    main()
