"""Classify fixture events against positive AWS selector clauses, offline."""
import json
from pathlib import Path


def field_result(event, clause):
    field = clause["Field"]
    operator, values = next(
        (key, value) for key, value in clause.items() if key != "Field"
    )
    if operator not in {"Equals", "StartsWith"}:
        raise ValueError(f"Unsupported fixture operator: {operator}")
    if field not in event:
        return None
    value = event[field]
    if isinstance(value, bool):
        value = str(value).lower()
    if operator == "Equals":
        return value in values
    return any(value.startswith(prefix) for prefix in values)


def assess(event, selectors):
    incomplete = False
    for selector in selectors:
        results = [field_result(event, item) for item in selector["FieldSelectors"]]
        if all(result is True for result in results):
            return "in-scope"
        if False not in results:
            incomplete = True
    return "insufficient-fields" if incomplete else "outside-scope"


def main():
    fixture = Path(__file__).with_name("selector-cases.json")
    data = json.loads(fixture.read_text(encoding="utf-8"))
    print("case,selector-assessment")
    for event in data["events"]:
        print(f"{event['case']},{assess(event, data['selectors'])}")


if __name__ == "__main__":
    main()
