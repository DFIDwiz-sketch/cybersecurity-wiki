"""Exercise only the source ordering of already evaluated synthetic GPO lists."""
import json


USER = [
    ("Staff-Baseline", {"display_label": "Staff session", "help_tip": "On"}),
]
HOST = [
    ("Room-Baseline", {"display_label": "Training room"}),
]
HOST_WITH_OVERRIDE = [
    *HOST,
    ("Desk-Overlay", {"display_label": "Training desk"}),
]


def evaluate(mode, user, host):
    if mode not in ("Normal", "Merge", "Replace"):
        return {"status": "insufficient-evidence", "reason": "effective mode unknown"}
    if mode != "Replace" and user is None:
        return {"status": "insufficient-evidence", "reason": "user list missing"}
    if mode != "Normal" and host is None:
        return {"status": "insufficient-evidence", "reason": "computer list missing"}

    if mode == "Normal":
        ordered = user
    elif mode == "Replace":
        ordered = host
    else:
        ordered = [*user, *host]

    settings = {}
    for policy, declarations in ordered:
        for setting, value in declarations.items():
            settings[setting] = {"value": value, "source": policy}
    return {"status": "evaluated", "settings": settings}


STAFF_LABEL = {"value": "Staff session", "source": "Staff-Baseline"}
ROOM_LABEL = {"value": "Training room", "source": "Room-Baseline"}
DESK_LABEL = {"value": "Training desk", "source": "Desk-Overlay"}
TIP = {"value": "On", "source": "Staff-Baseline"}
CASES = [
    ("G01", "Normal", USER, None, {"display_label": STAFF_LABEL, "help_tip": TIP}),
    ("G02", "Merge", USER, HOST, {"display_label": ROOM_LABEL, "help_tip": TIP}),
    ("G03", "Replace", USER, HOST, {"display_label": ROOM_LABEL}),
    ("G04", "Merge", USER, [], {"display_label": STAFF_LABEL, "help_tip": TIP}),
    ("G05", "Replace", USER, [], {}),
    ("G06", "Merge", USER, HOST_WITH_OVERRIDE, {"display_label": DESK_LABEL, "help_tip": TIP}),
    ("G07", "Merge", USER, None, "computer list missing"),
    ("G08", None, USER, HOST, "effective mode unknown"),
]


def main():
    for name, mode, user, host, expected in CASES:
        result = evaluate(mode, user, host)
        if isinstance(expected, str):
            reference = {"status": "insufficient-evidence", "reason": expected}
        else:
            reference = {"status": "evaluated", "settings": expected}
        if result != reference:
            raise RuntimeError(f"{name}: expected {reference!r}, got {result!r}")
        print(f"{name} {mode or 'Unknown'}: {json.dumps(result, sort_keys=True)}")
    print(f"{len(CASES)} controls passed.")


if __name__ == "__main__":
    main()
