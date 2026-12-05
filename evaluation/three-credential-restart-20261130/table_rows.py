"""Validate recorded decisions and render the four manuscript table rows."""
import itertools

INDEX = {"A": 94567, "B": 517, "C": 94566}
ORDERS = tuple("".join(order) for order in itertools.permutations(INDEX))
POLICIES = {
    "presented": "Presented evidence only",
    "floor": "Registry-wide minimum epoch",
    "denials": "Per-credential denial",
    "list": "Latest complete list",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def table_rows(rows):
    require(len(rows) == 96, "Unexpected number of encounters")
    keys = {(r["order"], r["phase"], r["policy"], r["credential"]) for r in rows}
    expected_keys = {(order, "return", policy, role) for order in ORDERS for policy in POLICIES for role in INDEX}
    expected_keys.update((order, "initial", policy, "A") for order in ORDERS for policy in POLICIES)
    require(keys == expected_keys, "Missing or duplicate encounter")
    for row in rows:
        initial = row["phase"] == "initial"
        require(str(row["presented_epoch"]) == ("1" if initial else "0"), "Unexpected presented epoch")
        require(row["presented_status"] == ("REVOKED" if initial else "VALID"), "Unexpected presented bit")
        if initial:
            require(row["service"] == "Deny", "Initial revocation was missed")
        if row["policy"] == "list":
            require(str(row["consulted_epoch"]) == "1"
                    and str(row["consulted_bit"]) == str(int(row["credential"] in ("A", "B"))),
                    "Retained signed list lookup disagrees with issuer")
        if row["policy"] == "floor":
            require(str(row["floor_before"]) == ("-1" if initial else "1"), "Wrong retained floor")
        if row["policy"] == "denials":
            require(str(row["index_known_before"]) == str(int(not initial and row["credential"] == "A")),
                    "Wrong recorded assignment")
    expected = {"presented": ["Allow"] * 3, "floor": ["Defer"] * 3,
                "denials": ["Deny", "Allow", "Allow"], "list": ["Deny", "Deny", "Allow"]}
    lines = []
    for policy, label in POLICIES.items():
        actions = []
        for role in INDEX:
            decisions = {r["service"] for r in rows if r["phase"] == "return"
                         and r["policy"] == policy and r["credential"] == role}
            require(len(decisions) == 1, "Presentation order changed the decision")
            actions.append(decisions.pop())
        require(actions == expected[policy], "Policy outcomes differ from declared semantics")
        lines.append(" & ".join([label, *actions]) + r" \\")
    return "\n".join(lines) + "\n"
