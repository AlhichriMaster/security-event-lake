"""Deterministic Parquet inputs and independent, timestamp-arithmetic expectations."""

import argparse
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

INITIAL_WINDOW = {
    "window_date_start": "2026-01-01",
    "window_date_end": "2026-01-02",
    "window_hour_start": "22",
    "window_hour_end": "02",
}
LATE_WINDOW = {
    "window_date_start": "2026-01-02",
    "window_date_end": "2026-01-02",
    "window_hour_start": "02",
    "window_hour_end": "03",
}
INITIAL_STAGE = "2026-01-02 02:00:00.000000"
LATE_STAGE = "2026-01-02 03:00:00.000000"
THRESHOLD = 3
COLUMNS = ("event_uid", "event_time", "principal_key", "src_ip", "operation", "outcome")


def event(uid, minute, principal="alice", operation="ListUsers", second=0):
    return dict(
        zip(
            COLUMNS,
            (
                uid,
                datetime(2026, 1, 1, 23, 0) + timedelta(minutes=minute, seconds=second),
                principal,
                "192.0.2.1" if principal == "alice" else "192.0.2.2",
                operation,
                "Failure",
            ),
            strict=True,
        )
    )


def window_counts(rows, minutes, group="src_ip", distinct=False):
    """Inclusive RANGE frames include all peers, even later peers in UID order."""
    counts = {}
    for row in rows:
        lower = row["event_time"] - timedelta(minutes=minutes)
        peers = [
            other
            for other in rows
            if other[group] == row[group] and lower <= other["event_time"] <= row["event_time"]
        ]
        counts[row["event_uid"]] = (
            len({peer["operation"] for peer in peers}) if distinct else len(peers)
        )
    return counts


def threshold_crossings(rows, counts, threshold, group="src_ip"):
    previous = {}
    selected = []
    for row in sorted(rows, key=lambda row: (row[group], row["event_time"], row["event_uid"])):
        count = counts[row["event_uid"]]
        if count >= threshold and previous.get(row[group], 0) < threshold:
            selected.append(row["event_uid"])
        previous[row[group]] = count
    return sorted(selected)


def deduplicate(rows):
    """Choose the lexically first source file; fixture duplicate payloads agree."""
    unique = {}
    for row in sorted(rows, key=lambda row: row["_source_file"]):
        unique.setdefault(row["event_uid"], row)
    return [unique[key] for key in sorted(unique)]


def in_window(date, hour, window):
    arrival = datetime.fromisoformat(f"{date}T{hour}:00:00")
    start = datetime.fromisoformat(
        f"{window['window_date_start']}T{window['window_hour_start']}:00:00"
    )
    end = datetime.fromisoformat(f"{window['window_date_end']}T{window['window_hour_end']}:00:00")
    return start <= arrival < end


def snapshot(rows, staged):
    return [
        [
            *(
                row[key].isoformat(" ", timespec="milliseconds")
                if key == "event_time"
                else row[key]
                for key in COLUMNS
            ),
            row["_source_file"],
            staged[row["event_uid"]],
        ]
        for row in sorted(rows, key=lambda row: row["event_uid"])
    ]


def generate(root):
    # Import only in the generator: run.py and its CLI transport use the standard library.
    import pyarrow as pa
    import pyarrow.parquet as pq

    root = Path(root)
    schema = pa.schema(
        [(key, pa.timestamp("us") if key == "event_time" else pa.string()) for key in COLUMNS]
        + [("_source_file", pa.string()), ("event_time_us", pa.int64())]
    )
    a = event("a", 0)
    b = event("b", 0, operation="ListRoles")
    c = event("c", 5, operation="GetUser")
    d = event("d", 11)
    e = event("e", 11, operation="ListRoles")
    f = event("f", 16, operation="GetUser")
    g = event("g", 30)
    h = event("h", 0, principal="bob")
    i = event("i", 5, principal="bob", operation="ListRoles")
    j = event("j", 10, principal="bob", operation="GetUser")
    k = event("k", 30, operation="ListPolicies")
    reset = event("l", 10)  # Count 2 before the d/e tie reaches 3 at minute 11.
    precision = event("m", 45, principal="precision")
    precision.update(
        src_ip="192.0.2.3", event_time=precision["event_time"].replace(microsecond=123456)
    )
    # Excluded hours on BOTH dates exercise the correlation of date/hour predicates.
    outside = [a] + [event(f"outside-{n:04}", n, principal="outside") for n in range(512)]
    files = [
        ("initial", "2026-01-01", "00", "outside-before", outside),
        ("initial", "2026-01-01", "22", "before-midnight-first", [a, a, b]),
        ("initial", "2026-01-01", "23", "before-midnight-second", [b, c, h]),
        ("initial", "2026-01-02", "00", "first", [a, b]),
        ("initial", "2026-01-02", "00", "second", [b, d, i]),
        ("initial", "2026-01-02", "01", "third", [a, e, f, g, j, reset, precision]),
        ("initial", "2026-01-02", "23", "outside-after", outside),
        ("late", "2026-01-02", "02", "late", [a, c, k, k]),
    ]
    initial_rows, late_rows, all_initial = [], [], []
    for phase, date, hour, label, rows in files:
        digest = hashlib.sha256(label.encode()).hexdigest()
        relative = f"activity/arrival_date={date}/arrival_hour={hour}/{digest}.parquet"
        rows = [
            dict(
                row,
                _source_file=relative,
                event_time_us=(row["event_time"] - datetime(1970, 1, 1))
                // timedelta(microseconds=1),
            )
            for row in rows
        ]
        path = root / phase / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        pq.write_table(pa.Table.from_pylist(rows, schema=schema), path, coerce_timestamps="us")
        if phase == "late":
            if in_window(date, hour, LATE_WINDOW):
                late_rows.extend(rows)
        else:
            all_initial.extend(rows)
            if in_window(date, hour, INITIAL_WINDOW):
                initial_rows.extend(rows)
    initial = deduplicate(initial_rows)
    existing = {row["event_uid"] for row in initial}
    added = [row for row in deduplicate(late_rows) if row["event_uid"] not in existing]
    final = initial + added
    staged = {row["event_uid"]: INITIAL_STAGE for row in initial}
    staged.update({row["event_uid"]: LATE_STAGE for row in added})
    counts = window_counts(final, 5)
    distinct = window_counts(final, 10, group="principal_key", distinct=True)
    expected = {
        "initial_window": INITIAL_WINDOW,
        "late_window": LATE_WINDOW,
        "initial_stage": INITIAL_STAGE,
        "late_stage": LATE_STAGE,
        "threshold": THRESHOLD,
        "precision_uid": precision["event_uid"],
        "precision_rows": [[precision["event_time"].isoformat(" ", timespec="microseconds")]],
        "ties": "RANGE includes all timestamp peers; lag orders event_time then event_uid ASC",
        "initial_snapshot": snapshot(initial, staged),
        "initial_count": len(initial),
        "final_snapshot": snapshot(final, staged),
        "final_count": len(final),
        "new_keys": sorted(row["event_uid"] for row in added),
        "range_counts": [[uid, str(count)] for uid, count in sorted(counts.items())],
        "threshold_crossings": [[uid] for uid in threshold_crossings(final, counts, THRESHOLD)],
        "distinct_counts": [[uid, str(count)] for uid, count in sorted(distinct.items())],
        "scan_window": [[str(sum(len(row["event_uid"]) for row in initial_rows))]],
        "scan_all": [[str(sum(len(row["event_uid"]) for row in all_initial))]],
        "partition_pruning": {"window_bytes_less_than_all": True, "partition_constraint": True},
    }
    root.mkdir(parents=True, exist_ok=True)
    (root / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    generate(parser.parse_args().directory)
