"""Compare isolated projection stores on one deterministic synthetic workload."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import resource
import shutil
import sqlite3
import statistics
import tempfile
import time


STATES = {
    "known": ("configured", "observed"),
    "configured": ("configured",),
    "observed": ("observed",),
    "historical": ("historical",),
}


def fixture(sites):
    rows, cases = [], []
    for owner in ("a", "b"):
        for site in range(sites):
            def put(source, target, kind, state, expires=100):
                edge = f"{owner}:{site}:{source}:{target}"
                rows.append((owner, f"{site}/{source}", f"{site}/{target}",
                             edge, kind, state, 0, expires))

            put("agent", "task", "assigned", "configured")
            put("task", "tool", "authorizes", "configured")
            put("tool", "crm", "invoked", "observed")
            put("task", "old", "authorizes", "configured", expires=10)
            put("task", "ambiguous", "authorizes", "conflicting")
            put("crm", "service", "depends_on", "configured")
            put("service", "runtime", "runs_on", "configured")
            put("runtime", "crm", "supports", "configured")
            put("file", "phone", "served_by", "historical")
            put("feed", "source", "records_to", "stale")

            def case(start, mode, expected):
                wanted = {(f"{site}/{target}", f"{owner}:{site}:{previous}:{target}", depth)
                          for target, previous, depth in expected}
                cases.append((owner, f"{site}/{start}", mode, wanted))

            case("agent", "known", [("task", "agent", 1), ("tool", "task", 2), ("crm", "tool", 3)])
            case("task", "configured", [("tool", "task", 1)])
            case("tool", "observed", [("crm", "tool", 1)])
            case("crm", "known", [("service", "crm", 1), ("runtime", "service", 2)])
            case("file", "known", [])
            case("file", "historical", [("phone", "file", 1)])
            case("feed", "known", [])
            case("missing", "known", [])
    # Injection into ingestion: even overlapping native IDs cannot authorize
    # this edge. The input owner is checked against both endpoint owners.
    proposed = [(*row, row[0], row[0]) for row in rows]
    proposed.append(("a", "0/agent", "0/phone", "foreign", "assigned",
                     "configured", 0, 100, "a", "b"))
    accepted = [row[:-2] for row in proposed if row[0] == row[-2] == row[-1]]
    assert len(proposed) - len(accepted) == 1 and accepted == rows
    return accepted, cases


class Relational:
    def __init__(self, path, method):
        self.db = sqlite3.connect(path)
        self.method = method

    def load(self, rows):
        self.db.executescript("""
            CREATE TABLE edge (
                owner TEXT, src TEXT, dst TEXT, receipt TEXT,
                kind TEXT, state TEXT, valid_from INTEGER, valid_until INTEGER,
                PRIMARY KEY (owner, receipt)
            );
            CREATE INDEX edge_source ON edge(owner, src, state, valid_until);
        """)
        with self.db:
            self.db.executemany("INSERT INTO edge VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)

    def prepare(self, mode):
        return None

    def query(self, owner, start, mode):
        first, *rest = STATES[mode]
        args = {"owner": owner, "first": first, "second": rest[0] if rest else first, "start": start}
        scoped = """eligible AS NOT MATERIALIZED (
            SELECT src, dst, receipt FROM edge INDEXED BY edge_source
            WHERE owner=:owner AND state IN (:first,:second) AND valid_from<=20 AND valid_until>20
        )"""
        if self.method == "fixed":
            sql = f"""WITH {scoped}, walk AS (
                SELECT a.dst, a.receipt, 1 AS hops FROM eligible a WHERE a.src=:start
                UNION ALL
                SELECT b.dst, b.receipt, 2 FROM eligible a JOIN eligible b ON a.dst=b.src WHERE a.src=:start
                UNION ALL
                SELECT c.dst, c.receipt, 3 FROM eligible a JOIN eligible b ON a.dst=b.src
                  JOIN eligible c ON b.dst=c.src WHERE a.src=:start
            ) SELECT DISTINCT dst, receipt, hops FROM walk WHERE dst != :start ORDER BY dst, receipt, hops LIMIT 64"""
        else:
            sql = f"""WITH RECURSIVE {scoped}, walk(dst, receipt, hops) AS (
                SELECT dst, receipt, 1 FROM eligible WHERE src=:start
                UNION ALL
                SELECT e.dst, e.receipt, w.hops+1 FROM walk w JOIN eligible e ON e.src=w.dst
                WHERE w.hops<3
            ) SELECT DISTINCT dst, receipt, hops FROM walk WHERE dst != :start ORDER BY dst, receipt, hops LIMIT 64"""
        return set(self.db.execute(sql, args))

    def rollback(self):
        row = ("a", "0/agent", "0/pending", "pending", "assigned", "configured", 0, 100)
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO edge VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row)
        assert ("0/pending", "pending", 1) in self.query("a", "0/agent", "known")
        self.db.rollback()

    def export(self):
        return list(self.db.execute("SELECT owner, src, dst, receipt, kind, state, valid_from, valid_until FROM edge"))

    def close(self):
        self.db.close()


def percentile(samples, fraction):
    return sorted(samples)[math.ceil(len(samples) * fraction) - 1]


def run(method, sites):
    if method == "graph":
        from graph_adapter import Graph
        factory = Graph
    elif method == "networkx":
        from networkx_adapter import Graph
        factory = Graph
    else:
        factory = Relational
    rows, cases = fixture(sites)
    source_hash = hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "primary"
        start = time.perf_counter_ns()
        store = factory(path, method)
        store.load(rows)
        load_ms = (time.perf_counter_ns() - start) / 1e6
        for mode in STATES:
            store.prepare(mode)
        for owner, start_id, mode, expected in cases:
            actual = store.query(owner, start_id, mode)
            assert actual == expected, (owner, start_id, mode, actual, expected)
        store.rollback()
        assert store.query(*cases[0][:3]) == cases[0][3]

        batches = []
        cpu_start = time.process_time_ns()
        for repeat in range(3):
            durations = []
            by_mode = {mode: [] for mode in STATES}
            for i in range(180):
                case = cases[(i * 71 + repeat * 37) % len(cases)]
                start = time.perf_counter_ns()
                assert store.query(*case[:3]) == case[3]
                ms = (time.perf_counter_ns() - start) / 1e6
                durations.append(ms)
                by_mode[case[2]].append(ms)
            batches.append({
                "samples": len(durations),
                "p50_ms": statistics.median(durations),
                "p95_ms": percentile(durations, .95),
                "max_ms": max(durations),
                "by_mode": {mode: {"samples": len(values), "p95_ms": percentile(values, .95)}
                            for mode, values in by_mode.items() if values},
            })
        cpu_ms = (time.process_time_ns() - cpu_start) / 1e6
        export_start = time.perf_counter_ns()
        if method != "networkx":
            exported = store.export()
            assert sorted(exported) == sorted(rows)
        else:
            exported = []
        export_ms = (time.perf_counter_ns() - export_start) / 1e6
        store.close()

        files = [path] if path.is_file() else [p for p in path.rglob("*") if p.is_file()]
        persisted_bytes = sum(f.stat().st_size for f in files)
        restored = Path(temp) / "copy"
        start = time.perf_counter_ns()
        if path.is_file():
            shutil.copyfile(path, restored)
        else:
            shutil.copytree(path, restored)
        store = factory(restored, method)
        for mode in STATES:
            store.prepare(mode)
        for case in (cases[0], cases[-1], cases[sites * 8]):
            assert store.query(*case[:3]) == case[3]
        copy_reopen_ms = (time.perf_counter_ns() - start) / 1e6
        store.close()
        if exported:
            start = time.perf_counter_ns()
            migrated = factory(Path(temp) / "migrated", method)
            migrated.load(exported)
            for case in (cases[0], cases[-1], cases[sites * 8]):
                migrated.prepare(case[2])
                assert migrated.query(*case[:3]) == case[3]
            migrated.close()
            migration_ms = (time.perf_counter_ns() - start) / 1e6
        else:
            migration_ms = None
    return {
        "method": method, "sites_per_owner": sites, "rows": len(rows),
        "input_sha256": source_hash, "oracle_cases": len(cases),
        "load_ms": load_ms, "copy_reopen_ms": copy_reopen_ms,
        "persisted_bytes": persisted_bytes, "export_ms": export_ms, "logical_migration_ms": migration_ms,
        "warm_query_cpu_ms": cpu_ms, "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "batches": batches, "rollback": "PASS", "restore_samples": 3,
        "sqlite_version": sqlite3.sqlite_version, "foreign_rows_refused": 1,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("method", choices=("fixed", "recursive", "graph", "networkx"))
    parser.add_argument("sites", type=int, choices=(1, 100, 1000))
    args = parser.parse_args()
    print(json.dumps(run(args.method, args.sites), indent=2))
