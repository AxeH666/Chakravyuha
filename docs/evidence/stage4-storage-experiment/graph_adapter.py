"""Dedicated graph database arm for the isolated Stage 4.1 comparison."""

import csv
from pathlib import Path
import tempfile

import ladybug


QUERY = """
MATCH p=(a:Asset)-[:Fact*1..3]->(z:Asset)
WHERE a.id=$start AND z.owner=$owner AND z.id<>a.id
  AND all(e IN rels(p) WHERE e.owner={edge_owner} AND e.state IN {edge_states}
      AND e.valid_from<=20 AND e.valid_until>20)
RETURN DISTINCT z.local_id, list_extract(properties(rels(p),'receipt'),length(p)), length(p)
ORDER BY z.local_id, list_extract(properties(rels(p),'receipt'),length(p)), length(p)
LIMIT 64
"""


class Graph:
    def __init__(self, path, method):
        self.db = ladybug.Database(path, buffer_pool_size=64 * 1024 * 1024, max_num_threads=1)
        self.conn = ladybug.Connection(self.db, num_threads=1)
        self.conn.set_query_timeout(1000)
        self.statement = None

    def load(self, rows):
        self.conn.execute("CREATE NODE TABLE Asset(id STRING, owner STRING, local_id STRING, PRIMARY KEY(id))")
        self.conn.execute("""CREATE REL TABLE Fact(FROM Asset TO Asset, owner STRING, receipt STRING,
                          kind STRING, state STRING, valid_from INT64, valid_until INT64)""")
        nodes = set()
        for owner, source, dest, *_ in rows:
            nodes.update(((f"{owner}:{source}", owner, source), (f"{owner}:{dest}", owner, dest)))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            node_path = directory / "nodes.csv"
            edge_path = directory / "edges.csv"
            with node_path.open("w", newline="") as stream:
                csv.writer(stream).writerows(sorted(nodes))
            with edge_path.open("w", newline="") as stream:
                csv.writer(stream).writerows((f"{owner}:{source}", f"{owner}:{dest}", owner, *fields)
                                            for owner, source, dest, *fields in rows)
            self.conn.execute(f'COPY Asset FROM "{node_path}" (HEADER=false)')
            self.conn.execute(f'COPY Fact FROM "{edge_path}" (HEADER=false)')

    def prepare(self, mode):
        # The language preserves named parameters. Each query binds a scoped
        # exact owner and local start node to the common statement.
        if self.statement is None:
            self.statement = QUERY

    def query(self, owner, start, mode):
        from storage_experiment import STATES

        import json

        assert owner in ("a", "b")
        statement = self.statement.format(edge_owner=json.dumps(owner),
                                          edge_states=json.dumps(STATES[mode]))
        result = self.conn.execute(statement, {"owner": owner, "start": f"{owner}:{start}"})
        try:
            return {tuple(result.get_next()) for _ in range(result.get_num_tuples())}
        finally:
            result.close()

    def rollback(self):
        self.conn.execute("BEGIN TRANSACTION")
        try:
            self.conn.execute("CREATE (:Asset {id:'a:0/pending',owner:'a',local_id:'0/pending'})")
            self.conn.execute("""
                MATCH (a:Asset {id:'a:0/agent'}), (b:Asset {id:'a:0/pending'})
                CREATE (a)-[:Fact {owner:'a',receipt:'pending',kind:'assigned',state:'configured',
                                  valid_from:0,valid_until:100}]->(b)
            """)
            assert ("0/pending", "pending", 1) in self.query("a", "0/agent", "known")
        finally:
            self.conn.execute("ROLLBACK")

    def export(self):
        result = self.conn.execute("""
            MATCH (a:Asset)-[e:Fact]->(b:Asset)
            RETURN e.owner, a.local_id, b.local_id, e.receipt, e.kind, e.state, e.valid_from, e.valid_until
        """)
        try:
            return [tuple(result.get_next()) for _ in range(result.get_num_tuples())]
        finally:
            result.close()

    def close(self):
        self.conn.close()
        self.db.close()
