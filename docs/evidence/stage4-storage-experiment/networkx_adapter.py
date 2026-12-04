"""Offline graph-library comparison with an explicit node-link snapshot."""

import json
from pathlib import Path

import networkx as nx


class Graph:
    def __init__(self, path, method):
        self.path = Path(path)
        self.graph = (nx.node_link_graph(json.loads(self.path.read_bytes()), edges="edges")
                      if self.path.is_file() else nx.MultiDiGraph())

    def load(self, rows):
        for owner, source, target, receipt, kind, state, valid_from, valid_until in rows:
            self.graph.add_edge(f"{owner}:{source}", f"{owner}:{target}", key=receipt,
                                owner=owner, kind=kind, state=state,
                                valid_from=valid_from, valid_until=valid_until)
        self.path.write_text(json.dumps(nx.node_link_data(self.graph, edges="edges"), separators=(",", ":")))

    def prepare(self, mode):
        return None

    def query(self, owner, start, mode):
        from storage_experiment import STATES

        origin = f"{owner}:{start}"
        prefix = f"{owner}:"
        frontier, result = [origin], set()
        for hops in range(1, 4):
            next_frontier = []
            for current in frontier:
                if current not in self.graph:
                    continue
                for _, dest, receipt, data in self.graph.out_edges(current, keys=True, data=True):
                    if data["owner"] != owner or not dest.startswith(prefix):
                        continue
                    if data["state"] not in STATES[mode] or not data["valid_from"] <= 20 < data["valid_until"]:
                        continue
                    next_frontier.append(dest)
                    if dest != origin:
                        result.add((dest[len(prefix):], receipt, hops))
            frontier = next_frontier
        return set(sorted(result)[:64])

    def rollback(self):
        self.graph.add_edge("a:0/agent", "a:0/pending", key="pending",
                            owner="a", state="configured", valid_from=0, valid_until=100)
        try:
            assert ("0/pending", "pending", 1) in self.query("a", "0/agent", "known")
        finally:
            self.graph.remove_edge("a:0/agent", "a:0/pending", key="pending")
            self.graph.remove_node("a:0/pending")

    def close(self):
        return None
