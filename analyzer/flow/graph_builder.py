from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Set, Tuple
import json

@dataclass(frozen=True)
class Node:
    kind: str
    namespace: str
    name: str

    def id(self) -> str:
        return f"{self.kind}:{self.namespace}/{self.name}"


@dataclass(frozen=True)
class Edge:
    src: Node
    dst: Node
    port: int
    protocol: str

    def key(self) -> Tuple[str, str, int, str]:
        return (self.src.id(), self.dst.id(), self.port, self.protocol)


class ConnectivityGraph:
    def __init__(self):
        self.edges: Dict[Tuple[str, str, int, str], Edge] = {}

    def add_edge(self, edge: Edge):
        self.edges[edge.key()] = edge

    def to_dict(self):
        return {
            "edges": [
                {
                    "src": e.src.id(),
                    "dst": e.dst.id(),
                    "port": e.port,
                    "protocol": e.protocol,
                }
                for e in self.edges.values()
            ]
        }

    def print_summary(self):
        print("Observed Connectivity:\n")
        by_src: Dict[str, Set[str]] = {}

        for e in self.edges.values():
            src = e.src.id()
            dst = f"{e.dst.id()}:{e.port}/{e.protocol}"
            by_src.setdefault(src, set()).add(dst)

        for src in sorted(by_src):
            print(src)
            for dst in sorted(by_src[src]):
                print(f"  -> {dst}")
            print()


def _node_from_side(side: dict) -> Optional[Node]:
    if not isinstance(side, dict):
        return None

    kind = (side.get("kind") or "").strip()
    namespace = (side.get("namespace") or "").strip()
    name = (side.get("name") or "").strip()

    if not kind or not namespace or not name:
        return None

    return Node(kind=kind, namespace=namespace, name=name)


def _proto(flow: dict) -> str:
    p = flow.get("proto") or flow.get("protocol") or flow.get("raw", {}).get("proto")
    if not p:
        return "UNKNOWN"
    return str(p).upper()


def _dst_port(flow: dict) -> int:
    p = flow.get("dst_port")
    if p is None:
        p = flow.get("raw", {}).get("dst_port", 0)
    try:
        return int(p)
    except Exception:
        return 0


def _is_likely_reply_flow(src: Node, dst: Node, port: int) -> bool:
    if port >= 32768:
        return True

    if port >= 49152:
        return True

    return False


def build_graph(
    flows: Iterable[dict],
    *,
    include_services: bool = True,
    drop_kube_apiserver_service: bool = True,
) -> ConnectivityGraph:

    graph = ConnectivityGraph()

    for flow in flows:
        src = _node_from_side(flow.get("src"))
        dst = _node_from_side(flow.get("dst"))

        if not src or not dst:
            continue

        if not include_services:
            if src.kind != "pod" or dst.kind != "pod":
                continue

        if drop_kube_apiserver_service and dst.kind == "service":
            if dst.namespace == "default" and dst.name == "kubernetes":
                continue

        port = _dst_port(flow)
        proto = _proto(flow)

        if _is_likely_reply_flow(src, dst, port):
            continue

        edge = Edge(
            src=src,
            dst=dst,
            port=port,
            protocol=proto,
        )

        graph.add_edge(edge)

    return graph


def load_flows(path: str):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            yield json.loads(line)
