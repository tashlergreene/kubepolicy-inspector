#!/usr/bin/env python3

import argparse
import json
import re
from typing import Dict, Iterable, List, Optional, Tuple


DEPLOYMENT_HASH_RE = re.compile(r"^(?P<base>.+)-[a-f0-9]{9,10}-[a-z0-9]{5}$")
REPLICASET_HASH_RE = re.compile(r"^(?P<base>.+)-[a-f0-9]{9,10}$")
STATEFULSET_ORDINAL_RE = re.compile(r"^(?P<base>.+)-\d+$")


class PodInventory:
    def __init__(self, pods_json_path: Optional[str]):
        self.by_namespace_name: Dict[Tuple[str, str], dict] = {}
        if pods_json_path:
            with open(pods_json_path, "r", encoding="utf-8") as f:
                obj = json.load(f)
            for item in obj.get("items", []):
                meta = item.get("metadata", {}) or {}
                ns = meta.get("namespace", "default")
                name = meta.get("name")
                if name:
                    self.by_namespace_name[(ns, name)] = item

    def get(self, namespace: Optional[str], name: Optional[str]) -> Optional[dict]:
        if not namespace or not name:
            return None
        return self.by_namespace_name.get((namespace, name))


def load_flows(path: str) -> Iterable[dict]:
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def best_workload_name(
    pod_name: Optional[str],
    labels: Dict[str, str],
    owner_refs: List[dict],
) -> Optional[str]:
    if labels.get("app.kubernetes.io/name"):
        return labels["app.kubernetes.io/name"]
    if labels.get("app"):
        return labels["app"]
    if labels.get("k8s-app"):
        return labels["k8s-app"]

    if owner_refs:
        owner = owner_refs[0] or {}
        kind = str(owner.get("kind", ""))
        name = owner.get("name")
        if name:
            if kind == "ReplicaSet":
                m = REPLICASET_HASH_RE.match(name)
                return m.group("base") if m else name
            return name

    if pod_name:
        for regex in (DEPLOYMENT_HASH_RE, REPLICASET_HASH_RE, STATEFULSET_ORDINAL_RE):
            m = regex.match(pod_name)
            if m:
                return m.group("base")
        return pod_name

    return None


def identity_for_endpoint(endpoint: dict, inventory: PodInventory, identity_mode: str) -> Optional[dict]:
    if not isinstance(endpoint, dict):
        return None

    kind = endpoint.get("kind")
    namespace = endpoint.get("namespace") or endpoint.get("ns") or "default"
    name = endpoint.get("name")
    ip = endpoint.get("ip")

    if kind == "pod":
        pod_obj = inventory.get(namespace, name)
        labels = (((pod_obj or {}).get("metadata") or {}).get("labels") or {})
        owner_refs = (((pod_obj or {}).get("metadata") or {}).get("ownerReferences") or [])
        workload_name = best_workload_name(name, labels, owner_refs)

        if identity_mode == "workload" and workload_name:
            node_name = workload_name
        else:
            node_name = name

        if not node_name:
            return None

        return {
            "node_id": f"pod:{namespace}/{node_name}",
            "kind": kind,
            "namespace": namespace,
            "name": name,
            "stable_name": node_name,
            "labels": labels,
            "workload_name": workload_name,
            "ip": ip,
        }

    if kind == "service":
        if not name:
            service_key = endpoint.get("service_key")
            if service_key and "/" in service_key:
                namespace, name = service_key.split("/", 1)

        if not name:
            return None

        return {
            "node_id": f"service:{namespace}/{name}",
            "kind": kind,
            "namespace": namespace,
            "name": name,
            "stable_name": name,
            "labels": {},
            "workload_name": None,
            "ip": ip,
        }

    return None


def edge_key(src_id: str, dst_id: str, proto: str, port: Optional[int]) -> Tuple[str, str, str, Optional[int]]:
    return (src_id, dst_id, proto, port)


def graph_summary(edges: List[dict], nodes: Dict[str, dict]) -> dict:
    return {
        "nodes_total": len(nodes),
        "edges_total": len(edges),
        "pod_nodes_total": sum(1 for n in nodes.values() if n.get("kind") == "pod"),
        "service_nodes_total": sum(1 for n in nodes.values() if n.get("kind") == "service"),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Build workload connectivity graph from normalized flows"
    )
    parser.add_argument("flows", help="Path to normalized flows.ndjson")
    parser.add_argument("--output", help="Write graph JSON to file")
    parser.add_argument(
        "--pods-only",
        action="store_true",
        help="Only keep pod->pod edges",
    )
    parser.add_argument(
        "--keep-kube-apiserver",
        action="store_true",
        help="Keep edges to default/kubernetes service",
    )
    parser.add_argument(
        "--pods-json",
        help="Optional kubectl pods inventory used to normalize pod names to stable workload names",
    )
    parser.add_argument(
        "--identity-mode",
        choices=["pod", "workload"],
        default="workload",
        help="Use raw pod names or stable workload identities",
    )
    args = parser.parse_args()

    inventory = PodInventory(args.pods_json)
    edges_map: Dict[Tuple[str, str, str, Optional[int]], dict] = {}
    nodes: Dict[str, dict] = {}

    for rec in load_flows(args.flows):
        src = identity_for_endpoint(rec.get("src"), inventory, args.identity_mode)
        dst = identity_for_endpoint(rec.get("dst"), inventory, args.identity_mode)

        if not src or not dst:
            continue

        if args.pods_only and (src["kind"] != "pod" or dst["kind"] != "pod"):
            continue

        if not args.keep_kube_apiserver and dst["node_id"] == "service:default/kubernetes":
            continue

        proto = str(rec.get("proto") or rec.get("protocol") or "UNKNOWN").upper()
        port = rec.get("dst_port") or rec.get("port")
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None

        nodes[src["node_id"]] = {
            "id": src["node_id"],
            "kind": src["kind"],
            "namespace": src["namespace"],
            "name": src["stable_name"],
            "raw_name": src["name"],
            "workload_name": src.get("workload_name"),
            "labels": src.get("labels", {}),
        }
        nodes[dst["node_id"]] = {
            "id": dst["node_id"],
            "kind": dst["kind"],
            "namespace": dst["namespace"],
            "name": dst["stable_name"],
            "raw_name": dst["name"],
            "workload_name": dst.get("workload_name"),
            "labels": dst.get("labels", {}),
        }

        key = edge_key(src["node_id"], dst["node_id"], proto, port)
        item = edges_map.setdefault(
            key,
            {
                "src": src["node_id"],
                "dst": dst["node_id"],
                "protocol": proto,
                "dst_port": port,
                "count": 0,
                "src_raw_names": set(),
                "dst_raw_names": set(),
            },
        )
        item["count"] += 1
        if src.get("name"):
            item["src_raw_names"].add(src["name"])
        if dst.get("name"):
            item["dst_raw_names"].add(dst["name"])

    edges: List[dict] = []
    for item in edges_map.values():
        edges.append(
            {
                "src": item["src"],
                "dst": item["dst"],
                "protocol": item["protocol"],
                "dst_port": item["dst_port"],
                "count": item["count"],
                "src_raw_names": sorted(item["src_raw_names"]),
                "dst_raw_names": sorted(item["dst_raw_names"]),
            }
        )

    edges.sort(
        key=lambda e: (
            e["src"],
            e["dst"],
            e.get("dst_port") is None,
            e.get("dst_port") or -1,
            e["protocol"],
        )
    )

    out = {
        "schema_version": "observed_flow_graph.v3",
        "identity_mode": args.identity_mode,
        "nodes": [nodes[k] for k in sorted(nodes.keys())],
        "edges": edges,
        "summary": graph_summary(edges, nodes),
    }

    print(f"Nodes total: {out['summary']['nodes_total']}")
    print(f"Edges total: {out['summary']['edges_total']}")
    print(f"Pod nodes total: {out['summary']['pod_nodes_total']}")
    print(f"Service nodes total: {out['summary']['service_nodes_total']}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
