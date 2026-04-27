#!/usr/bin/env python3
import argparse
import json
import sys
import time
from dataclasses import dataclass
from typing import Dict, Any, List, Optional, Tuple

from kubernetes import client, config


def load_kube_config():
    try:
        config.load_incluster_config()
    except Exception:
        config.load_kube_config()


def svc_key(ns: str, name: str) -> str:
    return f"{ns}/{name}"


@dataclass
class PodIdentity:
    namespace: str
    name: str
    uid: str
    node: str
    labels: Dict[str, str]


@dataclass
class ServiceIdentity:
    namespace: str
    name: str
    cluster_ip: str
    selector: Dict[str, str]


class K8sIndex:
    def __init__(self):
        self.pod_by_ip: Dict[str, PodIdentity] = {}
        self.svc_by_clusterip: Dict[str, ServiceIdentity] = {}
        self.backends_by_svc: Dict[str, List[Tuple[str, int]]] = {}

    def refresh(self):
        v1 = client.CoreV1Api()

        # Pods
        self.pod_by_ip.clear()
        pods = v1.list_pod_for_all_namespaces(watch=False)
        for p in pods.items:
            ip = (p.status.pod_ip or "").strip()
            if not ip:
                continue
            self.pod_by_ip[ip] = PodIdentity(
                namespace=p.metadata.namespace,
                name=p.metadata.name,
                uid=str(p.metadata.uid),
                node=p.spec.node_name or "",
                labels=p.metadata.labels or {},
            )

        # Services (ClusterIP)
        self.svc_by_clusterip.clear()
        svcs = v1.list_service_for_all_namespaces(watch=False)
        for s in svcs.items:
            cip = (s.spec.cluster_ip or "").strip()
            if not cip or cip == "None":
                continue
            self.svc_by_clusterip[cip] = ServiceIdentity(
                namespace=s.metadata.namespace,
                name=s.metadata.name,
                cluster_ip=cip,
                selector=s.spec.selector or {},
            )

        # Endpoints -> service backends
        self.backends_by_svc.clear()
        eps = v1.list_endpoints_for_all_namespaces(watch=False)
        for e in eps.items:
            key = svc_key(e.metadata.namespace, e.metadata.name)
            out: List[Tuple[str, int]] = []
            for subset in (e.subsets or []):
                ports = subset.ports or []
                addrs = subset.addresses or []
                for a in addrs:
                    if not a.ip:
                        continue
                    for p in ports:
                        if p.port is None:
                            continue
                        out.append((a.ip, int(p.port)))
            if out:
                # de-dupe stable
                out = sorted(set(out))
                self.backends_by_svc[key] = out

    def resolve_entity(self, ip: str) -> Dict[str, Any]:
        if ip in self.pod_by_ip:
            p = self.pod_by_ip[ip]
            return {
                "kind": "pod",
                "ip": ip,
                "namespace": p.namespace,
                "name": p.name,
                "uid": p.uid,
                "node": p.node,
                "labels": p.labels,
            }

        if ip in self.svc_by_clusterip:
            s = self.svc_by_clusterip[ip]
            key = svc_key(s.namespace, s.name)
            return {
                "kind": "service",
                "ip": ip,
                "namespace": s.namespace,
                "name": s.name,
                "service_key": key,
                "selector": s.selector,
                "backends": [
                    {"ip": bip, "port": bport}
                    for (bip, bport) in self.backends_by_svc.get(key, [])
                ],
            }

        return {
            "kind": "external",
            "ip": ip,
        }


def normalize_record(raw: Dict[str, Any], idx: K8sIndex) -> Optional[Dict[str, Any]]:
    if "ts" not in raw or "src_ip" not in raw or "dst_ip" not in raw:
        return None

    proto = raw.get("proto")
    if proto not in ("tcp", "udp"):
        return None

    out = {
        "schema_version": "flow_record.v1",
        "ts": raw["ts"],
        "proto": proto,
        "src": idx.resolve_entity(raw["src_ip"]),
        "dst": idx.resolve_entity(raw["dst_ip"]),
        "src_port": raw.get("src_port"),
        "dst_port": raw.get("dst_port"),
        "ip_proto": raw.get("ip_proto"),
        "raw": raw,  # keep original for traceability during prototype
    }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="in_path", default="-", help="Input NDJSON file (default stdin)")
    ap.add_argument("--out", dest="out_path", default="-", help="Output NDJSON file (default stdout)")
    ap.add_argument("--refresh-seconds", type=int, default=10, help="Metadata refresh interval")
    args = ap.parse_args()

    load_kube_config()
    idx = K8sIndex()
    idx.refresh()
    last_refresh = time.time()

    inf = sys.stdin if args.in_path == "-" else open(args.in_path, "r", encoding="utf-8")
    outf = sys.stdout if args.out_path == "-" else open(args.out_path, "w", encoding="utf-8")

    kept = 0
    total = 0

    for line in inf:
        line = line.strip()
        if not line:
            continue
        total += 1

        now = time.time()
        if now - last_refresh >= args.refresh_seconds:
            idx.refresh()
            last_refresh = now

        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue

        norm = normalize_record(raw, idx)
        if norm is None:
            continue

        outf.write(json.dumps(norm) + "\n")
        kept += 1

        if kept % 200 == 0:
            print(f"[normalizer] total={total} normalized={kept}", file=sys.stderr)

    if inf is not sys.stdin:
        inf.close()
    if outf is not sys.stdout:
        outf.close()

    print(f"[normalizer] done total={total} normalized={kept}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
