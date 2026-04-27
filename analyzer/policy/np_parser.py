from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union
import yaml

LabelMap = Dict[str, str]

@dataclass(frozen=True)
class Selector:
    match_labels: LabelMap = field(default_factory=dict)

    def is_all(self) -> bool:
        return len(self.match_labels) == 0


@dataclass(frozen=True)
class Peer:
    namespace_selector: Optional[Selector] = None
    pod_selector: Optional[Selector] = None


@dataclass(frozen=True)
class PortSpec:
    protocol: str = "TCP"
    port: Optional[Union[int, str]] = None


@dataclass(frozen=True)
class Rule:
    peers: List[Peer] = field(default_factory=list)
    ports: List[PortSpec] = field(default_factory=list)


@dataclass(frozen=True)
class ParsedNetworkPolicy:
    api_version: str
    kind: str
    name: str
    namespace: str
    pod_selector: Selector
    policy_types: List[str]  
    ingress: List[Rule] = field(default_factory=list)
    egress: List[Rule] = field(default_factory=list)



class NPParseError(ValueError):
    pass


def _get(d: Dict[str, Any], path: str, default=None):
    cur: Any = d
    for key in path.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _parse_selector(obj: Any, *, context: str) -> Selector:
    # Kubernetes allows podSelector: {} meaning "all"
    if obj is None:
        return Selector({})
    if not isinstance(obj, dict):
        raise NPParseError(f"{context}: selector must be a map/object")
    match_labels = obj.get("matchLabels", {})
    if match_labels is None:
        match_labels = {}
    if not isinstance(match_labels, dict):
        raise NPParseError(f"{context}: matchLabels must be a map")
    if "matchExpressions" in obj:
        raise NPParseError(f"{context}: matchExpressions not supported in subset")
    out: LabelMap = {}
    for k, v in match_labels.items():
        if not isinstance(k, str):
            raise NPParseError(f"{context}: matchLabels keys must be strings")
        if not isinstance(v, str):
            raise NPParseError(f"{context}: matchLabels value for {k} must be a string")
        out[k] = v
    return Selector(out)


def _parse_ports(ports_obj: Any, *, context: str) -> List[PortSpec]:
    if ports_obj is None:
        return []
    if not isinstance(ports_obj, list):
        raise NPParseError(f"{context}: ports must be a list")
    ports: List[PortSpec] = []
    for i, p in enumerate(ports_obj):
        if not isinstance(p, dict):
            raise NPParseError(f"{context}: ports[{i}] must be a map")
        protocol = p.get("protocol", "TCP")
        if not isinstance(protocol, str):
            raise NPParseError(f"{context}: ports[{i}].protocol must be a string")
        protocol = protocol.upper()
        if protocol not in ("TCP", "UDP", "SCTP"):
            raise NPParseError(f"{context}: ports[{i}].protocol unsupported: {protocol}")

        port_val = p.get("port", None)
        if port_val is not None and not isinstance(port_val, (int, str)):
            raise NPParseError(f"{context}: ports[{i}].port must be int or string")
        ports.append(PortSpec(protocol=protocol, port=port_val))
    return ports


def _parse_peer(peer_obj: Any, *, context: str) -> Peer:
    if not isinstance(peer_obj, dict):
        raise NPParseError(f"{context}: peer must be a map")

    if "ipBlock" in peer_obj:
        raise NPParseError(f"{context}: ipBlock not supported in subset")

    ns_sel = None
    pod_sel = None

    if "namespaceSelector" in peer_obj:
        ns_sel = _parse_selector(peer_obj.get("namespaceSelector"), context=f"{context}.namespaceSelector")
    if "podSelector" in peer_obj:
        pod_sel = _parse_selector(peer_obj.get("podSelector"), context=f"{context}.podSelector")

    if ns_sel is None and pod_sel is None:
        raise NPParseError(f"{context}: peer must include namespaceSelector and/or podSelector")

    return Peer(namespace_selector=ns_sel, pod_selector=pod_sel)


def _parse_peers(rule_obj: Dict[str, Any], key: str, *, context: str) -> List[Peer]:
    peers_obj = rule_obj.get(key, None)
    if peers_obj is None:
        return []
    if not isinstance(peers_obj, list):
        raise NPParseError(f"{context}: {key} must be a list")
    peers: List[Peer] = []
    for i, peer in enumerate(peers_obj):
        peers.append(_parse_peer(peer, context=f"{context}.{key}[{i}]"))
    return peers


def _parse_rules(rules_obj: Any, *, direction: str, context: str) -> List[Rule]:
    if rules_obj is None:
        return []
    if not isinstance(rules_obj, list):
        raise NPParseError(f"{context}: {direction.lower()} must be a list")

    peer_key = "from" if direction == "Ingress" else "to"
    rules: List[Rule] = []
    for i, r in enumerate(rules_obj):
        if not isinstance(r, dict):
            raise NPParseError(f"{context}: {direction.lower()}[{i}] must be a map")
        peers = _parse_peers(r, peer_key, context=f"{context}.{direction.lower()}[{i}]")
        ports = _parse_ports(r.get("ports"), context=f"{context}.{direction.lower()}[{i}]")
        rules.append(Rule(peers=peers, ports=ports))
    return rules


def _infer_policy_types(spec: Dict[str, Any]) -> List[str]:
    policy_types = spec.get("policyTypes")
    if policy_types is None:
        inferred: List[str] = []
        if "ingress" in spec:
            inferred.append("Ingress")
        if "egress" in spec:
            inferred.append("Egress")
        if not inferred:
            inferred = ["Ingress"]
        return inferred

    if not isinstance(policy_types, list) or not all(isinstance(x, str) for x in policy_types):
        raise NPParseError("spec.policyTypes must be a list of strings")
    out = []
    for t in policy_types:
        if t not in ("Ingress", "Egress"):
            raise NPParseError(f"spec.policyTypes contains invalid value: {t}")
        out.append(t)
    seen = set()
    dedup = []
    for t in out:
        if t not in seen:
            dedup.append(t)
            seen.add(t)
    return dedup


def parse_network_policies_yaml(yaml_text: str, default_namespace: str = "default") -> List[ParsedNetworkPolicy]:
    docs = list(yaml.safe_load_all(yaml_text))
    out: List[ParsedNetworkPolicy] = []

    for di, doc in enumerate(docs):
        if doc is None:
            continue
        if not isinstance(doc, dict):
            continue

        kind = doc.get("kind")
        api_version = doc.get("apiVersion")
        if kind != "NetworkPolicy":
            continue
        if api_version != "networking.k8s.io/v1":
            raise NPParseError(f"doc[{di}]: unsupported apiVersion for NetworkPolicy: {api_version}")

        meta = doc.get("metadata") or {}
        if not isinstance(meta, dict):
            raise NPParseError(f"doc[{di}]: metadata must be a map")
        name = meta.get("name")
        if not isinstance(name, str) or not name:
            raise NPParseError(f"doc[{di}]: metadata.name is required")
        namespace = meta.get("namespace") or default_namespace
        if not isinstance(namespace, str) or not namespace:
            raise NPParseError(f"doc[{di}]: metadata.namespace invalid")

        spec = doc.get("spec")
        if not isinstance(spec, dict):
            raise NPParseError(f"doc[{di}]: spec must be a map")

        pod_selector = _parse_selector(spec.get("podSelector"), context=f"doc[{di}].spec.podSelector")
        policy_types = _infer_policy_types(spec)

        ingress = _parse_rules(spec.get("ingress"), direction="Ingress", context=f"doc[{di}].spec")
        egress = _parse_rules(spec.get("egress"), direction="Egress", context=f"doc[{di}].spec")

        out.append(
            ParsedNetworkPolicy(
                api_version=api_version,
                kind=kind,
                name=name,
                namespace=namespace,
                pod_selector=pod_selector,
                policy_types=policy_types,
                ingress=ingress,
                egress=egress,
            )
        )

    return out
