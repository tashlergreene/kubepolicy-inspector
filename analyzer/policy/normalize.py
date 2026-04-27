# analyzer/policy/normalize.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

from analyzer.policy.np_parser import ParsedNetworkPolicy, Selector, PortSpec
from analyzer.policy.semantics import canonicalize_peer, EffectivePeerScope

LabelMap = Dict[str, str]
PortTuple = Tuple[str, Optional[Union[int, str]]]  # (protocol, port) where port None => all ports

TargetKey = Tuple[str, Tuple[Tuple[str, str], ...]]  # (namespace, sorted matchLabels)


@dataclass(frozen=True)
class PolicyTarget:
    namespace: str
    pod_selector: Selector  # {} means all pods in that namespace


@dataclass(frozen=True)
class EndpointScope:
    fixed_namespace: Optional[str]
    namespace_selector: Optional[Selector]
    pod_selector: Selector


@dataclass(frozen=True)
class AllowedFlow:
    direction: str  # "Ingress" or "Egress"
    src: EndpointScope
    dst: EndpointScope
    ports: List[PortTuple]  # empty list => all ports/protocols


@dataclass(frozen=True)
class DenyAll:
    direction: str  # "Ingress" or "Egress"
    target: PolicyTarget


@dataclass(frozen=True)
class TargetCoverage:
    target: PolicyTarget
    ingress_governed: bool
    egress_governed: bool


@dataclass(frozen=True)
class NormalizedPolicyModel:
    targets: List[PolicyTarget]
    coverage: List[TargetCoverage]
    allowed_flows: List[AllowedFlow]
    deny_all: List[DenyAll]


def selector_key(sel: Selector) -> Tuple[Tuple[str, str], ...]:
    return tuple(sorted(sel.match_labels.items()))


def target_key(t: PolicyTarget) -> TargetKey:
    return (t.namespace, selector_key(t.pod_selector))


def _ports_to_tuples(ports: List[PortSpec]) -> List[PortTuple]:
    return [(p.protocol, p.port) for p in ports]


def _target_scope(t: PolicyTarget) -> EndpointScope:
    return EndpointScope(
        fixed_namespace=t.namespace,
        namespace_selector=None,
        pod_selector=t.pod_selector,
    )


def _scope_from_effective(eff: EffectivePeerScope) -> EndpointScope:
    return EndpointScope(
        fixed_namespace=eff.fixed_namespace,
        namespace_selector=eff.namespace_selector,
        pod_selector=eff.pod_selector,
    )


def _all_endpoints_scope() -> EndpointScope:
    return EndpointScope(
        fixed_namespace=None,
        namespace_selector=Selector({}),  # all namespaces
        pod_selector=Selector({}),        # all pods
    )


def normalize_policies(policies: List[ParsedNetworkPolicy]) -> NormalizedPolicyModel:
    allowed: List[AllowedFlow] = []
    deny_all: List[DenyAll] = []

    cov: Dict[TargetKey, Dict[str, bool]] = {}
    targets_by_key: Dict[TargetKey, PolicyTarget] = {}

    for p in policies:
        t = PolicyTarget(namespace=p.namespace, pod_selector=p.pod_selector)
        k = target_key(t)

        if k not in cov:
            cov[k] = {"Ingress": False, "Egress": False}
            targets_by_key[k] = t

        governs_ingress = "Ingress" in p.policy_types
        governs_egress = "Egress" in p.policy_types

        if governs_ingress:
            cov[k]["Ingress"] = True
        if governs_egress:
            cov[k]["Egress"] = True

        if governs_ingress and len(p.ingress) == 0:
            deny_all.append(DenyAll(direction="Ingress", target=t))
        if governs_egress and len(p.egress) == 0:
            deny_all.append(DenyAll(direction="Egress", target=t))

        if governs_ingress:
            dst_scope = _target_scope(t)
            for rule in p.ingress:
                if len(rule.peers) == 0:
                    allowed.append(
                        AllowedFlow(
                            direction="Ingress",
                            src=_all_endpoints_scope(),
                            dst=dst_scope,
                            ports=_ports_to_tuples(rule.ports),
                        )
                    )
                else:
                    for peer in rule.peers:
                        eff = canonicalize_peer(p.namespace, peer)
                        allowed.append(
                            AllowedFlow(
                                direction="Ingress",
                                src=_scope_from_effective(eff),
                                dst=dst_scope,
                                ports=_ports_to_tuples(rule.ports),
                            )
                        )

        if governs_egress:
            src_scope = _target_scope(t)
            for rule in p.egress:
                if len(rule.peers) == 0:
                    allowed.append(
                        AllowedFlow(
                            direction="Egress",
                            src=src_scope,
                            dst=_all_endpoints_scope(),
                            ports=_ports_to_tuples(rule.ports),
                        )
                    )
                else:
                    for peer in rule.peers:
                        eff = canonicalize_peer(p.namespace, peer)
                        allowed.append(
                            AllowedFlow(
                                direction="Egress",
                                src=src_scope,
                                dst=_scope_from_effective(eff),
                                ports=_ports_to_tuples(rule.ports),
                            )
                        )

    targets: List[PolicyTarget] = list(targets_by_key.values())

    coverage_list: List[TargetCoverage] = []
    for k, t in targets_by_key.items():
        coverage_list.append(
            TargetCoverage(
                target=t,
                ingress_governed=cov[k]["Ingress"],
                egress_governed=cov[k]["Egress"],
            )
        )

    return NormalizedPolicyModel(
        targets=targets,
        coverage=coverage_list,
        allowed_flows=allowed,
        deny_all=deny_all,
    )


def model_to_jsonable(model: NormalizedPolicyModel) -> dict:
    def sel_to_obj(s: Optional[Selector]):
        if s is None:
            return None
        return {"matchLabels": dict(s.match_labels)}

    def scope_to_obj(es: EndpointScope):
        return {
            "fixed_namespace": es.fixed_namespace,
            "namespace_selector": sel_to_obj(es.namespace_selector),
            "pod_selector": sel_to_obj(es.pod_selector),
        }

    def target_to_obj(t: PolicyTarget):
        return {
            "namespace": t.namespace,
            "pod_selector": sel_to_obj(t.pod_selector),
        }

    return {
        "targets": [target_to_obj(t) for t in model.targets],
        "coverage": [
            {
                "target": target_to_obj(c.target),
                "ingress_governed": c.ingress_governed,
                "egress_governed": c.egress_governed,
            }
            for c in model.coverage
        ],
        "deny_all": [
            {"direction": d.direction, "target": target_to_obj(d.target)}
            for d in model.deny_all
        ],
        "allowed_flows": [
            {
                "direction": f.direction,
                "src": scope_to_obj(f.src),
                "dst": scope_to_obj(f.dst),
                "ports": [{"protocol": proto, "port": port} for (proto, port) in f.ports],
                "all_ports": (len(f.ports) == 0),
            }
            for f in model.allowed_flows
        ],
    }
