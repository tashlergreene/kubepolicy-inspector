from __future__ import annotations
from dataclasses import dataclass
from typing import Optional, Dict

from analyzer.policy.np_parser import Selector, Peer

@dataclass(frozen=True)
class EffectivePeerScope:
    fixed_namespace: Optional[str]
    namespace_selector: Optional[Selector]

    pod_selector: Selector  # always present ({} means all)

def canonicalize_peer(policy_namespace: str, peer: Peer) -> EffectivePeerScope:
    if peer.namespace_selector is None:
        fixed_ns = policy_namespace
        ns_sel = None
    else:
        fixed_ns = None
        ns_sel = peer.namespace_selector

    pod_sel = peer.pod_selector if peer.pod_selector is not None else Selector({})

    return EffectivePeerScope(
        fixed_namespace=fixed_ns,
        namespace_selector=ns_sel,
        pod_selector=pod_sel,
    )
