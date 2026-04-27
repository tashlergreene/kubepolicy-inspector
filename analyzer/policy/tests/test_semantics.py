from analyzer.policy.np_parser import Peer, Selector
from analyzer.policy.semantics import canonicalize_peer

def test_podselector_only_scopes_to_policy_namespace():
    peer = Peer(namespace_selector=None, pod_selector=Selector({"app": "api"}))
    eff = canonicalize_peer("demo", peer)
    assert eff.fixed_namespace == "demo"
    assert eff.namespace_selector is None
    assert eff.pod_selector.match_labels == {"app": "api"}

def test_namespaceselector_only_means_all_pods_in_matching_namespaces():
    peer = Peer(namespace_selector=Selector({"team": "blue"}), pod_selector=None)
    eff = canonicalize_peer("demo", peer)
    assert eff.fixed_namespace is None
    assert eff.namespace_selector.match_labels == {"team": "blue"}
    assert eff.pod_selector.match_labels == {}  # all pods

def test_both_selectors_mean_pods_within_matching_namespaces():
    peer = Peer(namespace_selector=Selector({"team": "blue"}), pod_selector=Selector({"app": "api"}))
    eff = canonicalize_peer("demo", peer)
    assert eff.fixed_namespace is None
    assert eff.namespace_selector.match_labels == {"team": "blue"}
    assert eff.pod_selector.match_labels == {"app": "api"}
