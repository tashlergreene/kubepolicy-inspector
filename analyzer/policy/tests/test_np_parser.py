import pytest
from analyzer.policy.np_parser import parse_network_policies_yaml, NPParseError


def test_basic_ingress_parses():
    y = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: np1
  namespace: demo
spec:
  podSelector:
    matchLabels:
      app: web
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 80
"""
    nps = parse_network_policies_yaml(y)
    assert len(nps) == 1
    np = nps[0]
    assert np.name == "np1"
    assert np.namespace == "demo"
    assert np.pod_selector.match_labels == {"app": "web"}
    assert "Ingress" in np.policy_types
    assert len(np.ingress) == 1
    assert np.ingress[0].ports[0].protocol == "TCP"
    assert np.ingress[0].ports[0].port == 80


def test_reject_ipblock():
    y = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: np-ipblock
spec:
  podSelector: {}
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.0.0/8
"""
    with pytest.raises(NPParseError):
        parse_network_policies_yaml(y)


def test_policytypes_infer_defaults_to_ingress():
    y = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: np-default
spec:
  podSelector: {}
"""
    nps = parse_network_policies_yaml(y)
    assert nps[0].policy_types == ["Ingress"]
