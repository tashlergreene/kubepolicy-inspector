from analyzer.policy.np_parser import parse_network_policies_yaml
from analyzer.policy.normalize import normalize_policies

def test_default_deny_ingress_when_no_ingress_rules():
    y = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all-ingress
  namespace: demo
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes: ["Ingress"]
  ingress: []
"""
    policies = parse_network_policies_yaml(y)
    model = normalize_policies(policies)
    assert len(model.deny_all) == 1
    assert model.deny_all[0].direction == "Ingress"
    assert model.deny_all[0].target.namespace == "demo"
    assert model.deny_all[0].target.pod_selector.match_labels == {"app": "web"}
    assert model.coverage[0].ingress_governed is True

def test_default_allow_is_not_encoded_as_deny_all():
    # No Ingress policyTypes => ingress not governed, no deny_all
    y = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-only
  namespace: demo
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes: ["Egress"]
  egress: []
"""
    policies = parse_network_policies_yaml(y)
    model = normalize_policies(policies)
    assert len([d for d in model.deny_all if d.direction == "Ingress"]) == 0
    assert model.coverage[0].ingress_governed is False
    assert model.coverage[0].egress_governed is True
