import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from analyzer.policy.np_parser import parse_network_policies_yaml  # noqa: E402
from analyzer.policy.normalize import normalize_policies, model_to_jsonable  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="NetworkPolicy YAML (may be multi-doc)")
    ap.add_argument("--default-namespace", default="default")
    args = ap.parse_args()

    with open(args.path, "r", encoding="utf-8") as f:
        y = f.read()

    policies = parse_network_policies_yaml(y, default_namespace=args.default_namespace)
    model = normalize_policies(policies)
    print(json.dumps(model_to_jsonable(model), indent=2))


if __name__ == "__main__":
    main()
