import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from analyzer.policy.np_parser import parse_network_policies_yaml

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="NetworkPolicy YAML (may be multi-doc)")
    ap.add_argument("--default-namespace", default="default")
    args = ap.parse_args()

    with open(args.path, "r", encoding="utf-8") as f:
        y = f.read()

    nps = parse_network_policies_yaml(y, default_namespace=args.default_namespace)

    # dataclasses -> serializable dict
    def to_dict(obj):
        if hasattr(obj, "__dict__"):
            return {k: to_dict(v) for k, v in obj.__dict__.items()}
        if isinstance(obj, list):
            return [to_dict(x) for x in obj]
        if isinstance(obj, dict):
            return {k: to_dict(v) for k, v in obj.items()}
        return obj

    print(json.dumps([to_dict(np) for np in nps], indent=2))

if __name__ == "__main__":
    main()
