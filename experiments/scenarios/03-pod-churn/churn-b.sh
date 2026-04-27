#!/usr/bin/env bash
set -euo pipefail

NS=kpi-test
for i in $(seq 1 8); do
  echo "[churn] iteration $i"
  # delete one backend pod
  POD=$(kubectl -n $NS get pods -l app=b -o jsonpath='{.items[0].metadata.name}')
  kubectl -n $NS delete pod "$POD"
  sleep 8
done

