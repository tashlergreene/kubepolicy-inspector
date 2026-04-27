# KPI Controlled Scenarios Runbook

## Prereqs
- kubectl configured to your k3s cluster
- namespace: kpi-test

## Setup
kubectl apply -f 00-namespace/namespace.yaml

## Scenario 01
kubectl apply -f 01-baseline-a-to-b/b-deploy.yaml
kubectl apply -f 01-baseline-a-to-b/b-service.yaml
kubectl apply -f 01-baseline-a-to-b/a-deploy.yaml
kubectl apply -f 01-baseline-a-to-b/traffic-job.yaml

## Scenario 02
kubectl apply -f 02-service-loadbalance/b-deploy.yaml
kubectl apply -f 02-service-loadbalance/b-service.yaml
kubectl apply -f 02-service-loadbalance/traffic-job.yaml

## Scenario 03
kubectl apply -f 03-pod-churn/b-deploy.yaml
kubectl apply -f 03-pod-churn/b-service.yaml
kubectl apply -f 03-pod-churn/traffic-job.yaml
# In another terminal:
bash 03-pod-churn/churn-b.sh

## Scenario 04
kubectl apply -f 04-rolling-update/b-deploy-v1.yaml
kubectl apply -f 04-rolling-update/b-service.yaml
kubectl apply -f 04-rolling-update/traffic-job.yaml
# After ~30s:
kubectl apply -f 04-rolling-update/b-deploy-v2.yaml

## Cleanup
kubectl delete ns kpi-test

