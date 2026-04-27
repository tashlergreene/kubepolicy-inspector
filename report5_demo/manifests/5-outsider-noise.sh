kubectl scale deployment client-a -n team-a --replicas=0
kubectl scale deployment monitor-b -n team-b --replicas=0
kubectl scale deployment outsider-c -n team-c --replicas=1
