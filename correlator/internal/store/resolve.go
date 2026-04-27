package store

import (
	"fmt"
)

type ResolveResult struct {
	Kind string // "pod", "service", "unknown"

	IP string

	// pod result
	Pod *PodIdentity

	// service result
	ServiceKey string
	Service    *ServiceInfo
	Backends   []EndpointTarget
}

func (s *Store) ResolveIP(ip string) ResolveResult {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if pod, ok := s.PodByIP[ip]; ok {
		p := pod // copy
		return ResolveResult{
			Kind: "pod",
			IP:   ip,
			Pod:  &p,
		}
	}

	// If the IP matches a ClusterIP, return the service + backends.
	if svcKey, ok := s.SvcKeyByClusterIP[ip]; ok {
		svc, ok2 := s.SvcByKey[svcKey]
		if !ok2 {
			return ResolveResult{Kind: "unknown", IP: ip}
		}
		backends := s.EndpointsBySvcKey[svcKey]
		svcCopy := svc
		return ResolveResult{
			Kind:       "service",
			IP:         ip,
			ServiceKey: svcKey,
			Service:    &svcCopy,
			Backends:   append([]EndpointTarget(nil), backends...),
		}
	}

	return ResolveResult{Kind: "unknown", IP: ip}
}

func (r ResolveResult) String() string {
	switch r.Kind {
	case "pod":
		return fmt.Sprintf(
			"IP %s -> POD %s/%s (uid=%s node=%s labels=%v start=%s)",
			r.IP,
			r.Pod.Namespace, r.Pod.PodName,
			r.Pod.UID, r.Pod.NodeName,
			r.Pod.Labels,
			r.Pod.StartTime.Format("2006-01-02 15:04:05"),
		)
	case "service":
		return fmt.Sprintf(
			"IP %s -> SERVICE %s (clusterIP=%s selector=%v) backends=%v",
			r.IP,
			r.ServiceKey,
			r.Service.ClusterIP,
			r.Service.Selector,
			r.Backends,
		)
	default:
		return fmt.Sprintf("IP %s -> UNKNOWN", r.IP)
	}
}

