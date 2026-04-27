package store

import "sort"

type BackendIdentity struct {
	IP   string
	Port int32

	// best-effort pod identity
	Namespace string
	PodName   string
	UID       string
	NodeName  string
	Labels    map[string]string

	TargetRef string // from EndpointSlice/Endpoints if present
}

type ServiceResolution struct {
	ServiceKey string
	ClusterIP  string
	Backends   []BackendIdentity

	Source string // "endpointslice", "endpoints", "none"
}

// Resolve a service key ("ns/name") to backend pod identities.
// Prefers EndpointSlice-derived aggregated backends when available.
func (s *Store) ResolveServiceBackends(serviceKey string) ServiceResolution {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := ServiceResolution{ServiceKey: serviceKey, Source: "none"}

	svc, ok := s.SvcByKey[serviceKey]
	if ok {
		res.ClusterIP = svc.ClusterIP
	}

	backends, ok := s.EndpointsBySvcKey[serviceKey]
	if !ok || len(backends) == 0 {
		return res
	}

	// Decide source label (best effort)
	if s.SliceBackendsBySvcKey != nil {
		if _, ok := s.SliceBackendsBySvcKey[serviceKey]; ok {
			res.Source = "endpointslice"
		} else {
			res.Source = "endpoints"
		}
	} else {
		res.Source = "endpoints"
	}

	out := make([]BackendIdentity, 0, len(backends))
	for _, b := range backends {
		id := BackendIdentity{
			IP:        b.IP,
			Port:      b.Port,
			TargetRef: b.TargetRef,
		}
		if pod, ok := s.PodByIP[b.IP]; ok {
			id.Namespace = pod.Namespace
			id.PodName = pod.PodName
			id.UID = pod.UID
			id.NodeName = pod.NodeName
			id.Labels = pod.Labels
		}
		out = append(out, id)
	}

	// Stable order for logs/tests
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP == out[j].IP {
			return out[i].Port < out[j].Port
		}
		return out[i].IP < out[j].IP
	})

	res.Backends = out
	return res
}

