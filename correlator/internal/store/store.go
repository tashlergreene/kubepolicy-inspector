package store

import (
	"sync"
	"time"
)

type PodIdentity struct {
	Namespace string
	PodName   string
	UID       string
	NodeName  string
	Workload  string // best-effort: deployment/rs/etc (optional)
	Labels    map[string]string
	StartTime time.Time
}

type PodIPLease struct {
	IP        string
	Namespace string
	PodName   string
	UID       string
	NodeName  string
	Labels    map[string]string
	StartTime time.Time

	FirstSeen time.Time
	LastSeen  time.Time
	EndedAt   *time.Time // nil if active
}

type ServiceInfo struct {
	Namespace string
	Name      string
	ClusterIP string
	Selector  map[string]string
	Ports     map[string]int32 // name -> port
}

type EndpointTarget struct {
	IP        string
	Port      int32
	TargetRef string // uid/name if available
}

type Store struct {
	mu sync.RWMutex

	Namespaces map[string]struct{} // ns -> exists

	// Primary correlation maps
	PodByIP map[string]PodIdentity           // podIP -> identity
	SvcByKey map[string]ServiceInfo          // "ns/name" -> service
	SvcKeyByClusterIP map[string]string      // clusterIP -> "ns/name"

	// Backends
	EndpointsBySvcKey map[string][]EndpointTarget // svcKey -> backends
	
	// EndpointSlice storage for correct aggregation
	SliceBackendsBySvcKey map[string]map[string][]EndpointTarget // svcKey -> sliceName -> backends

	// For time-bounding (future)
	PodIPLastSeen map[string]time.Time

        // Secondary indexes / lifecycle helpers
	PodByUID map[string]PodIdentity // uid -> identity

	// Time-bounded mapping to mitigate IP reuse
	PodIPHistory map[string][]PodIPLease // ip -> leases (ordered oldest->newest)

}

func New() *Store {
	return &Store{
		Namespaces:          map[string]struct{}{},
		PodByIP:             map[string]PodIdentity{},
		SvcByKey:            map[string]ServiceInfo{},
		SvcKeyByClusterIP:   map[string]string{},
		EndpointsBySvcKey:   map[string][]EndpointTarget{},
		SliceBackendsBySvcKey: map[string]map[string][]EndpointTarget{},
		PodIPLastSeen:       map[string]time.Time{},
                PodByUID:    map[string]PodIdentity{},
		PodIPHistory: map[string][]PodIPLease{},
	}
}

func (s *Store) SetNamespace(ns string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Namespaces[ns] = struct{}{}
}

func (s *Store) DeleteNamespace(ns string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Namespaces, ns)
	// optional: clear per-ns objects later
}

func (s *Store) UpsertService(key string, svc ServiceInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SvcByKey[key] = svc
	if svc.ClusterIP != "" && svc.ClusterIP != "None" {
		s.SvcKeyByClusterIP[svc.ClusterIP] = key
	}
}

func (s *Store) DeleteService(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if svc, ok := s.SvcByKey[key]; ok {
		if svc.ClusterIP != "" && svc.ClusterIP != "None" {
			delete(s.SvcKeyByClusterIP, svc.ClusterIP)
		}
	}
	delete(s.SvcByKey, key)
	delete(s.EndpointsBySvcKey, key)
}

func (s *Store) SetBackends(key string, eps []EndpointTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.EndpointsBySvcKey[key] = eps
}

func (s *Store) SnapshotCounts() (namespaces, pods, svcs, backends int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.Namespaces), len(s.PodByIP), len(s.SvcByKey), len(s.EndpointsBySvcKey)
}

