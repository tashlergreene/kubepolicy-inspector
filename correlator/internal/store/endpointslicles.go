package store

import "sort"

// Store backends per EndpointSlice so we can aggregate correctly.
// svcKey -> sliceName -> backends
func (s *Store) SetSliceBackends(svcKey, sliceName string, eps []EndpointTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.SliceBackendsBySvcKey == nil {
		s.SliceBackendsBySvcKey = map[string]map[string][]EndpointTarget{}
	}
	if _, ok := s.SliceBackendsBySvcKey[svcKey]; !ok {
		s.SliceBackendsBySvcKey[svcKey] = map[string][]EndpointTarget{}
	}
	s.SliceBackendsBySvcKey[svcKey][sliceName] = eps
}

func (s *Store) DeleteSlice(svcKey, sliceName string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.SliceBackendsBySvcKey == nil {
		return
	}
	if _, ok := s.SliceBackendsBySvcKey[svcKey]; !ok {
		return
	}
	delete(s.SliceBackendsBySvcKey[svcKey], sliceName)
	if len(s.SliceBackendsBySvcKey[svcKey]) == 0 {
		delete(s.SliceBackendsBySvcKey, svcKey)
	}
}

// Aggregates EndpointSlice backends into a single list.
// De-duplicates by (ip,port).
func (s *Store) GetAggregatedSliceBackends(svcKey string) []EndpointTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()

	slices, ok := s.SliceBackendsBySvcKey[svcKey]
	if !ok {
		return nil
	}

	type key struct {
		ip   string
		port int32
	}
	seen := map[key]EndpointTarget{}

	for _, eps := range slices {
		for _, e := range eps {
			seen[key{ip: e.IP, port: e.Port}] = e
		}
	}

	out := make([]EndpointTarget, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}

	// stable ordering for tests/logs
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP == out[j].IP {
			return out[i].Port < out[j].Port
		}
		return out[i].IP < out[j].IP
	})
	return out
}

