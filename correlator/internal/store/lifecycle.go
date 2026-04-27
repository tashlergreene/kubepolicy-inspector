package store

import "time"

// How long to keep ended leases (helps correlation for delayed flow processing)
const defaultLeaseRetention = 10 * time.Minute

func (s *Store) UpsertPod(podIP string, id PodIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	// UID index
	s.PodByUID[id.UID] = id

	// Current snapshot
	s.PodByIP[podIP] = id
	s.PodIPLastSeen[podIP] = now

	// Lease history handling (mitigate IP reuse)
	leases := s.PodIPHistory[podIP]
	if len(leases) > 0 {
		last := &leases[len(leases)-1]

		// If same UID, extend lease
		if last.UID == id.UID {
			last.LastSeen = now
			s.PodIPHistory[podIP] = leases
			return
		}

		// Different UID: close previous lease
		t := now
		last.EndedAt = &t
		last.LastSeen = now
		leases[len(leases)-1] = *last
	}

	// Start new lease
	s.PodIPHistory[podIP] = append(leases, PodIPLease{
		IP:        podIP,
		Namespace: id.Namespace,
		PodName:   id.PodName,
		UID:       id.UID,
		NodeName:  id.NodeName,
		Labels:    id.Labels,
		StartTime: id.StartTime,
		FirstSeen: now,
		LastSeen:  now,
		EndedAt:   nil,
	})
}

// Called when a pod is deleted (or at least removed from informer cache)
func (s *Store) DeletePodByIP(podIP string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	// Close active lease if present
	leases := s.PodIPHistory[podIP]
	if len(leases) > 0 {
		last := &leases[len(leases)-1]
		if last.EndedAt == nil {
			t := now
			last.EndedAt = &t
			last.LastSeen = now
			leases[len(leases)-1] = *last
			s.PodIPHistory[podIP] = leases
		}
	}

	delete(s.PodByIP, podIP)
	delete(s.PodIPLastSeen, podIP)
}

// Optional: cleanup ended leases so history doesn't grow unbounded
func (s *Store) GCLeases(retention time.Duration) {
	if retention <= 0 {
		retention = defaultLeaseRetention
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := time.Now().Add(-retention)

	for ip, leases := range s.PodIPHistory {
		// keep all active leases + ended leases newer than cutoff
		kept := leases[:0]
		for _, l := range leases {
			if l.EndedAt == nil {
				kept = append(kept, l)
				continue
			}
			if l.EndedAt.After(cutoff) {
				kept = append(kept, l)
			}
		}
		if len(kept) == 0 {
			delete(s.PodIPHistory, ip)
		} else {
			s.PodIPHistory[ip] = kept
		}
	}
}

