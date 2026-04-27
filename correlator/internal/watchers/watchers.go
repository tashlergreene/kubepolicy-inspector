package watchers

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"kube-policy-inspector/correlator/internal/store"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/informers"
	discoveryinformers "k8s.io/client-go/informers/discovery/v1"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

type Runner struct {
	Client *kubernetes.Clientset
	Store  *store.Store
}

func BuildConfig() (*rest.Config, error) {
	// in-cluster first
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}

	// fallback to ~/.kube/config
	home, _ := os.UserHomeDir()
	kubeconfig := filepath.Join(home, ".kube", "config")
	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func NewRunner(s *store.Store) (*Runner, error) {
	cfg, err := BuildConfig()
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Runner{Client: cs, Store: s}, nil
}

func (r *Runner) Start(ctx context.Context) error {
	defer runtime.HandleCrash()

	// Resync helps correctness under missed events.
	const resync = 30 * time.Second

	f := informers.NewSharedInformerFactory(r.Client, resync)

	// Core resources
	nsInf := f.Core().V1().Namespaces()
	podInf := f.Core().V1().Pods()
	svcInf := f.Core().V1().Services()
	epInf := f.Core().V1().Endpoints()

	// Preferred service backend representation (EndpointSlice)
	esInf := f.Discovery().V1().EndpointSlices()

	// Register event handlers
	r.handleNamespaces(nsInf)
	r.handlePods(podInf)
	r.handleServices(svcInf)
	r.handleEndpoints(epInf)
	r.handleEndpointSlices(esInf)

	// Start informers
	f.Start(ctx.Done())

	// Wait for caches
	ok := cache.WaitForCacheSync(ctx.Done(),
		nsInf.Informer().HasSynced,
		podInf.Informer().HasSynced,
		svcInf.Informer().HasSynced,
		epInf.Informer().HasSynced,
		esInf.Informer().HasSynced,
	)
	if !ok {
		return fmt.Errorf("cache sync failed")
	}

	log.Println("watchers: caches synced")

	// Periodic status logging
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("watchers: stopping")
			return nil
		case <-t.C:
			// Keep lease history bounded
    			r.Store.GCLeases(10 * time.Minute)

    			n, p, s, b := r.Store.SnapshotCounts()
  			log.Printf("store: namespaces=%d podIPs=%d services=%d svcBackends=%d\n", n, p, s, b)
		}
	}
}

func (r *Runner) handleNamespaces(inf coreinformers.NamespaceInformer) {
	inf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			ns := obj.(*corev1.Namespace)
			r.Store.SetNamespace(ns.Name)
		},
		UpdateFunc: func(oldObj, newObj any) {
			ns := newObj.(*corev1.Namespace)
			r.Store.SetNamespace(ns.Name)
		},
		DeleteFunc: func(obj any) {
			ns := obj.(*corev1.Namespace)
			r.Store.DeleteNamespace(ns.Name)
		},
	})
}


func (r *Runner) handlePods(inf coreinformers.PodInformer) {
	inf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if p := asPod(obj); p != nil {
				r.upsertPod(p)
			}
		},
		UpdateFunc: func(oldObj, newObj any) {
			// Handle IP changes: close old mapping if needed
			oldPod := asPod(oldObj)
			newPod := asPod(newObj)
			if newPod == nil {
				return
			}

			// If pod IP changed, close the old IP lease.
			if oldPod != nil && oldPod.Status.PodIP != "" && oldPod.Status.PodIP != newPod.Status.PodIP {
				r.Store.DeletePodByIP(oldPod.Status.PodIP)
			}

			r.upsertPod(newPod)
		},
		DeleteFunc: func(obj any) {
			if p := asPod(obj); p != nil {
				if p.Status.PodIP != "" {
					r.Store.DeletePodByIP(p.Status.PodIP)
				}
			}
		},
	})
}

// Handles normal pods and tombstones
func asPod(obj any) *corev1.Pod {
	switch t := obj.(type) {
	case *corev1.Pod:
		return t
	case cache.DeletedFinalStateUnknown:
		if p, ok := t.Obj.(*corev1.Pod); ok {
			return p
		}
		return nil
	default:
		return nil
	}
}

func (r *Runner) upsertPod(p *corev1.Pod) {
	ip := p.Status.PodIP
	if ip == "" {
		return
	}

	start := time.Now()
	if p.Status.StartTime != nil {
		start = p.Status.StartTime.Time
	}

	r.Store.UpsertPod(ip, store.PodIdentity{
		Namespace: p.Namespace,
		PodName:   p.Name,
		UID:       string(p.UID),
		NodeName:  p.Spec.NodeName,
		Labels:    p.Labels,
		StartTime: start,
	})
}

func (r *Runner) handleServices(inf coreinformers.ServiceInformer) {
	inf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) { r.upsertService(obj.(*corev1.Service)) },
		UpdateFunc: func(oldObj, newObj any) { r.upsertService(newObj.(*corev1.Service)) },
		DeleteFunc: func(obj any) {
			svc := obj.(*corev1.Service)
			r.Store.DeleteService(key(svc.Namespace, svc.Name))
		},
	})
}

func (r *Runner) upsertService(svc *corev1.Service) {
	ports := map[string]int32{}
	for _, p := range svc.Spec.Ports {
		name := p.Name
		if name == "" {
			name = fmt.Sprintf("%d", p.Port)
		}
		ports[name] = p.Port
	}
	r.Store.UpsertService(key(svc.Namespace, svc.Name), store.ServiceInfo{
		Namespace: svc.Namespace,
		Name:      svc.Name,
		ClusterIP: svc.Spec.ClusterIP,
		Selector:  svc.Spec.Selector,
		Ports:     ports,
	})
}

func (r *Runner) handleEndpoints(inf coreinformers.EndpointsInformer) {
	inf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) { r.upsertEndpoints(obj.(*corev1.Endpoints)) },
		UpdateFunc: func(oldObj, newObj any) { r.upsertEndpoints(newObj.(*corev1.Endpoints)) },
		DeleteFunc: func(obj any) {
			ep := obj.(*corev1.Endpoints)
			r.Store.SetBackends(key(ep.Namespace, ep.Name), nil)
		},
	})
}

func (r *Runner) upsertEndpoints(ep *corev1.Endpoints) {
	svcKey := key(ep.Namespace, ep.Name)
	var backends []store.EndpointTarget
	for _, ss := range ep.Subsets {
		for _, a := range ss.Addresses {
			for _, p := range ss.Ports {
				tref := ""
				if a.TargetRef != nil {
					tref = fmt.Sprintf("%s/%s", a.TargetRef.Kind, a.TargetRef.Name)
				}
				backends = append(backends, store.EndpointTarget{
					IP:        a.IP,
					Port:      p.Port,
					TargetRef: tref,
				})
			}
		}
	}
	r.Store.SetBackends(svcKey, backends)
}

const svcNameLabel = "kubernetes.io/service-name"

func (r *Runner) handleEndpointSlices(inf discoveryinformers.EndpointSliceInformer) {
	inf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) { r.upsertEndpointSlice(obj.(*discoveryv1.EndpointSlice)) },
		UpdateFunc: func(oldObj, newObj any) { r.upsertEndpointSlice(newObj.(*discoveryv1.EndpointSlice)) },
		DeleteFunc: func(obj any) {
			es := obj.(*discoveryv1.EndpointSlice)
			svcName := es.Labels[svcNameLabel]
			if svcName == "" {
				return
			}
			r.Store.DeleteSlice(key(es.Namespace, svcName), es.Name)
		},
	})
}

func (r *Runner) upsertEndpointSlice(es *discoveryv1.EndpointSlice) {
	svcName := es.Labels[svcNameLabel]
	if svcName == "" {
		return
	}
	svcKey := key(es.Namespace, svcName)

	var backends []store.EndpointTarget
	for _, e := range es.Endpoints {
		// only ready endpoints if condition exists
		if e.Conditions.Ready != nil && !*e.Conditions.Ready {
			continue
		}
		for _, addr := range e.Addresses {
			for _, p := range es.Ports {
				var port int32 = 0
				if p.Port != nil {
					port = *p.Port
				}
				tref := ""
				if e.TargetRef != nil {
					tref = fmt.Sprintf("%s/%s", e.TargetRef.Kind, e.TargetRef.Name)
				}
				backends = append(backends, store.EndpointTarget{
					IP:        addr,
					Port:      port,
					TargetRef: tref,
				})
			}
		}
	}

	// Store per-slice so we can aggregate multiple slices per service
	r.Store.SetSliceBackends(svcKey, es.Name, backends)

	// Also keep legacy “EndpointsBySvcKey” updated with aggregated view,
	// so the rest of the app can query a single list.
	r.Store.SetBackends(svcKey, r.Store.GetAggregatedSliceBackends(svcKey))
}

func key(ns, name string) string { return ns + "/" + name }

