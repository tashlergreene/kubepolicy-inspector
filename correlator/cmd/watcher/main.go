package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kube-policy-inspector/correlator/internal/store"
	"kube-policy-inspector/correlator/internal/watchers"
)

func main() {
	s := store.New()

	r, err := watchers.NewRunner(s)
	if err != nil {
		log.Fatalf("init: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// handle Ctrl+C
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		cancel()
	}()

	// Start watchers in background
	go func() {
		log.Println("starting k8s watchers...")
		if err := r.Start(ctx); err != nil {
			log.Printf("watchers exited: %v", err)
			cancel()
		}
	}()

	// If invoked with args, do a one-shot resolve after cache warmup
	// Usage:
	//   go run ./correlator/cmd/watcher resolve-ip 10.42.0.8
	//   go run ./correlator/cmd/watcher resolve-clusterip 10.43.23.184
	if len(os.Args) >= 3 {
		cmd := os.Args[1]
		ip := os.Args[2]

		// Give informers a moment to sync (prototype). For production, expose a readiness channel.
		time.Sleep(3 * time.Second)

		switch cmd {
		case "resolve-ip":
			res := s.ResolveIP(ip)
			fmt.Println(res.String())
			cancel()
			return
		case "resolve-clusterip":
			res := s.ResolveIP(ip)
			fmt.Println(res.String())
			cancel()
			return
		default:
			fmt.Printf("unknown command: %s\n", cmd)
			fmt.Println("usage: watcher resolve-ip <ip> | resolve-clusterip <ip>")
			cancel()
			return
		}
	}

	// Otherwise, just block until terminated
	<-ctx.Done()
}

