//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// dockerProxy answers two questions, "which containers are there?" and "why did this one stop?", and nothing else. Access to Docker's own
// socket is as good as root, so the agent never gets it. This small service has it instead.
func dockerProxy(ctx context.Context, listen, docker string) error {
	os.Remove(listen) // left over from a crash
	l, err := net.Listen("unix", listen)
	if err != nil {
		return err
	}
	if err := os.Chmod(listen, 0o660); err != nil {
		return err
	}
	srv := &http.Server{Handler: dockerListOnly(docker), ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func dockerListOnly(docker string) http.Handler {
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", docker)
		},
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json"); r.Method == "GET" && containerID.MatchString(id) && r.URL.Path == "/containers/"+id+"/json" {
			// Docker's answer holds secrets. Reading it into containerFacts drops everything but the harmless fields.
			var known containerFacts
			if err := dockerGet(r.Context(), client, "http://docker/containers/"+id+"/json", &known); err != nil {
				http.Error(w, "no answer from Docker", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(known)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/containers/json" {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		// Built here, so nothing the caller sends reaches Docker.
		req, err := http.NewRequestWithContext(r.Context(), "GET", "http://docker/containers/json?all=1", nil)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		res, err := client.Do(req)
		if err != nil {
			http.Error(w, "can't reach Docker", http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.StatusCode)
		io.Copy(w, io.LimitReader(res.Body, 16<<20))
	})
}
