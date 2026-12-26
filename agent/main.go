// liberod is the Libero agent. It dials out to the hub and never listens on a port.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// exitRevoked tells systemd not to restart the agent.
const exitRevoked = 78

const usage = `usage:
  liberod enroll --hub ADDRESS [--state DIR]   register this machine (asks for the code)
  liberod run [--state DIR] [--policy FILE]                    connect and work
  liberod fingerprint [--state DIR]                            show it again
  liberod allow JOB [OPTIONS]                                  let this machine do a job (as root)
  liberod version`

func main() {
	log.SetFlags(0) // journald adds the time
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	// Its arguments are not flags in the usual order, so it reads them itself.
	if os.Args[1] == "allow" {
		args, path := os.Args[2:], defaultPolicy
		if len(args) > 1 && args[0] == "--policy" {
			args, path = args[2:], args[1]
		}
		if err := allow(args, path, os.Stdout); err != nil {
			log.Fatal("error: ", err)
		}
		return
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	state := flags.String("state", defaultState, "directory holding this agent's key")
	hub := flags.String("hub", "", "the agents' address, shown on the page next to the code")
	policyPath := flags.String("policy", defaultPolicy, "what this machine allows the hub to ask for")
	flags.Parse(os.Args[2:])

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "enroll":
		// Read from stdin, because arguments are visible to every user in the process list.
		fmt.Fprint(os.Stderr, "Enrollment code: ")
		code, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		code = strings.TrimPrefix(code, "\ufeff") // PowerShell may put a byte order mark in front
		err = enroll(ctx, *hub, strings.TrimSpace(code), *state)
	case "run":
		// Set in the Kubernetes manifest, where the identity is kept in a Secret.
		if secret := os.Getenv("LIBERO_K8S_SECRET"); secret != "" {
			var k *kube
			if k, err = inCluster(); err == nil {
				err = k.kubeIdentity(ctx, os.Getenv("LIBERO_HUB"), secret, *state)
			}
		}
		if err == nil {
			err = run(ctx, *state, *policyPath)
		}
	case "fingerprint":
		var id identity
		if id, err = loadIdentity(*state); err == nil {
			fmt.Println(id.fingerprint())
		}
	case "docker-proxy": // started by liberod-docker.service
		err = dockerProxy(ctx, "/run/libero-docker/docker.sock", "/var/run/docker.sock")
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if errors.Is(err, errRevoked) {
		log.Print("this agent was revoked; enroll it again to reconnect")
		os.Exit(exitRevoked)
	}
	if err != nil {
		log.Fatal("error: ", err)
	}
}
