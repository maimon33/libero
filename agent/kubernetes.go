package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount"
	kubeEvery      = 30 * time.Second
	kubeQuiet      = 5 * time.Minute  // a crash loop looks healthy between crashes
	kubePending    = 5 * time.Minute  // normal scheduling is faster than this
	kubeRecent     = 10 * time.Minute // how long an out-of-memory kill counts
)

// kube is a small client for the cluster this agent runs in.
type kube struct {
	base      string
	namespace string
	tokenFile string
	http      *http.Client
}

func inCluster() (*kube, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	ca, err := os.ReadFile(serviceAccount + "/ca.crt")
	if host == "" || err != nil {
		return nil, errors.New("this agent does not run in a Kubernetes cluster")
	}
	namespace, err := os.ReadFile(serviceAccount + "/namespace")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("bad cluster certificate")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	client := httpClient()
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &kube{"https://" + host + ":" + port, strings.TrimSpace(string(namespace)), serviceAccount + "/token", client}, nil
}

func (k *kube) do(ctx context.Context, method, path string, body []byte, out any) error {
	token, err := os.ReadFile(k.tokenFile) // read each time, because Kubernetes replaces it
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	res, err := k.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("Kubernetes API: HTTP %d for %s %s", res.StatusCode, method, strings.SplitN(path, "?", 2)[0])
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
}

// ---- Identity: a pod loses its disk, so the key lives in one Secret that only this agent may change ----

// kubeIdentity puts agent.json in place before the agent starts. A new enrollment code in the
// Secret is used once and then removed.
func (k *kube) kubeIdentity(ctx context.Context, hub, name, dir string) error {
	path := "/api/v1/namespaces/" + k.namespace + "/secrets/" + url.PathEscape(name)
	var secret struct {
		Data map[string][]byte `json:"data"`
	}
	if err := k.do(ctx, "GET", path, nil, &secret); err != nil {
		return err
	}
	code := strings.TrimSpace(string(secret.Data["code"]))
	if code == "" {
		if len(secret.Data["agent.json"]) == 0 {
			return errors.New("the Secret holds no enrollment code; run the installer again")
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return writePrivate(identityPath(dir), secret.Data["agent.json"])
	}
	// Check that saving will work before the code is used up.
	if err := k.do(ctx, "PATCH", path+"?dryRun=All", []byte(`{"data":{"code":null}}`), nil); err != nil {
		return err
	}
	if err := enroll(ctx, hub, code, dir); err != nil {
		return err
	}
	data, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return err
	}
	patch, _ := json.Marshal(map[string]any{"data": map[string]any{"code": nil, "agent.json": base64.StdEncoding.EncodeToString(data)}})
	for {
		err := k.do(ctx, "PATCH", path, patch, nil)
		if err == nil {
			return nil
		}
		log.Print("can't save the new identity yet: ", err)
		if !wait(ctx, 5*time.Second) {
			return err
		}
	}
}

// ---- Job: pods that can't start or keep crashing, and nodes in trouble ----

type kubeState struct {
	Waiting    *struct{ Reason, Message string }
	Terminated *struct {
		Reason     string
		ExitCode   int
		FinishedAt time.Time
	}
}

type kubePod struct {
	Metadata struct {
		Name, Namespace   string
		CreationTimestamp time.Time
		DeletionTimestamp *time.Time
		Labels            map[string]string
		OwnerReferences   []struct{ Kind, Name string }
	}
	Spec   struct{ NodeName string }
	Status struct {
		Phase, Reason, Message string
		Conditions             []kubeCondition
		InitContainerStatuses  []kubeContainer
		ContainerStatuses      []kubeContainer
	}
}

type kubeContainer struct {
	Name, Image      string
	RestartCount     int
	State, LastState kubeState
}

type kubeCondition struct{ Type, Status, Reason, Message string }

// workload names what the pod belongs to, so that ten broken copies make one issue.
func (p kubePod) workload() string {
	name := p.Metadata.Name
	if len(p.Metadata.OwnerReferences) > 0 {
		o := p.Metadata.OwnerReferences[0]
		name = o.Name
		if o.Kind == "ReplicaSet" {
			name = strings.TrimSuffix(name, "-"+p.Metadata.Labels["pod-template-hash"])
		}
	}
	return p.Metadata.Namespace + "/" + name
}

func (p kubePod) evidence() *evidence {
	e := facts("Pod", p.Metadata.Namespace+"/"+p.Metadata.Name, "Node", p.Spec.NodeName, "Phase", p.Status.Phase, "Created", when(p.Metadata.CreationTimestamp))
	for _, c := range append(append([]kubeContainer{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
		state := fmt.Sprintf("image %s, %d restarts", c.Image, c.RestartCount)
		if w := c.State.Waiting; w != nil {
			state += ", waiting: " + w.Reason
		}
		if last := c.LastState.Terminated; last != nil {
			state += fmt.Sprintf(", last ended %s with code %d, %s", when(last.FinishedAt), last.ExitCode, last.Reason)
		}
		e.Facts = append(e.Facts, facts("Container "+c.Name, state).Facts...)
	}
	return e
}

// problem returns what is wrong with the pod, or two empty strings.
func (p kubePod) problem(now time.Time) (title, detail string) {
	if p.Metadata.DeletionTimestamp != nil {
		return "", ""
	}
	all := append(append([]kubeContainer{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
	for _, c := range all {
		if last := c.LastState.Terminated; last != nil && last.Reason == "OOMKilled" && now.Sub(last.FinishedAt) < kubeRecent {
			return "runs out of memory", fmt.Sprintf("Container %s was killed for using too much memory. Restarts: %d", c.Name, c.RestartCount)
		}
		if w := c.State.Waiting; w != nil {
			switch w.Reason {
			case "CrashLoopBackOff":
				exit := ""
				if last := c.LastState.Terminated; last != nil {
					exit = fmt.Sprintf(" Last exit: %s, code %d.", last.Reason, last.ExitCode)
				}
				return "keeps crashing", fmt.Sprintf("Container %s. Restarts: %d.%s", c.Name, c.RestartCount, exit)
			case "ImagePullBackOff", "ErrImagePull", "InvalidImageName":
				return "can't pull its image", fmt.Sprintf("Container %s: %s", c.Name, w.Message)
			case "CreateContainerConfigError", "CreateContainerError", "RunContainerError":
				return "can't start", fmt.Sprintf("Container %s: %s %s", c.Name, w.Reason, w.Message)
			}
		}
	}
	if p.Status.Phase == "Failed" {
		return "failed", strings.TrimSpace(p.Status.Reason + " " + p.Status.Message)
	}
	if p.Status.Phase == "Pending" && now.Sub(p.Metadata.CreationTimestamp) > kubePending {
		for _, c := range p.Status.Conditions {
			if c.Type == "PodScheduled" && c.Status == "False" {
				return "can't be scheduled", c.Message
			}
		}
	}
	return "", ""
}

func kubernetesJob(options json.RawMessage) (jobFunc, error) {
	var o struct {
		Namespaces []string `json:"namespaces"` // empty: the whole cluster
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, errors.New("bad options")
	}
	k, err := inCluster()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, issues *issueStore) {
		seen := map[string]time.Time{}
		for {
			k.check(ctx, o.Namespaces, seen, issues, time.Now())
			if !wait(ctx, kubeEvery) {
				return
			}
		}
	}, nil
}

// check looks once. `seen` remembers when each problem was last there.
func (k *kube) check(ctx context.Context, namespaces []string, seen map[string]time.Time, issues *issueStore, now time.Time) {
	const offline = "k8s"
	open := func(key, title, detail string, e *evidence) {
		seen[key] = now
		issues.set(key, title, detail, e)
	}
	paths := []string{"/api/v1/pods"}
	if len(namespaces) > 0 {
		paths = nil
		for _, n := range namespaces {
			paths = append(paths, "/api/v1/namespaces/"+url.PathEscape(n)+"/pods")
		}
	}
	err := func() error {
		for _, path := range paths {
			for next := ""; ; {
				var page struct {
					Metadata struct{ Continue string }
					Items    []kubePod
				}
				if err := k.do(ctx, "GET", path+"?limit=250&continue="+url.QueryEscape(next), nil, &page); err != nil {
					return err
				}
				for _, p := range page.Items {
					if title, detail := p.problem(now); title != "" {
						open("k8s:"+p.workload()+":"+title, p.workload()+" "+title, "Pod "+p.Metadata.Name+". "+detail, p.evidence())
					}
				}
				if next = page.Metadata.Continue; next == "" {
					break
				}
			}
		}
		if len(namespaces) > 0 {
			return nil // nodes belong to the whole cluster
		}
		var nodes struct {
			Items []struct {
				Metadata struct{ Name string }
				Status   struct{ Conditions []kubeCondition }
			}
		}
		if err := k.do(ctx, "GET", "/api/v1/nodes", nil, &nodes); err != nil {
			return err
		}
		for _, n := range nodes.Items {
			for _, c := range n.Status.Conditions {
				title := ""
				if c.Type == "Ready" && c.Status != "True" {
					title = "is not ready"
				} else if strings.HasSuffix(c.Type, "Pressure") && c.Status == "True" {
					title = "reports " + c.Type
				}
				if title != "" {
					open("k8s:node/"+n.Metadata.Name+":"+c.Type, "Node "+n.Metadata.Name+" "+title, c.Message,
						facts("Node", n.Metadata.Name, "Condition", c.Type+" is "+c.Status, "Reason", c.Reason, "Message", c.Message))
				}
			}
		}
		return nil
	}()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		issues.set(offline, "Can't read the cluster", err.Error())
		return // what was open stays open: nothing is known about it now
	}
	issues.resolve(offline)
	issues.resolveIf(func(i *issue) bool {
		if !strings.HasPrefix(i.Key, "k8s:") {
			return false
		}
		if _, known := seen[i.Key]; !known {
			seen[i.Key] = now // from before a restart: give it the same quiet time
		}
		if now.Sub(seen[i.Key]) < kubeQuiet {
			return false
		}
		delete(seen, i.Key)
		return true
	})
}
