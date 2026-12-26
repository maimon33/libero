package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A container that stopped longer ago than this, before the agent first saw it, is history and not news.
const oldStop = 24 * time.Hour

var (
	containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	exited      = regexp.MustCompile(`^Exited \((\d+)\)(?: (.+) ago)?$`)
)

// containerFacts is the little that the agent needs to know about a container. Docker's own answer also
// holds the environment, which is often full of secrets, so the Docker service passes on only these fields.
type containerFacts struct {
	RestartCount int
	State        struct {
		OOMKilled  bool
		FinishedAt time.Time
	}
	HostConfig struct {
		RestartPolicy struct{ Name string }
	}
}

type container struct {
	Id      string
	Names   []string
	Image   string
	State   string
	Status  string
	Created int64
	Labels  map[string]string
}

func dockerGet(ctx context.Context, client *http.Client, address string, into any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(into)
}

func checkDocker(ctx context.Context, client *http.Client, base string, only []string, issues *issueStore) {
	const offline = "docker"
	var list []container
	err := dockerGet(ctx, client, base+"/containers/json?all=1", &list)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		issues.set(offline, "Can't reach Docker", err.Error())
		return
	}
	issues.resolve(offline)

	bad := map[string]bool{}
	for _, c := range list {
		if len(c.Names) == 0 {
			continue
		}
		name := strings.TrimPrefix(c.Names[0], "/")
		named := slices.Contains(only, name)
		if len(only) > 0 && !named {
			continue
		}
		// Most containers are fine, and need no second question.
		if c.State == "running" && !strings.Contains(c.Status, "(unhealthy)") {
			continue
		}
		var known *containerFacts
		if (c.State == "exited" || c.State == "restarting") && containerID.MatchString(c.Id) {
			var f containerFacts
			// Without an answer, such as from an older Docker service, the list has to be enough.
			if dockerGet(ctx, client, base+"/containers/"+c.Id+"/json", &f) == nil {
				known = &f
			}
			if ctx.Err() != nil {
				return
			}
		}
		problem, detail, stopped := judgeContainer(c, known, time.Now())
		if problem == "" {
			continue
		}
		key := "docker:" + name + ":" + problem
		// Someone who names a container wants it to run, however long ago it stopped.
		if !named && !stopped.IsZero() && issues.since(key).Sub(stopped) > oldStop {
			continue
		}
		bad[key] = true
		issues.set(key, "Container "+name+" "+problem, detail, containerEvidence(c, known, stopped, list))
	}
	issues.resolveIf(func(i *issue) bool { return strings.HasPrefix(i.Key, "docker:") && !bad[i.Key] })
}

// judgeContainer says what is wrong with a container, or nothing, and when it stopped if it did.
func judgeContainer(c container, f *containerFacts, now time.Time) (problem, detail string, stopped time.Time) {
	detail = c.Image + ": " + c.Status
	switch {
	case c.State == "restarting":
		// Once can be a normal restart that the agent happened to see.
		if f != nil && f.RestartCount < 3 {
			return "", "", stopped
		}
		if f != nil {
			detail += fmt.Sprintf(". Restarted %d times.", f.RestartCount)
		}
		return "keeps restarting", detail, stopped
	case c.State == "dead":
		return "is dead", detail, stopped
	case strings.Contains(c.Status, "(unhealthy)"):
		return "is failing its health check", detail, stopped
	case c.State != "exited":
		return "", "", stopped
	}
	m := exited.FindStringSubmatch(c.Status)
	// 130 and 143 mean that someone stopped it.
	if m == nil || slices.Contains([]string{"0", "130", "143"}, m[1]) {
		return "", "", stopped
	}
	problem = "stopped with an error"
	if f == nil {
		return problem, detail, now.Add(-roughAge(m[2]))
	}
	policy := f.HostConfig.RestartPolicy.Name
	if policy == "" {
		policy = "no"
	}
	stopped = f.State.FinishedAt
	detail = fmt.Sprintf("%s: exit code %s at %s. Restart policy: %s.", c.Image, m[1], stopped.UTC().Format("2006-01-02 15:04 UTC"), policy)
	switch {
	case f.State.OOMKilled:
		return "ran out of memory", detail + " Docker says it was killed for using too much memory.", stopped
	case m[1] == "137" && (policy == "always" || policy == "unless-stopped"):
		// Docker starts these again unless someone stopped them, so someone did.
		return "", "", stopped
	case m[1] == "137":
		return "was killed", detail + " Docker says it was not out of memory. `docker stop` also ends this way if the container doesn't stop within its time limit.", stopped
	}
	return problem, detail, stopped
}

// containerEvidence says what is known about a container. Of its labels, only those that say where it comes from.
func containerEvidence(c container, f *containerFacts, stopped time.Time, all []container) *evidence {
	e := facts("Container", strings.TrimPrefix(c.Names[0], "/"), "ID", clip(c.Id, 12), "Image", c.Image, "Docker's status", c.Status,
		"Created", when(time.Unix(c.Created, 0)), "Compose project", c.Labels["com.docker.compose.project"], "Compose folder", c.Labels["com.docker.compose.project.working_dir"])
	if f != nil {
		e.Facts = append(e.Facts, facts("Stopped", when(f.State.FinishedAt), "Out of memory", yesNo(f.State.OOMKilled), "Restart policy", orElse(f.HostConfig.RestartPolicy.Name, "no"),
			"Restarts", strconv.Itoa(f.RestartCount)).Facts...)
	}
	// Something that was made just then may be its replacement.
	var near []string
	for _, o := range all {
		if f != nil && o.Id != c.Id && o.Created > 0 && len(o.Names) > 0 && len(near) < 5 && !stopped.IsZero() && time.Unix(o.Created, 0).Sub(stopped).Abs() < 10*time.Minute {
			near = append(near, strings.TrimPrefix(o.Names[0], "/"))
		}
	}
	e.Facts = append(e.Facts, facts("Containers made within 10 minutes of the stop", strings.Join(near, ", ")).Facts...)
	return e
}

func when(t time.Time) string {
	if t.Unix() <= 0 {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func orElse(v, other string) string {
	if v == "" {
		return other
	}
	return v
}

// roughAge reads Docker's "2 weeks". It knows no exact time, and answers 0 for what it can't read.
func roughAge(s string) time.Duration {
	n, unit, _ := strings.Cut(strings.TrimPrefix(s, "About "), " ")
	count, err := strconv.Atoi(n)
	if err != nil {
		count = 1 // "About an hour"
	}
	size := map[string]time.Duration{"hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour, "year": 365 * 24 * time.Hour}
	return time.Duration(count) * size[strings.TrimSuffix(unit, "s")]
}
