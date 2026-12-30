package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const allowUsage = `usage: liberod allow [--policy FILE] JOB [OPTIONS]
  liberod allow system
  liberod allow websites [--site HOST]...            HOST: a private site that may be opened
  liberod allow logs [--unit SERVICE]... [--file PATH]...
  liberod allow docker [--docker ADDRESS]
  liberod allow kubernetes
  liberod allow checks NAME... [--unit SERVICE]...   disk, processes, ports, network, service, logs`

var (
	unitName = regexp.MustCompile(`^[A-Za-z0-9@_][A-Za-z0-9@._:-]{0,100}$`)
	siteName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]{0,200}[A-Za-z0-9])?$`)
	allJobs  = []string{"system", "websites", "logs", "docker", "kubernetes"}
	allCheck = []string{"disk", "processes", "ports", "network", "service", "logs"}
)

// allow adds to this machine's policy. Only root can write that file, so only root can use it. It never
// removes anything: to take something back, edit the file.
func allow(args []string, path string, out io.Writer) error {
	p, err := loadPolicy(path)
	if err != nil {
		return err
	}
	add := func(list *[]string, value string) {
		if !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
	}
	var words []string
	units, files, sites := 0, 0, 0
	for i := 0; i < len(args); i++ {
		name := args[i]
		if !strings.HasPrefix(name, "-") {
			words = append(words, name)
			continue
		}
		if i++; i == len(args) {
			return errors.New(name + " needs a value\n" + allowUsage)
		}
		value := args[i]
		bad := fmt.Errorf("%s: %q is not valid", name, value)
		switch name {
		case "--unit":
			if !unitName.MatchString(value) {
				return bad
			}
			add(&p.LogUnits, value)
			units++
		case "--file":
			if _, err := filepath.Match(value, "/"); err != nil || !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.ContainsAny(value, "\n\x00") {
				return bad
			}
			add(&p.LogFiles, value)
			files++
		case "--site":
			if !siteName.MatchString(value) {
				return bad
			}
			add(&p.PrivateSites, value)
			sites++
		case "--docker":
			if _, _, err := dockerClient(value); err != nil {
				return err
			}
			p.Docker = value
		default:
			return errors.New("unknown option " + name + "\n" + allowUsage)
		}
	}
	if len(words) == 0 {
		return errors.New(allowUsage)
	}
	what := words[0]
	switch {
	case what == "checks":
		if len(words) == 1 {
			return errors.New("name the checks\n" + allowUsage)
		}
		for _, name := range words[1:] {
			if !slices.Contains(allCheck, name) {
				return errors.New("unknown check " + name)
			}
			if (name == "service" || name == "logs") && len(p.LogUnits) == 0 {
				return errors.New("the " + name + " check needs a service: add --unit nginx, for example")
			}
			add(&p.Checks, name)
		}
	case !slices.Contains(allJobs, what) || len(words) > 1:
		return errors.New(allowUsage)
	case what == "logs" && len(p.LogUnits)+len(p.LogFiles) == 0:
		return errors.New("name at least one log: add --unit nginx or --file /var/log/app.log, for example")
	case what == "docker" && p.Docker == "":
		return errors.New("give Docker's address with --docker")
	default:
		add(&p.Jobs, what)
	}
	if units > 0 && what != "logs" && what != "checks" || files > 0 && what != "logs" || sites > 0 && what != "websites" {
		return errors.New("that option belongs to another job\n" + allowUsage)
	}
	if err := savePolicy(path, p); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s now allows: %s", path, strings.Join(p.Jobs, ", "))
	if len(p.checks()) > 0 {
		fmt.Fprintf(out, "; checks: %s", strings.Join(p.checks(), ", "))
	}
	fmt.Fprintln(out)
	return nil
}

func savePolicy(path string, p policy) error {
	for _, list := range []*[]string{&p.Jobs, &p.Checks, &p.LogFiles, &p.LogUnits, &p.PrivateSites} {
		if *list == nil {
			*list = []string{} // [] is easier to edit by hand than null
		}
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o644), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
