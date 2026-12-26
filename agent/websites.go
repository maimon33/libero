package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	sitesEvery = 2 * time.Minute
	siteWait   = 15 * time.Second
)

var errPrivate = errors.New("a private address, which this machine's policy does not list in private_sites")

// Ranges that Go's own checks don't count as private.
var alsoPrivate = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(alsoPrivate, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// siteClient only reaches public addresses, so the hub can't use this machine to look around its
// network. The check runs on the address that is really dialed, also after a redirect.
func siteClient(p policy, roots *x509.CertPool) *http.Client {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Timeout: siteWait}
		if !slices.Contains(p.PrivateSites, host) {
			d.Control = func(_, address string, _ syscall.RawConn) error {
				if ip, err := netip.ParseAddrPort(address); err != nil || !isPublic(ip.Addr()) {
					return errPrivate
				}
				return nil
			}
		}
		return d.DialContext(ctx, network, address)
	}
	return &http.Client{Timeout: siteWait, Transport: &http.Transport{
		DialContext: dial, DisableKeepAlives: true, ForceAttemptHTTP2: true, // a new connection each time shows the current certificate
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}}
}

// websitesJob opens each address and reports only whether it answered and until when its
// certificate is good. What the page says is never read.
func websitesJob(options json.RawMessage, p policy) (jobFunc, error) {
	var o struct {
		URLs []string `json:"urls"`
		Days float64  `json:"cert_days"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.Days <= 0 || len(o.URLs) == 0 || len(o.URLs) > 20 {
		return nil, errors.New("bad options")
	}
	for _, text := range o.URLs {
		if u, err := url.Parse(text); err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
			return nil, errors.New("bad website address")
		}
	}
	client := siteClient(p, nil)
	return func(ctx context.Context, issues *issueStore) {
		failed := map[string]int{}
		for {
			checkSites(ctx, client, o.URLs, o.Days, failed, issues)
			if !wait(ctx, sitesEvery) {
				return
			}
		}
	}, nil
}

func checkSites(ctx context.Context, client *http.Client, urls []string, days float64, failed map[string]int, issues *issueStore) {
	type answer struct {
		err  error
		ends time.Time
	}
	answers := make([]answer, len(urls))
	var wg sync.WaitGroup
	for i, address := range urls {
		wg.Go(func() { answers[i].ends, answers[i].err = openSite(ctx, client, address) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	for i, address := range urls {
		name, _, _ := strings.Cut(address, "?") // what follows may hold a token
		down, cert := "site:down:"+address, "site:cert:"+address
		if a := answers[i]; a.err != nil {
			// Two failures in a row, so one lost packet wakes nobody.
			if failed[address]++; failed[address] >= 2 {
				issues.set(down, name+" is down", a.err.Error(), facts("Address", name, "Error", a.err.Error(), "Failed tries in a row", fmt.Sprint(failed[address]),
					"Tried every", sitesEvery.String(), "Certificate ends", when(a.ends)))
			}
			continue
		} else if !a.ends.IsZero() && time.Until(a.ends).Hours() < days*24 {
			issues.set(cert, "The certificate of "+name+" ends soon", "It ends on "+a.ends.UTC().Format("2 January 2006, 15:04 UTC")+".",
				facts("Address", name, "Certificate ends", when(a.ends), "Days left", fmt.Sprintf("%.1f", time.Until(a.ends).Hours()/24), "Limit in days", fmt.Sprintf("%g", days)))
		} else {
			issues.resolve(cert)
		}
		failed[address] = 0
		issues.resolve(down)
	}
}

func openSite(ctx context.Context, client *http.Client, address string) (ends time.Time, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return ends, err
	}
	req.Header.Set("User-Agent", "libero-agent (website check)")
	res, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // it repeats the full address
			err = u.Err
		}
		return ends, err
	}
	res.Body.Close()
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
		ends = res.TLS.PeerCertificates[0].NotAfter
	}
	if res.StatusCode >= 400 {
		return ends, fmt.Errorf("It answered with HTTP %d %s", res.StatusCode, http.StatusText(res.StatusCode))
	}
	return ends, nil
}
