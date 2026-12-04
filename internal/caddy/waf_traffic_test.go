package caddy

import (
	"strconv"
	"strings"
	"sync"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// testWAF is a policy's directives loaded in the Coraza and Core Rule Set versions the data
// plane runs (the same files coraza-caddy mounts), recording the messages of logged rules.
type testWAF struct {
	coraza.WAF
	mu   sync.Mutex
	logs []string
	ids  []int // ids of the logged rules of the last request
}

func newTestWAF(t *testing.T, p *wafpolicies.Policy) *testWAF {
	t.Helper()
	w := &testWAF{}
	cfg := coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(compileWAF(p).Directives).
		WithErrorCallback(func(m types.MatchedRule) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.logs = append(w.logs, m.Message())
			w.ids = append(w.ids, m.Rule().ID())
		})
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatalf("directives do not load: %v", err)
	}
	w.WAF = waf
	return w
}

// send runs a GET for uri from client ip and returns the status it was refused with (0 when
// it gets through) and the messages logged for it.
func (w *testWAF) send(ip, uri string) (int, []string) {
	return w.request(testRequest{ip: ip, uri: uri})
}

// testRequest is a request for testWAF.request. Empty fields get a browser's defaults.
type testRequest struct {
	ip, method, uri, body string
	headers               [][2]string // replace the default of the same name
}

// request runs r and returns the status it was refused with (0 when it gets through) and the
// messages logged for it.
func (w *testWAF) request(r testRequest) (int, []string) {
	w.mu.Lock()
	w.logs, w.ids = nil, nil
	w.mu.Unlock()
	if r.ip == "" {
		r.ip = "192.0.2.1"
	}
	if r.method == "" {
		r.method = "GET"
	}
	headers := [][2]string{{"Host", "app.example.com"}, {"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"}, {"Accept", "text/html"}}
	for _, h := range r.headers {
		replaced := false
		for i := range headers {
			if strings.EqualFold(headers[i][0], h[0]) {
				headers[i], replaced = h, true
			}
		}
		if !replaced {
			headers = append(headers, h)
		}
	}
	if r.body != "" {
		headers = append(headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"}, [2]string{"Content-Length", strconv.Itoa(len(r.body))})
	}
	tx := w.NewTransaction()
	tx.ProcessConnection(r.ip, 40000, "10.0.0.10", 80)
	tx.ProcessURI(r.uri, r.method, "HTTP/1.1")
	for _, h := range headers {
		if h[1] != "" {
			tx.AddRequestHeader(h[0], h[1])
		}
	}
	status := 0
	if it := tx.ProcessRequestHeaders(); it != nil {
		status = it.Status
	} else {
		if r.body != "" {
			if it, _, err := tx.WriteRequestBody([]byte(r.body)); err == nil && it != nil {
				status = it.Status
			}
		}
		if status == 0 {
			if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
				status = it.Status
			}
		}
	}
	tx.ProcessLogging()
	tx.Close()
	w.mu.Lock()
	defer w.mu.Unlock()
	return status, append([]string(nil), w.logs...)
}

const attack = "/search?q=1%27%20OR%201%3D1--" // SQL injection the Core Rule Set blocks

func entries(ips ...string) []wafpolicies.IPEntry {
	out := make([]wafpolicies.IPEntry, len(ips))
	for i, ip := range ips {
		out[i] = wafpolicies.IPEntry{IP: ip}
	}
	return out
}

func logged(logs []string, msg string) bool {
	for _, l := range logs {
		if l == msg {
			return true
		}
	}
	return false
}

// The office example: 5 office IPs allowed (still checked by the WAF), the security team's
// scanner trusted (skips the WAF, logged), one blocked address inside the office range.
func TestWAFTraffic_IPLists(t *testing.T) {
	office := entries("198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13", "2001:db8::/32")
	waf := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules(),
		IPLists: wafpolicies.IPLists{Allow: office, Trusted: entries("198.51.100.20"), Block: entries("2001:db8::bad", "203.0.113.7")}})

	cases := []struct {
		name, ip, uri string
		want          int
		log           string // a message that must be logged, if any
	}{
		{"allowed IP, normal request", "198.51.100.10", "/", 0, ""},
		{"allowed IP, attack still checked", "198.51.100.11", attack, 403, ""},
		{"allowed IPv6 range", "2001:db8::5", "/", 0, ""},
		{"trusted IP gets in although not allowed", "198.51.100.20", "/", 0, "Trusted IP, WAF rules skipped"},
		{"trusted IP, attack skips the rules", "198.51.100.20", attack, 0, "Trusted IP, WAF rules skipped"},
		{"other IP refused", "192.0.2.10", "/", 403, "IP not on the allow list"},
		{"blocked IP", "203.0.113.7", "/", 403, "IP on the block list"},
		{"blocked inside an allowed range", "2001:db8::bad", "/", 403, "IP on the block list"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, logs := waf.send(c.ip, c.uri)
			if got != c.want {
				t.Fatalf("got %d, want %d (logs %q)", got, c.want, logs)
			}
			if c.log != "" && !logged(logs, c.log) {
				t.Fatalf("expected %q logged, got %q", c.log, logs)
			}
		})
	}
}

// Without an allow list everyone gets in and is checked; trusted IPs can be left out of the logs.
func TestWAFTraffic_TrustedNotLogged(t *testing.T) {
	no := false
	waf := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules(),
		IPLists: wafpolicies.IPLists{Trusted: entries("198.51.100.20"), LogTrusted: &no}})
	if got, logs := waf.send("198.51.100.20", attack); got != 0 || len(logs) != 0 {
		t.Fatalf("trusted, not logged: got %d with logs %q", got, logs)
	}
	if got, _ := waf.send("192.0.2.10", attack); got != 403 {
		t.Fatalf("anyone else is still checked: got %d", got)
	}
	if got, _ := waf.send("192.0.2.10", "/"); got != 0 {
		t.Fatalf("no allow list: everyone gets in, got %d", got)
	}
}

// In detect mode the lists only log: nothing is refused.
func TestWAFTraffic_IPListsDetectOnly(t *testing.T) {
	waf := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeDetect,
		IPLists: wafpolicies.IPLists{Allow: entries("198.51.100.0/24"), Block: entries("203.0.113.7")}})
	for ip, msg := range map[string]string{"203.0.113.7": "IP on the block list", "192.0.2.10": "IP not on the allow list"} {
		got, logs := waf.send(ip, "/")
		if got != 0 || !logged(logs, msg) {
			t.Fatalf("%s: detect mode should log %q and let it through, got %d with %q", ip, msg, got, logs)
		}
	}
}
