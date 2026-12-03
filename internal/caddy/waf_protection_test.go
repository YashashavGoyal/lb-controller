package caddy

import (
	"slices"
	"strings"
	"testing"

	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// Payloads that only a given CRS paranoia level catches (CRS v4.25.0).
const (
	level2Only = "/search?q=select+name+from+users" // 942260: SQL keywords, no quote
	level3Only = "/x?q=~~~~~~~~"                    // 942431, 942460: repeated special characters
	sleepSQLi  = "/x?q=sleep(5)"                    // 942100 + 942160 at level 1: score 10
)

func protectionWAF(t *testing.T, level wafpolicies.Protection, preview bool) *testWAF {
	t.Helper()
	mr := wafpolicies.DefaultManagedRules()
	mr.Protection, mr.ProtectionPreview = level, preview
	return newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: mr})
}

func TestWAFTraffic_ProtectionLevels(t *testing.T) {
	cases := []struct {
		level wafpolicies.Protection
		uri   string
		want  int
	}{
		{wafpolicies.ProtectionRelaxed, "/search?q=" + sqli, 0}, // one critical match: 5 points, under 10
		{wafpolicies.ProtectionRelaxed, sleepSQLi, 403},
		{wafpolicies.ProtectionRelaxed, level2Only, 0},
		{wafpolicies.ProtectionStandard, "/search?q=" + sqli, 403},
		{wafpolicies.ProtectionStandard, level2Only, 0},
		{wafpolicies.ProtectionStrict, level2Only, 403},
		{wafpolicies.ProtectionStrict, level3Only, 0},
		{wafpolicies.ProtectionVeryStrict, level3Only, 403},
		{wafpolicies.ProtectionVeryStrict, "/search?q=hello+world", 0},
	}
	for _, c := range cases {
		t.Run(string(c.level)+" "+c.uri, func(t *testing.T) {
			if got, logs := protectionWAF(t, c.level, false).send("192.0.2.1", c.uri); got != c.want {
				t.Fatalf("status %d, want %d; logs %v", got, c.want, logs)
			}
		})
	}
}

func TestWAFTraffic_ProtectionPreview(t *testing.T) {
	// Standard with preview: level 2 rules run and log, but do not block.
	waf := protectionWAF(t, wafpolicies.ProtectionStandard, true)
	if got, logs := waf.send("192.0.2.1", level2Only); got != 0 || !slices.Contains(waf.ids, 942260) {
		t.Fatalf("status %d, ids %v, logs %v: want 0 and 942260 logged", got, waf.ids, logs)
	}
	// Level 1 attacks still block.
	if got, _ := waf.send("192.0.2.1", "/search?q="+sqli); got != 403 {
		t.Fatalf("sqli status %d, want 403", got)
	}
	// Without preview, level 2 rules do not run at all.
	waf = protectionWAF(t, wafpolicies.ProtectionStandard, false)
	if waf.send("192.0.2.1", level2Only); slices.Contains(waf.ids, 942260) {
		t.Fatalf("942260 ran without preview: %v", waf.ids)
	}
	// Strict with preview logs level 3.
	waf = protectionWAF(t, wafpolicies.ProtectionStrict, true)
	if got, _ := waf.send("192.0.2.1", level3Only); got != 0 || !slices.Contains(waf.ids, 942431) {
		t.Fatalf("status %d, ids %v: want 0 and 942431 logged", got, waf.ids)
	}
}

func TestCompileWAF_ProtectionSettings(t *testing.T) {
	cases := []struct {
		level   wafpolicies.Protection
		preview bool
		want    []string
		absent  []string
	}{
		{wafpolicies.ProtectionStandard, false, nil, []string{"id:900000", "id:900001", "id:900110"}},
		{wafpolicies.ProtectionRelaxed, false, []string{"tx.inbound_anomaly_score_threshold=10"}, []string{"id:900000", "id:900001"}},
		{wafpolicies.ProtectionStrict, true, []string{"tx.blocking_paranoia_level=2", "tx.detection_paranoia_level=3"}, []string{"id:900110"}},
		{wafpolicies.ProtectionVeryStrict, true, []string{"tx.blocking_paranoia_level=3", "tx.detection_paranoia_level=4"}, nil},
	}
	for _, c := range cases {
		mr := wafpolicies.DefaultManagedRules()
		mr.Protection, mr.ProtectionPreview = c.level, c.preview
		d := compileWAF(&wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: mr}).Directives
		for _, s := range c.want {
			if !strings.Contains(d, s) {
				t.Errorf("%s: missing %q", c.level, s)
			}
			// Settings go between the CRS setup and the CRS rules.
			if i := strings.Index(d, s); i < strings.Index(d, "crs-setup") || i > strings.Index(d, "@owasp_crs") {
				t.Errorf("%s: %q not between crs-setup and the rules", c.level, s)
			}
		}
		for _, s := range c.absent {
			if strings.Contains(d, s) {
				t.Errorf("%s: unexpected %q", c.level, s)
			}
		}
	}
	// CRS off: no settings at all.
	mr := wafpolicies.ManagedRules{Protection: wafpolicies.ProtectionStrict, ProtectionPreview: true}
	if d := compileWAF(&wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: mr}).Directives; strings.Contains(d, "paranoia") {
		t.Errorf("CRS off but paranoia set:\n%s", d)
	}
}
