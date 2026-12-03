package wafpolicies

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The console's own WAF rules use IDs ReservedIDMin to ReservedIDMax; custom rules may not.
const (
	ReservedIDMin = 1000000
	ReservedIDMax = 1099999

	idIPBlock   = 1000001 // block list: deny
	idIPTrusted = 1000002 // trusted list: skip every later rule
	idIPAllow   = 1000003 // allow list: deny everyone not on it
)

// normalizeIPLists trims entries and notes, drops entries without an IP, and fills the defaults.
func normalizeIPLists(l *IPLists) {
	for _, list := range []*[]IPEntry{&l.Block, &l.Allow, &l.Trusted} {
		out := make([]IPEntry, 0, len(*list))
		for _, e := range *list {
			e.IP, e.Note = strings.TrimSpace(e.IP), strings.TrimSpace(e.Note)
			if e.IP != "" {
				out = append(out, e)
			}
		}
		*list = out
	}
	if l.LogTrusted == nil {
		yes := true
		l.LogTrusted = &yes
	}
}

// validateIPLists checks a normalized IPLists. It writes each IP in its canonical form
// (2001:DB8::1 becomes 2001:db8::1) and drops an IP repeated on its own list, keeping the first.
func validateIPLists(l *IPLists) error {
	onList := map[string]string{} // canonical IP -> list it is on
	for _, list := range []struct {
		name    string
		entries *[]IPEntry
	}{{"block", &l.Block}, {"allow", &l.Allow}, {"trusted", &l.Trusted}} {
		if n := len(*list.entries); n > maxIPEntries {
			return fmt.Errorf("ip_lists.%s has %d entries: at most %d", list.name, n, maxIPEntries)
		}
		out := make([]IPEntry, 0, len(*list.entries))
		for _, e := range *list.entries {
			c, err := canonicalIP(e.IP)
			if err != nil {
				return fmt.Errorf("ip_lists.%s: %w", list.name, err)
			}
			if err := checkNote(e.Note); err != nil {
				return fmt.Errorf("ip_lists.%s: %s: %w", list.name, c, err)
			}
			if other, ok := onList[c]; ok {
				if other == list.name {
					continue // the same address written twice
				}
				return fmt.Errorf("ip_lists.%s: %s is also on the %s list: an IP may be on one list only", list.name, c, other)
			}
			onList[c] = list.name
			out = append(out, IPEntry{IP: c, Note: e.Note})
		}
		*list.entries = out
	}
	return nil
}

func checkNote(n string) error {
	if utf8.RuneCountInString(n) > maxNoteLength {
		return fmt.Errorf("the note is longer than %d characters", maxNoteLength)
	}
	if strings.ContainsFunc(n, unicode.IsControl) {
		return fmt.Errorf("the note has a line break or control character")
	}
	return nil
}

// canonicalIP returns an address or CIDR range in its canonical form.
func canonicalIP(s string) (string, error) {
	notIP := fmt.Errorf("%q is not an IP address or CIDR range (like 10.0.0.0/8)", s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", notIP
		}
		if p.Addr().Zone() != "" {
			return "", fmt.Errorf("%q: an IPv6 zone (%%…) is not allowed", s)
		}
		if m := p.Masked(); m != p {
			return "", fmt.Errorf("%q has bits set after the /%d: did you mean %s?", s, p.Bits(), m)
		}
		if p.Bits() == 0 {
			return "", fmt.Errorf("%s covers every address: that is never meant (leave the list empty, or set the policy's mode)", s)
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", notIP
	}
	if a.Zone() != "" {
		return "", fmt.Errorf("%q: an IPv6 zone (%%…) is not allowed", s)
	}
	return a.Unmap().String(), nil
}

// Directives returns the SecLang of the lists, to load before any other rule: the block list
// first (it wins), then trusted IPs skip the rest, then everyone not allowed is refused.
func (l IPLists) Directives() string {
	var sb strings.Builder
	ips := func(list []IPEntry) string {
		s := make([]string, len(list))
		for i, e := range list {
			s[i] = e.IP
		}
		return strings.Join(s, ",")
	}
	if len(l.Block) > 0 {
		fmt.Fprintf(&sb, `SecRule REMOTE_ADDR "@ipMatch %s" "id:%d,phase:1,deny,status:403,log,msg:'IP on the block list'"`+"\n", ips(l.Block), idIPBlock)
	}
	if len(l.Trusted) > 0 {
		logging := "nolog"
		if l.LogsTrusted() {
			logging = "log,msg:'Trusted IP, WAF rules skipped'"
		}
		fmt.Fprintf(&sb, `SecRule REMOTE_ADDR "@ipMatch %s" "id:%d,phase:1,pass,%s,ctl:ruleEngine=Off"`+"\n", ips(l.Trusted), idIPTrusted, logging)
	}
	if len(l.Allow) > 0 {
		fmt.Fprintf(&sb, `SecRule REMOTE_ADDR "!@ipMatch %s" "id:%d,phase:1,deny,status:403,log,msg:'IP not on the allow list'"`+"\n", ips(l.Allow), idIPAllow)
	}
	return sb.String()
}

// ruleIDs finds the id:N actions in SecLang.
var ruleIDs = regexp.MustCompile(`(?i)\bid\s*:\s*'?(\d+)`)

// checkReservedIDs refuses custom rules that use an ID of the console's own rules.
func checkReservedIDs(s string) error {
	for _, m := range ruleIDs.FindAllStringSubmatch(s, -1) {
		if id, err := strconv.Atoi(m[1]); err == nil && id >= ReservedIDMin && id <= ReservedIDMax {
			return fmt.Errorf("custom_directives: rule id %d is reserved for the console's own rules (%d to %d): use another id", id, ReservedIDMin, ReservedIDMax)
		}
	}
	return nil
}
