package wafpolicies

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RuleField is the part of a request a custom rule condition looks at.
type RuleField string

const (
	FieldPath        RuleField = "path"         // URL path, without the query string
	FieldHost        RuleField = "host"         // Host header (a port is ignored)
	FieldMethod      RuleField = "method"       // GET, POST, ...
	FieldQueryString RuleField = "query_string" // the whole query string
	FieldUserAgent   RuleField = "user_agent"   // User-Agent header
	FieldHeaderNamed RuleField = "header"       // one header, by name
	FieldCookieNamed RuleField = "cookie"       // one cookie, by name
	FieldArgNamed    RuleField = "arg"          // one query or body argument, by name
	FieldClientIP    RuleField = "client_ip"    // the client's address
)

// RuleOperator compares a condition's field with its values.
type RuleOperator string

const (
	OpEquals        RuleOperator = "equals"
	OpNotEquals     RuleOperator = "not_equals"
	OpContains      RuleOperator = "contains"
	OpNotContains   RuleOperator = "not_contains"
	OpStartsWith    RuleOperator = "starts_with"
	OpNotStartsWith RuleOperator = "not_starts_with"
	OpEndsWith      RuleOperator = "ends_with"
	OpNotEndsWith   RuleOperator = "not_ends_with"
	OpExists        RuleOperator = "exists"
	OpNotExists     RuleOperator = "not_exists"
	OpIn            RuleOperator = "in"     // client_ip: on the list of addresses and ranges
	OpNotIn         RuleOperator = "not_in" // client_ip: not on it
)

// RuleAction is what a custom rule does with a request that meets every condition.
type RuleAction string

const (
	ActionBlock RuleAction = "block" // refuse it with the rule's status (403 by default)
	ActionAllow RuleAction = "allow" // let it through: no later WAF rule runs (the Core Rule Set included)
	ActionLog   RuleAction = "log"   // log it and carry on
)

// BlockStatuses are the statuses a block rule can answer with.
var BlockStatuses = []int{403, 401, 404, 429}

// Limits of the custom rules.
const (
	maxCustomRules     = 100
	maxConditions      = 10
	maxRuleValues      = 50
	maxRuleValueLength = 256
	idCustomRulesStart = 1001000 // rule i uses ids idCustomRulesStart+i*idsPerRule onwards
	idsPerRule         = 20
)

// RuleCondition is one test of a custom rule: Field Operator Values. A condition with several
// values matches when any of them does (OR); "not" operators match when none does. A missing
// header, cookie or argument matches the "not" operators and not_exists, and nothing else.
type RuleCondition struct {
	Field RuleField `json:"field" enums:"path,host,method,query_string,user_agent,header,cookie,arg,client_ip" example:"path"`
	// The header, cookie or argument's name (fields header, cookie and arg). Case does not
	// matter for headers.
	Name     string       `json:"name,omitempty" maxLength:"128" example:""`
	Operator RuleOperator `json:"operator" enums:"equals,not_equals,contains,not_contains,starts_with,not_starts_with,ends_with,not_ends_with,exists,not_exists,in,not_in" example:"starts_with"`
	// The values to compare with, up to 50. None for exists and not_exists. Text is compared
	// without regard to case; client_ip takes addresses and CIDR ranges; method takes methods.
	Values []string `json:"values,omitempty" example:"/admin"`
}

// CustomRule is a rule built in the console: when a request meets every condition (AND), the
// action runs. Rules run in order, after the IP lists and exclusions and before the Core Rule
// Set, so an allow rule skips it.
type CustomRule struct {
	// Shown in the WAF log of the requests the rule acts on. Unique in the policy.
	Name string `json:"name" maxLength:"64" example:"admin only from the office"`
	// A disabled rule is kept but not run. Defaults to true.
	Enabled    *bool           `json:"enabled,omitempty" default:"true"`
	Conditions []RuleCondition `json:"conditions"`
	Action     RuleAction      `json:"action" enums:"block,allow,log" example:"block"`
	// The status a block rule answers with: 403 (default), 401, 404 or 429.
	Status int    `json:"status,omitempty" enums:"403,401,404,429" example:"403"`
	Note   string `json:"note,omitempty" maxLength:"128"`
}

// IsEnabled reports whether the rule runs.
func (r CustomRule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// What each field accepts.
var (
	textOperators = []RuleOperator{OpEquals, OpNotEquals, OpContains, OpNotContains, OpStartsWith,
		OpNotStartsWith, OpEndsWith, OpNotEndsWith}
	namedOperators = append(slices.Clone(textOperators), OpExists, OpNotExists)
	fieldOperators = map[RuleField][]RuleOperator{
		FieldPath: textOperators, FieldHost: textOperators, FieldQueryString: textOperators,
		FieldUserAgent: textOperators, FieldHeaderNamed: namedOperators, FieldCookieNamed: namedOperators,
		FieldArgNamed: namedOperators, FieldMethod: {OpEquals, OpNotEquals}, FieldClientIP: {OpIn, OpNotIn},
	}
	ruleMethods   = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}
	ruleNameChars = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,63}$`)
)

func isNamed(f RuleField) bool {
	return f == FieldHeaderNamed || f == FieldCookieNamed || f == FieldArgNamed
}

func isNegated(op RuleOperator) bool {
	return strings.HasPrefix(string(op), "not_")
}

// normalizeCustomRules trims every rule and fills the defaults.
func normalizeCustomRules(list []CustomRule) []CustomRule {
	out := make([]CustomRule, 0, len(list))
	for _, r := range list {
		r.Name = strings.Join(strings.Fields(r.Name), " ")
		r.Note = strings.TrimSpace(r.Note)
		r.Action = RuleAction(strings.ToLower(strings.TrimSpace(string(r.Action))))
		if r.Enabled == nil {
			yes := true
			r.Enabled = &yes
		}
		if r.Action == ActionBlock && r.Status == 0 {
			r.Status = 403
		}
		conds := make([]RuleCondition, 0, len(r.Conditions))
		for _, c := range r.Conditions {
			c.Field = RuleField(strings.ToLower(strings.TrimSpace(string(c.Field))))
			c.Operator = RuleOperator(strings.ToLower(strings.TrimSpace(string(c.Operator))))
			c.Name = strings.TrimSpace(c.Name)
			vals := make([]string, 0, len(c.Values))
			for _, v := range c.Values {
				if v = strings.TrimSpace(v); v != "" {
					if c.Field == FieldMethod {
						v = strings.ToUpper(v)
					}
					vals = append(vals, v)
				}
			}
			c.Values = vals
			conds = append(conds, c)
		}
		r.Conditions = conds
		out = append(out, r)
	}
	return out
}

// validateCustomRules checks normalized rules, writing IPs in their canonical form and
// dropping a value repeated in a condition.
func validateCustomRules(list []CustomRule) error {
	if n := len(list); n > maxCustomRules {
		return fmt.Errorf("custom_rules: %d given, at most %d", n, maxCustomRules)
	}
	names := map[string]int{}
	for i := range list {
		r := &list[i]
		at := fmt.Sprintf("custom_rules[%d]", i)
		if r.Name != "" {
			at += fmt.Sprintf(" (%s)", r.Name)
		}
		switch {
		case r.Name == "":
			return fmt.Errorf("%s: name is required", at)
		case !ruleNameChars.MatchString(r.Name):
			return fmt.Errorf("%s: the name uses 1 to 64 letters, digits, spaces and _ . : / - (starting with a letter or digit)", at)
		}
		if j, ok := names[strings.ToLower(r.Name)]; ok {
			return fmt.Errorf("%s: rule %d has the same name: names must be unique", at, j+1)
		}
		names[strings.ToLower(r.Name)] = i
		if err := checkNote(r.Note); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		switch r.Action {
		case ActionBlock:
			if !slices.Contains(BlockStatuses, r.Status) {
				return fmt.Errorf("%s: status %d is not allowed: use 403, 401, 404 or 429", at, r.Status)
			}
		case ActionAllow, ActionLog:
			if r.Status != 0 {
				return fmt.Errorf("%s: status is only for block rules: leave it out", at)
			}
		default:
			return fmt.Errorf("%s: invalid action %q: use block, allow or log", at, r.Action)
		}
		if len(r.Conditions) == 0 {
			return fmt.Errorf("%s: add at least one condition", at)
		}
		if len(r.Conditions) > maxConditions {
			return fmt.Errorf("%s: %d conditions, at most %d", at, len(r.Conditions), maxConditions)
		}
		for j := range r.Conditions {
			if err := checkCondition(&r.Conditions[j]); err != nil {
				return fmt.Errorf("%s: condition %d: %w", at, j+1, err)
			}
		}
	}
	return nil
}

func checkCondition(c *RuleCondition) error {
	ops, ok := fieldOperators[c.Field]
	if !ok {
		return fmt.Errorf("invalid field %q: use path, host, method, query_string, user_agent, header, cookie, arg or client_ip", c.Field)
	}
	if !slices.Contains(ops, c.Operator) {
		return fmt.Errorf("operator %q does not work with %s", c.Operator, c.Field)
	}
	if isNamed(c.Field) {
		if !fieldNameChars.MatchString(c.Name) {
			return fmt.Errorf("give the %s's name: 1 to 128 letters, digits and _ . - [ ]", c.Field)
		}
	} else if c.Name != "" {
		return fmt.Errorf("name is only for header, cookie and arg: leave it out")
	}
	if c.Operator == OpExists || c.Operator == OpNotExists {
		if len(c.Values) > 0 {
			return fmt.Errorf("%s takes no values", c.Operator)
		}
		return nil
	}
	switch n := len(c.Values); {
	case n == 0:
		return fmt.Errorf("give at least one value")
	case n > maxRuleValues:
		return fmt.Errorf("%d values, at most %d", n, maxRuleValues)
	}
	out := make([]string, 0, len(c.Values))
	for _, v := range c.Values {
		switch c.Field {
		case FieldClientIP:
			ip, err := canonicalIP(v)
			if err != nil {
				return err
			}
			v = ip
		case FieldMethod:
			if !slices.Contains(ruleMethods, v) {
				return fmt.Errorf("unknown method %q", v)
			}
		default:
			if err := checkRuleValue(v); err != nil {
				return err
			}
		}
		if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, v) }) {
			out = append(out, v)
		}
	}
	c.Values = out
	return nil
}

func checkRuleValue(v string) error {
	switch {
	case utf8.RuneCountInString(v) > maxRuleValueLength:
		return fmt.Errorf("value %.20q… is longer than %d characters", v, maxRuleValueLength)
	case strings.ContainsFunc(v, unicode.IsControl):
		return fmt.Errorf("value %q has a line break or control character", v)
	case strings.ContainsAny(v, "\"\\"):
		return fmt.Errorf("value %q: quotes (\") and backslashes are not allowed", v)
	case strings.Contains(v, "%{"):
		return fmt.Errorf("value %q: %%{ is not allowed", v)
	}
	return nil
}

// ruleTarget is the SecLang variable of a field, and the transformations it is compared after.
func ruleTarget(c RuleCondition) (string, string) {
	switch c.Field {
	case FieldPath:
		return "REQUEST_FILENAME", "t:none,t:urlDecodeUni,t:lowercase"
	case FieldHost:
		return "REQUEST_HEADERS:Host", "t:none,t:lowercase"
	case FieldMethod:
		return "REQUEST_METHOD", "t:none"
	case FieldQueryString:
		return "QUERY_STRING", "t:none,t:urlDecodeUni,t:lowercase"
	case FieldUserAgent:
		return "REQUEST_HEADERS:User-Agent", "t:none,t:lowercase"
	case FieldHeaderNamed:
		return "REQUEST_HEADERS:" + c.Name, "t:none,t:lowercase"
	case FieldCookieNamed:
		return "REQUEST_COOKIES:" + c.Name, "t:none,t:lowercase"
	case FieldArgNamed:
		return "ARGS:" + c.Name, "t:none,t:lowercase"
	}
	return "REMOTE_ADDR", "t:none"
}

// conditionRegex is the regex of a text, method or host condition, without its negation.
func conditionRegex(c RuleCondition) string {
	alts := make([]string, len(c.Values))
	for i, v := range c.Values {
		if c.Field != FieldMethod {
			v = strings.ToLower(v)
		}
		alts[i] = regexp.QuoteMeta(v)
	}
	alt := "(?:" + strings.Join(alts, "|") + ")"
	port := ""
	if c.Field == FieldHost {
		port = `(?::\d+)?` // Host may carry a port
	}
	switch strings.TrimPrefix(string(c.Operator), "not_") {
	case "equals":
		return "^" + alt + port + "$"
	case "starts_with":
		return "^" + alt
	case "ends_with":
		return alt + port + "$"
	}
	return alt // contains
}

// operator is the SecLang operator of a condition that is matched on its own (positive, or a
// field every request has).
func operator(c RuleCondition) string {
	neg := ""
	if isNegated(c.Operator) {
		neg = "!"
	}
	if c.Field == FieldClientIP {
		return neg + "@ipMatch " + strings.Join(c.Values, ",")
	}
	return neg + "@rx " + conditionRegex(c)
}

// msgText is a rule's name for a msg:'...' action (the name cannot hold a quote).
func msgText(r CustomRule) string { return strings.ReplaceAll(r.Name, "'", "") }

// CustomRuleDirectives returns the SecLang of the enabled rules, to load after the IP lists
// and exclusions and before the Core Rule Set.
//
// Each rule is one chain: a link per condition, and the action on the first link. A "not"
// condition on a header, cookie or argument must also match when it is missing, which a
// negated operator never does (a missing variable is not tested), so it gets a rule before
// the chain that flags a request where the field matches; the chain then checks the flag is
// not set.
func CustomRuleDirectives(list []CustomRule) string {
	var sb strings.Builder
	for i, r := range list {
		if !r.IsEnabled() {
			continue
		}
		base := idCustomRulesStart + i*idsPerRule
		phase := 1
		for _, c := range r.Conditions {
			if c.Field == FieldArgNamed {
				phase = 2 // body arguments are read in phase 2
			}
		}

		var links []string
		for j, c := range r.Conditions {
			target, t := ruleTarget(c)
			switch {
			case c.Operator == OpExists:
				links = append(links, fmt.Sprintf(`&%s "@gt 0"`, target))
			case c.Operator == OpNotExists:
				links = append(links, fmt.Sprintf(`&%s "@eq 0"`, target))
			case isNegated(c.Operator) && isNamed(c.Field):
				flag := fmt.Sprintf("cr_%d_%d", i, j)
				pos := c
				pos.Operator = RuleOperator(strings.TrimPrefix(string(c.Operator), "not_"))
				fmt.Fprintf(&sb, `SecRule %s "%s" "id:%d,phase:%d,pass,nolog,%s,setvar:%s=1"`+"\n",
					target, operator(pos), base+1+j, phase, t, "tx."+flag)
				links = append(links, fmt.Sprintf(`&TX:%s "@eq 0" "t:none"`, flag))
				continue
			default:
				links = append(links, fmt.Sprintf(`%s "%s" "%s"`, target, operator(c), t))
				continue
			}
			links[len(links)-1] += ` "t:none"`
		}

		// The disruptive action and the log message go on the chain's first link. ctl goes on
		// its last: Coraza runs a link's non-disruptive actions when that link matches, so on
		// the first link it would run even when a later condition fails.
		var action, last string
		switch r.Action {
		case ActionBlock:
			action = fmt.Sprintf("deny,status:%d,log,msg:'Custom rule: %s'", r.Status, msgText(r))
		case ActionAllow:
			action = fmt.Sprintf("pass,log,msg:'Custom rule: %s (allowed, WAF rules skipped)'", msgText(r))
			last = ",ctl:ruleEngine=Off"
		case ActionLog:
			action = fmt.Sprintf("pass,log,msg:'Custom rule: %s (log only)'", msgText(r))
		}
		for k, link := range links {
			// A link is `TARGET "OP" "TRANSFORMS"`; the first carries the id, phase and action.
			cut := strings.LastIndex(link, ` "`)
			head, tr := link[:cut], strings.Trim(link[cut+1:], `"`)
			actions := tr
			if k == 0 {
				actions = fmt.Sprintf("id:%d,phase:%d,%s,%s", base, phase, tr, action)
			}
			if k < len(links)-1 {
				actions += ",chain"
			} else {
				actions += last
			}
			indent := ""
			if k > 0 {
				indent = "    "
			}
			fmt.Fprintf(&sb, "%sSecRule %s \"%s\"\n", indent, head, actions)
		}
	}
	return sb.String()
}
