package wafpolicies

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
)

// ExclusionKind is what an exclusion turns off.
type ExclusionKind string

const (
	ExcludeRuleField ExclusionKind = "rule_field" // one Core Rule Set rule stops checking one field
	ExcludeRule      ExclusionKind = "rule"       // one Core Rule Set rule is skipped
	ExcludeField     ExclusionKind = "field"      // no Core Rule Set rule checks one field
	ExcludeWAF       ExclusionKind = "waf"        // no WAF rule runs on the path (IP lists still do)
)

// FieldType is where an excluded field is.
type FieldType string

const (
	FieldArg    FieldType = "arg"    // query string or form/JSON body argument (ARGS)
	FieldHeader FieldType = "header" // request header (REQUEST_HEADERS)
	FieldCookie FieldType = "cookie" // cookie (REQUEST_COOKIES)
)

var fieldCollections = map[FieldType]string{
	FieldArg:    "ARGS",
	FieldHeader: "REQUEST_HEADERS",
	FieldCookie: "REQUEST_COOKIES",
}

// Limits of the exclusions.
const (
	maxExclusions     = 200
	maxExclusionPath  = 256
	idExclusionsStart = 1000100 // exclusion i gets rule id idExclusionsStart+i
)

// Exclusion turns off part of the WAF to fix a false positive, on one path or everywhere.
//
//	rule_field  rule rule_id does not check field (on path)
//	rule        rule rule_id is skipped (on path)
//	field       no Core Rule Set rule checks field (on path)
//	waf         no WAF rule runs on path: the Core Rule Set and custom rules (path required)
//
// IP lists still apply on an excluded path. The rule and field kinds only act while the Core
// Rule Set is on.
type Exclusion struct {
	Kind ExclusionKind `json:"kind" enums:"rule_field,rule,field,waf" example:"rule_field"`
	// Request path, with * as the only wildcard (/api/* also covers /api). Empty for every path.
	Path string `json:"path,omitempty" maxLength:"256" example:"/blog/post"`
	// A Core Rule Set rule id (rule_field and rule).
	RuleID int `json:"rule_id,omitempty" example:"942100"`
	// Where the field is (rule_field and field). Default arg.
	FieldType FieldType `json:"field_type,omitempty" enums:"arg,header,cookie" example:"arg"`
	// The field's name (rule_field and field): a query or body argument (a JSON body's field
	// "content" is json.content), a header or a cookie. Case does not matter.
	Field string `json:"field,omitempty" maxLength:"128" example:"content"`
	Note  string `json:"note,omitempty" maxLength:"128" example:"users post code snippets"`
}

// NeedsCRS reports whether e only acts on Core Rule Set rules.
func (e Exclusion) NeedsCRS() bool { return e.Kind != ExcludeWAF }

// normalizeExclusions trims every exclusion and fills the default field type.
func normalizeExclusions(list []Exclusion) []Exclusion {
	out := make([]Exclusion, 0, len(list))
	for _, e := range list {
		e.Kind = ExclusionKind(strings.ToLower(strings.TrimSpace(string(e.Kind))))
		e.Path = strings.TrimSpace(e.Path)
		e.FieldType = FieldType(strings.ToLower(strings.TrimSpace(string(e.FieldType))))
		e.Field = strings.TrimSpace(e.Field)
		e.Note = strings.TrimSpace(e.Note)
		if e.Field != "" && e.FieldType == "" {
			e.FieldType = FieldArg
		}
		out = append(out, e)
	}
	return out
}

var (
	exclusionPathChars = regexp.MustCompile(`^[A-Za-z0-9/_\-.~%*:@!$&+,;=()|]+$`)
	fieldNameChars     = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`)
)

// validateExclusions checks normalized exclusions and drops repeats, keeping the first.
func validateExclusions(list *[]Exclusion) error {
	if n := len(*list); n > maxExclusions {
		return fmt.Errorf("exclusions: %d given, at most %d", n, maxExclusions)
	}
	out := make([]Exclusion, 0, len(*list))
	seen := map[Exclusion]bool{}
	for i, e := range *list {
		at := fmt.Sprintf("exclusions[%d]", i)
		if err := checkExclusion(e); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if err := checkNote(e.Note); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		key := e
		key.Note, key.Field, key.Path = "", strings.ToLower(e.Field), strings.ToLower(e.Path)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	*list = out
	return nil
}

func checkExclusion(e Exclusion) error {
	needRule, needField := false, false
	switch e.Kind {
	case ExcludeRuleField:
		needRule, needField = true, true
	case ExcludeRule:
		needRule = true
	case ExcludeField:
		needField = true
	case ExcludeWAF:
		if e.Path == "" {
			return fmt.Errorf("skipping the WAF needs a path (to turn it off everywhere, pause the policy)")
		}
	default:
		return fmt.Errorf("invalid kind %q: use rule_field, rule, field or waf", e.Kind)
	}

	if e.Path != "" {
		if err := checkExclusionPath(e.Path); err != nil {
			return err
		}
		if e.Kind == ExcludeWAF && strings.Trim(e.Path, "/*") == "" {
			return fmt.Errorf("path %q covers every request: to turn the WAF off everywhere, pause the policy", e.Path)
		}
	}

	switch {
	case needRule && e.RuleID == 0:
		return fmt.Errorf("rule_id is required")
	case !needRule && e.RuleID != 0:
		return fmt.Errorf("rule_id is not used by kind %s: leave it out", e.Kind)
	case needRule:
		if _, ok := CRSRule(e.RuleID); !ok {
			return fmt.Errorf("rule %d is not a Core Rule Set detection rule (the rule id is in the WAF log of the blocked request, like 942100)", e.RuleID)
		}
	}

	switch {
	case needField && e.Field == "":
		return fmt.Errorf("field is required")
	case !needField && (e.Field != "" || e.FieldType != ""):
		return fmt.Errorf("field is not used by kind %s: leave it out", e.Kind)
	case needField:
		if _, ok := fieldCollections[e.FieldType]; !ok {
			return fmt.Errorf("invalid field_type %q: use arg, header or cookie", e.FieldType)
		}
		if !fieldNameChars.MatchString(e.Field) {
			return fmt.Errorf("field %q: use 1 to 128 letters, digits and _ . - [ ]", e.Field)
		}
	}
	return nil
}

func checkExclusionPath(p string) error {
	switch {
	case len(p) > maxExclusionPath:
		return fmt.Errorf("path is longer than %d characters", maxExclusionPath)
	case !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "*"):
		return fmt.Errorf("path %q must start with / or *", p)
	case strings.Contains(p, ".*") || strings.ContainsAny(p, `^\?{}`):
		return fmt.Errorf("path %q looks like a regex: * is the only wildcard (e.g. /api/*), and the query string is not part of the path", p)
	case !exclusionPathChars.MatchString(p):
		return fmt.Errorf("path %q has a character that is not allowed (no spaces or quotes)", p)
	}
	return nil
}

// unsafePath matches a path a proxy may clean to another one: a . or .. segment, // or \.
const unsafePath = `(?:^|/)\.\.?(?:/|$)|//|\\`

// pathRegex turns a path pattern into an anchored, lower-case regex: * matches anything, and
// "/x/*" also matches "/x", like route rules. Matching is case-insensitive, like Caddy's.
func pathRegex(p string) string {
	p = strings.ToLower(p)
	tail := ""
	if strings.HasSuffix(p, "/*") {
		p, tail = strings.TrimSuffix(p, "/*"), "(/.*)?"
	}
	parts := strings.Split(p, "*")
	for i, s := range parts {
		parts[i] = regexp.QuoteMeta(s)
	}
	return "^" + strings.Join(parts, ".*") + tail + "$"
}

// ExclusionDirectives returns the SecLang of the exclusions, to load after the IP lists and
// before the Core Rule Set: each one changes what later rules do for the request (ctl). The
// rule and field kinds are left out when the Core Rule Set is off.
func ExclusionDirectives(list []Exclusion, crs bool) string {
	var sb strings.Builder
	for i, e := range list {
		if e.NeedsCRS() && !crs {
			continue
		}
		var ctl string
		switch e.Kind {
		case ExcludeRuleField:
			ctl = fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s:%s", e.RuleID, fieldCollections[e.FieldType], e.Field)
		case ExcludeRule:
			ctl = fmt.Sprintf("ctl:ruleRemoveById=%d", e.RuleID)
		case ExcludeField:
			ctl = fmt.Sprintf("ctl:ruleRemoveTargetByTag=OWASP_CRS;%s:%s", fieldCollections[e.FieldType], e.Field)
		case ExcludeWAF:
			ctl = "ctl:ruleEngine=Off"
		}
		id := idExclusionsStart + i
		if e.Path == "" {
			fmt.Fprintf(&sb, `SecAction "id:%d,phase:1,pass,nolog,%s"`+"\n", id, ctl)
			continue
		}
		// The path is decoded first, and one with a dot segment, // or \ never matches, so
		// /hooks/../admin is not under /hooks/*: the WAF checks it as usual. (Coraza's
		// t:normalizePath is not used: it cleans with the OS's separator.)
		fmt.Fprintf(&sb, `SecRule REQUEST_FILENAME "@rx %s" "id:%d,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:lowercase,chain"`+"\n", pathRegex(e.Path), id)
		fmt.Fprintf(&sb, `    SecRule REQUEST_FILENAME "!@rx %s" "t:none,t:urlDecodeUni,%s"`+"\n", unsafePath, ctl)
	}
	return sb.String()
}

// CRSRuleInfo is a Core Rule Set detection rule, for the console's rule picker.
type CRSRuleInfo struct {
	ID       int    `json:"id" example:"942100"`
	Message  string `json:"message" example:"SQL Injection Attack Detected via libinjection"`
	Category string `json:"category" example:"SQL injection"`
	// The paranoia level that turns the rule on (1 runs by default).
	Level int `json:"level" example:"1"`
}

// detectionFile is a CRS file of detection rules (not setup, blocking evaluation or correlation).
var detectionFile = regexp.MustCompile(`^(REQUEST-9(1[1-9]|[23]\d|4[0-8])|RESPONSE-95[0-8])-([A-Z0-9-]+)\.conf$`)

var crsCategories = map[string]string{
	"METHOD-ENFORCEMENT":                  "Method enforcement",
	"SCANNER-DETECTION":                   "Scanner detection",
	"PROTOCOL-ENFORCEMENT":                "Protocol enforcement",
	"PROTOCOL-ATTACK":                     "Protocol attack",
	"MULTIPART-ATTACK":                    "Multipart attack",
	"APPLICATION-ATTACK-LFI":              "Local file inclusion",
	"APPLICATION-ATTACK-RFI":              "Remote file inclusion",
	"APPLICATION-ATTACK-RCE":              "Remote code execution",
	"APPLICATION-ATTACK-PHP":              "PHP injection",
	"APPLICATION-ATTACK-GENERIC":          "Generic attack",
	"APPLICATION-ATTACK-XSS":              "Cross-site scripting",
	"APPLICATION-ATTACK-SQLI":             "SQL injection",
	"APPLICATION-ATTACK-SESSION-FIXATION": "Session fixation",
	"APPLICATION-ATTACK-JAVA":             "Java attack",
	"DATA-LEAKAGES":                       "Data leakage",
	"DATA-LEAKAGES-SQL":                   "Data leakage (SQL)",
	"DATA-LEAKAGES-JAVA":                  "Data leakage (Java)",
	"DATA-LEAKAGES-PHP":                   "Data leakage (PHP)",
	"DATA-LEAKAGES-IIS":                   "Data leakage (IIS)",
	"DATA-LEAKAGES-RUBY":                  "Data leakage (Ruby)",
	"WEB-SHELLS":                          "Web shell",
}

var (
	crsOnce  sync.Once
	crsRules []CRSRuleInfo
	crsByID  map[int]CRSRuleInfo
)

var (
	ruleIDAction  = regexp.MustCompile(`\bid:(\d+)`)
	ruleMsgAction = regexp.MustCompile(`\bmsg:'([^']*)'`)
	ruleLevelTag  = regexp.MustCompile(`paranoia-level/(\d)`)
)

// loadCRSRules reads the detection rules of the Core Rule Set we ship.
func loadCRSRules() {
	crsByID = map[int]CRSRuleInfo{}
	entries, _ := fs.ReadDir(coreruleset.FS, "@owasp_crs")
	for _, ent := range entries {
		m := detectionFile.FindStringSubmatch(ent.Name())
		if m == nil {
			continue
		}
		category := crsCategories[m[3]]
		if category == "" {
			category = strings.ToLower(strings.ReplaceAll(m[3], "-", " "))
		}
		data, err := fs.ReadFile(coreruleset.FS, "@owasp_crs/"+ent.Name())
		if err != nil {
			continue
		}
		text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\\\n", " ")
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "SecRule") {
				continue
			}
			idm := ruleIDAction.FindStringSubmatch(line)
			if idm == nil {
				continue // a chained rule's later part
			}
			id, _ := strconv.Atoi(idm[1])
			lvl := ruleLevelTag.FindStringSubmatch(line)
			if lvl == nil {
				continue // a paranoia-level skip marker, not a detection rule
			}
			info := CRSRuleInfo{ID: id, Category: category}
			info.Level, _ = strconv.Atoi(lvl[1])
			if mm := ruleMsgAction.FindStringSubmatch(line); mm != nil {
				info.Message = mm[1]
			}
			if _, dup := crsByID[id]; !dup {
				crsByID[id] = info
				crsRules = append(crsRules, info)
			}
		}
	}
	sort.Slice(crsRules, func(i, j int) bool { return crsRules[i].ID < crsRules[j].ID })
}

// CRSRules lists the Core Rule Set's detection rules, by id.
func CRSRules() []CRSRuleInfo {
	crsOnce.Do(loadCRSRules)
	return crsRules
}

// CRSRule returns the Core Rule Set detection rule id.
func CRSRule(id int) (CRSRuleInfo, bool) {
	crsOnce.Do(loadCRSRules)
	r, ok := crsByID[id]
	return r, ok
}
