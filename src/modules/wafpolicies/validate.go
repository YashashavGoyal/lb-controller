package wafpolicies

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// normalize trims input, upper-cases methods and fills defaults.
func normalize(req *Request) {
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	req.Mode = Mode(strings.ToLower(strings.TrimSpace(string(req.Mode))))
	if req.Mode == "" {
		req.Mode = ModeBlock
	}
	if req.ManagedRules == nil {
		mr := DefaultManagedRules()
		req.ManagedRules = &mr
	} else {
		mr := *req.ManagedRules
		if mr.AllowedMethods == nil {
			// Left out: the Core Rule Set's default, like protection below. An explicit [] is still refused.
			mr.AllowedMethods = append([]string(nil), DefaultMethods...)
		}
		methods := make([]string, 0, len(mr.AllowedMethods))
		for _, m := range mr.AllowedMethods {
			methods = append(methods, strings.ToUpper(strings.TrimSpace(m)))
		}
		mr.AllowedMethods = methods
		mr.Protection = Protection(strings.ToLower(strings.TrimSpace(string(mr.Protection))))
		if mr.Protection == "" {
			mr.Protection = ProtectionStandard
		}
		req.ManagedRules = &mr
	}
	if req.IPLists == nil {
		l := DefaultIPLists()
		req.IPLists = &l
	} else {
		l := *req.IPLists
		normalizeIPLists(&l)
		req.IPLists = &l
	}
	req.Exclusions = normalizeExclusions(req.Exclusions)
	req.CustomRules = normalizeCustomRules(req.CustomRules)
	req.CustomDirectives = strings.TrimSpace(strings.ReplaceAll(req.CustomDirectives, "\r\n", "\n"))
}

// validate checks a normalized request, then orders the allowed methods as in Methods.
func validate(req *Request) error {
	switch {
	case req.Name == "":
		return errors.New("name is required")
	case utf8.RuneCountInString(req.Name) > maxNameLength:
		return fmt.Errorf("name is longer than %d characters", maxNameLength)
	case utf8.RuneCountInString(req.Description) > maxDescriptionLength:
		return fmt.Errorf("description is longer than %d characters", maxDescriptionLength)
	}
	switch req.Mode {
	case ModeBlock, ModeDetect, ModeOff:
	default:
		return fmt.Errorf("invalid mode %q: use block, detect or off", req.Mode)
	}

	mr := req.ManagedRules
	if len(mr.AllowedMethods) == 0 {
		return errors.New("managed_rules.allowed_methods: allow at least one method")
	}
	for i, m := range mr.AllowedMethods {
		if !slices.Contains(Methods, m) {
			return fmt.Errorf("managed_rules.allowed_methods: %q is not allowed (use %s)", m, strings.Join(Methods, ", "))
		}
		if slices.Contains(mr.AllowedMethods[:i], m) {
			return fmt.Errorf("managed_rules.allowed_methods: %s is listed twice", m)
		}
	}
	if !slices.Contains(Protections, mr.Protection) {
		return fmt.Errorf("managed_rules.protection: invalid %q: use relaxed, standard, strict or very_strict", mr.Protection)
	}
	slices.SortFunc(mr.AllowedMethods, func(a, b string) int { return slices.Index(Methods, a) - slices.Index(Methods, b) })

	if err := validateIPLists(req.IPLists); err != nil {
		return err
	}
	if err := validateExclusions(&req.Exclusions); err != nil {
		return err
	}
	if err := validateCustomRules(req.CustomRules); err != nil {
		return err
	}
	if err := checkDirectives(req.CustomDirectives); err != nil {
		return err
	}
	return checkReservedIDs(req.CustomDirectives)
}

// blockedDirectives can read or write files on the load balancer VM, fetch rules from the
// network, or override a setting the policy owns. Lowercase; a name ending in "*" is a prefix.
var blockedDirectives = map[string]string{
	"include":            "it reads files on the load balancer",
	"secremoterules":     "it fetches rules from the network",
	"secdatadir":         "it writes files on the load balancer",
	"sectmpdir":          "it writes files on the load balancer",
	"secuploaddir":       "it writes files on the load balancer",
	"secuploadkeepfiles": "it writes files on the load balancer",
	"secgeolookupdb":     "it reads files on the load balancer",
	"secauditengine":     "audit logging is managed by the load balancer",
	"secauditlog*":       "audit logging is managed by the load balancer",
	"secdebuglog*":       "debug logging is managed by the load balancer",
	"secruleengine":      "set the policy's mode instead",
}

// fileOperators read a list from a file on the load balancer.
var fileOperators = regexp.MustCompile(`(?i)@(pmFromFile|ipMatchFromFile|pmf)\b`)

// checkDirectives refuses raw SecLang that could touch the load balancer VM itself. Whether
// the rules are valid SecLang is checked by loading them (Checker).
func checkDirectives(s string) error {
	if len(s) > maxDirectivesBytes {
		return fmt.Errorf("custom_directives is larger than %d KB", maxDirectivesBytes/1024)
	}
	if !utf8.ValidString(s) {
		return errors.New("custom_directives is not valid UTF-8")
	}
	if m := fileOperators.FindString(s); m != "" {
		return fmt.Errorf("custom_directives: operator %s is not allowed: it reads files on the load balancer (list the values in the rule)", m)
	}
	// The directive is the first word of a line; a line ending in \ continues on the next one.
	continued := false
	for i, line := range strings.Split(s, "\n") {
		startsDirective := !continued
		continued = strings.HasSuffix(strings.TrimRight(line, " \t"), "\\")
		if !startsDirective {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		name := strings.ToLower(fields[0])
		for d, why := range blockedDirectives {
			if name == d || (strings.HasSuffix(d, "*") && strings.HasPrefix(name, strings.TrimSuffix(d, "*"))) {
				return fmt.Errorf("custom_directives line %d: %s is not allowed: %s", i+1, fields[0], why)
			}
		}
	}
	return nil
}
