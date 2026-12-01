package routes

import (
	"encoding/json"
	"strings"
	"testing"
)

func pathCond(vals ...string) Condition { return Condition{Type: ConditionPath, Values: vals} }

func TestValidateConditions(t *testing.T) {
	ok := map[string][]Condition{
		"header only":                   {{Type: ConditionHeader, Name: "X-Env", Values: []string{"beta"}}},
		"query only":                    {{Type: ConditionQuery, Name: "version", Values: []string{"2"}}},
		"comma in a value is one value": {{Type: ConditionHeader, Name: "Accept", Values: []string{"text/html,application/json"}}},
		"two headers": {
			{Type: ConditionHeader, Name: "X-A", Values: []string{"1"}},
			{Type: ConditionHeader, Name: "X-B", Values: []string{"2"}},
		},
		"exactly 10 values": {pathCond("/1", "/2", "/3", "/4", "/5"), {Type: ConditionMethod, Values: []string{"GET", "POST", "PUT", "PATCH", "DELETE"}}},
		"plain paths":       {pathCond("/api/*", "/login", "*.png", "/static/*.css", "/v1.2/x")},
		"literal ( ) $ |":   {pathCond("/wiki/Go_(lang)", "/price$", "/a|b")},
	}
	for name, conds := range ok {
		if err := validateConditions(conds); err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}

	bad := map[string][]Condition{
		"none":                nil,
		"unknown type":        {{Type: "cookie", Values: []string{"x"}}},
		"no values":           {pathCond()},
		"empty value":         {pathCond("/a", "")},
		"path twice":          {pathCond("/a"), pathCond("/b")},
		"header twice":        {{Type: ConditionHeader, Name: "X-A", Values: []string{"1"}}, {Type: ConditionHeader, Name: "X-A", Values: []string{"2"}}},
		"header without name": {{Type: ConditionHeader, Values: []string{"1"}}},
		"path with name":      {{Type: ConditionPath, Name: "x", Values: []string{"/a"}}},
		"11 values":           {pathCond("/1", "/2", "/3", "/4", "/5", "/6"), {Type: ConditionMethod, Values: []string{"GET", "POST", "PUT", "PATCH", "DELETE"}}},
		"unknown method":      {{Type: ConditionMethod, Values: []string{"FETCH"}}},
		"placeholder":         {{Type: ConditionQuery, Name: "q", Values: []string{"{env.X}"}}},
		"line break":          {{Type: ConditionHeader, Name: "X-A", Values: []string{"a\r\nb"}}},
	}
	for _, p := range []string{"^/api", "/api/.*", `/v\d+`, "/x?y=1", "api/*"} {
		bad["path "+p] = []Condition{pathCond(p)}
	}
	for name, conds := range bad {
		if err := validateConditions(conds); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestValidateConditions_DuplicateHeaderIgnoresCase(t *testing.T) {
	conds := []Condition{
		{Type: ConditionHeader, Name: "X-Env", Values: []string{"a"}},
		{Type: ConditionHeader, Name: "X-ENV", Values: []string{"b"}},
	}
	err := validateConditions(conds)
	if err == nil || !strings.Contains(err.Error(), "Duplicate header 'X-ENV' (case-insensitive)") {
		t.Fatalf("expected the duplicate header error, got %v", err)
	}
	// Query parameter names are case-sensitive: v and V are two parameters.
	q := []Condition{{Type: ConditionQuery, Name: "v", Values: []string{"1"}}, {Type: ConditionQuery, Name: "V", Values: []string{"2"}}}
	if err := validateConditions(q); err != nil {
		t.Fatalf("v and V are different query parameters: %v", err)
	}
}

func TestCompiledMatch_CanonicalHeaderNames(t *testing.T) {
	r := Rule{Conditions: []Condition{pathCond("/api/*"), {Type: ConditionHeader, Name: "x-env", Values: []string{"beta"}}}}
	normalizeRule(&r)
	if r.Conditions[1].Name != "x-env" {
		t.Fatalf("the stored name keeps its case, got %q", r.Conditions[1].Name)
	}
	if m := r.CompiledMatch(); m.Headers["X-Env"][0] != "beta" || m.Paths[0] != "/api/*" {
		t.Fatalf("compiled match wrong: %+v", m)
	}
}

func TestRuleShadowWarnings(t *testing.T) {
	rule := func(p int, conds ...Condition) Rule { return Rule{Priority: p, Conditions: conds} }
	get := Condition{Type: ConditionMethod, Values: []string{"GET"}}
	cases := map[string]struct {
		rules []Rule
		want  int
	}{
		"prefix first takes /api":       {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/api"))}, 1},
		"prefix first takes /API/users": {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/API/users"))}, 1},
		"exact first is fine":           {[]Rule{rule(20, pathCond("/api/*")), rule(10, pathCond("/api"))}, 0},
		"earlier has another condition": {[]Rule{rule(10, pathCond("/api/*"), get), rule(20, pathCond("/api"))}, 0},
		"other prefix":                  {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/apix"))}, 0},
		"later wildcard under it":       {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/api/v2/*"))}, 1},
		"later *.png under it":          {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/api/v2/*.png"))}, 1},
		"later /api* reaches /apix":     {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/api*"))}, 0},
		"later suffix pattern":          {[]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("*.png"))}, 0},
		"//* does not take /":           {[]Rule{rule(10, pathCond("//*")), rule(20, pathCond("/"))}, 0},
	}
	for name, c := range cases {
		got := ruleShadowWarnings(c.rules)
		if len(got) != c.want {
			t.Errorf("%s: expected %d warnings, got %v", name, c.want, got)
		}
	}
	got := ruleShadowWarnings([]Rule{rule(10, pathCond("/api/*")), rule(20, pathCond("/api"))})
	if got[0] != "rule 20 never gets path /api: rule 10 comes first and its /api/* also takes /api" {
		t.Fatalf("unexpected text: %q", got[0])
	}
}

func TestParseConditions(t *testing.T) {
	cur, err := parseConditions([]byte(`[{"type":"query","name":"v","values":["2"]}]`))
	if err != nil || len(cur) != 1 || cur[0].Name != "v" {
		t.Fatalf("row: %+v %v", cur, err)
	}
	if !strings.Contains(string(mustJSON(t, Rule{Conditions: cur})), `"conditions":[{"type":"query","name":"v","values":["2"]}]`) {
		t.Fatal("unexpected JSON shape")
	}
	if _, err := parseConditions([]byte(`{"paths":["/a"]}`)); err == nil {
		t.Fatal("the old object shape is no longer read")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
