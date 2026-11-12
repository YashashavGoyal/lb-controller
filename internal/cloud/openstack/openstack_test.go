package openstack

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
)

func TestUsableNetwork(t *testing.T) {
	net := func(project string, shared, external bool, subnets int) networkWithExt {
		var n networkWithExt
		n.ProjectID, n.Shared, n.External = project, shared, external
		for i := 0; i < subnets; i++ {
			n.Subnets = append(n.Subnets, "s")
		}
		return n
	}
	cases := []struct {
		name string
		n    networkWithExt
		ok   bool
	}{
		{"own", net("p1", false, false, 1), true},
		{"shared from another project", net("p2", true, false, 1), true},
		{"another project's private network", net("p2", false, false, 1), false},
		{"external", net("p1", false, true, 1), false},
		{"no subnet", net("p1", false, false, 0), false},
	}
	for _, c := range cases {
		if got := usableNetwork(c.n, "p1") == ""; got != c.ok {
			t.Errorf("%s: usable=%v, want %v", c.name, got, c.ok)
		}
	}
}

func TestTransient(t *testing.T) {
	code := func(n int) error { return gophercloud.ErrUnexpectedResponseCode{Actual: n} }
	for _, c := range []struct {
		err  error
		want bool
	}{
		{code(http.StatusServiceUnavailable), true},
		{code(http.StatusTooManyRequests), true},
		{errors.New("connection reset by peer"), true},
		{code(http.StatusForbidden), false},
		{code(http.StatusNotFound), false},
	} {
		if got := transient(c.err); got != c.want {
			t.Errorf("transient(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
