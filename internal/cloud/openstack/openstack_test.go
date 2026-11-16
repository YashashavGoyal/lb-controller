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

// The VM always boots from a new volume deleted with it. From a volume snapshot the size is
// left out (the snapshot's own) unless set; an image needs a size, 20 GB by default.
func TestBootVolume(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    Config
		source string
		uuid   string
		sizeGB int
	}{
		{"snapshot, size unset", Config{VolumeSnapshotID: "snap-1"}, "snapshot", "snap-1", 0},
		{"snapshot, size set", Config{VolumeSnapshotID: "snap-1", VolumeSizeGB: 40}, "snapshot", "snap-1", 40},
		{"image, size unset", Config{ImageID: "img-1"}, "image", "img-1", 20},
		{"image, size set", Config{ImageID: "img-1", VolumeSizeGB: 30}, "image", "img-1", 30},
	} {
		bd := newProvider(tc.cfg).bootVolume()
		if string(bd.SourceType) != tc.source || bd.UUID != tc.uuid || bd.VolumeSize != tc.sizeGB ||
			string(bd.DestinationType) != "volume" || bd.BootIndex != 0 || !bd.DeleteOnTermination {
			t.Errorf("%s: got %+v", tc.name, bd)
		}
	}
}
