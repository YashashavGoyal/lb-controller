// Package openstack is the gophercloud cloud.Provider. Every call runs with a Keystone token
// scoped to the tenant's project, so the VM and everything around it is created in, and
// billed to, that project. Credentials come from clouds.yaml (OS_CLOUD).
package openstack

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	osconfig "github.com/gophercloud/gophercloud/v2/openstack/config"
	"github.com/gophercloud/gophercloud/v2/openstack/config/clouds"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/external"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"

	"github.com/lb/control-plane/internal/cloud"
)

// Config is what the provider builds VMs from.
type Config struct {
	Regions map[string]string // platform region_id -> OpenStack region name; empty: clouds.yaml's region
	// The lb-node boot disk. The VM always boots from a new volume, deleted with the VM, so
	// flavors with no local disk (disk=0) work. Exactly one of ImageID and VolumeSnapshotID.
	ImageID          string // Glance image; usable by every tenant if public or shared
	VolumeSnapshotID string // Cinder volume snapshot; usable only in its own project
	VolumeSizeGB     int    // boot volume size; 0: the snapshot's size, or defaultImageVolumeGB for an image

	Flavor            string // name or ID
	AvailabilityZone  string
	ExternalNetworkID string // empty: the only external network
	KeyName           string
	PollInterval      time.Duration // how often to check a server's status (default 5s)
	ClientIdleTTL     time.Duration // drop a project's cached client unused this long (default 1h)
}

// loginTimeout bounds one Keystone login. It runs on its own context, not the caller's.
const loginTimeout = time.Minute

// Provider creates load balancer VMs with gophercloud.
type Provider struct {
	cfg Config

	mu      sync.Mutex            // guards the maps only; never held during a network call
	clients map[string]*clientSet // key: region name + "/" + project ID
	flavor  map[string]string     // region name -> flavor ID
	extNet  map[string]string     // region name -> external network ID
	logins  singleflight.Group    // one Keystone login per key at a time

	// newClients logs in for a project; tests replace it.
	newClients func(ctx context.Context, projectID, region string) (*clientSet, error)
	now        func() time.Time
}

var _ cloud.Provider = (*Provider)(nil)

type clientSet struct {
	compute  *gophercloud.ServiceClient
	network  *gophercloud.ServiceClient
	region   string
	lastUsed time.Time // guarded by Provider.mu
}

// New checks that clouds.yaml can be read. It does not authenticate yet.
func New(cfg Config) (*Provider, error) {
	if _, _, _, err := clouds.Parse(); err != nil {
		return nil, fmt.Errorf("could not read clouds.yaml (set OS_CLOUD, and OS_CLIENT_CONFIG_FILE if it is not in ./ or ~/.config/openstack): %w", err)
	}
	p := newProvider(cfg)
	p.newClients = p.login
	return p, nil
}

func newProvider(cfg Config) *Provider {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.ClientIdleTTL <= 0 {
		cfg.ClientIdleTTL = time.Hour
	}
	return &Provider{
		cfg: cfg, clients: map[string]*clientSet{}, flavor: map[string]string{}, extNet: map[string]string{},
		now: time.Now,
	}
}

func (p *Provider) Name() string          { return "openstack" }
func (p *Provider) RequiresNetwork() bool { return true }

func (p *Provider) CheckRegion(regionID string) error {
	if len(p.cfg.Regions) == 0 {
		return nil
	}
	if _, ok := p.cfg.Regions[regionID]; !ok {
		return cloud.ErrInvalidRegion
	}
	return nil
}

// clientsFor returns compute and network clients acting in projectID with a token scoped to
// it. One provider client per (region, project) is cached; gophercloud renews its token.
// Logins run outside p.mu, so a slow Keystone for one project does not hold up the others.
func (p *Provider) clientsFor(ctx context.Context, projectID, regionID string) (*clientSet, error) {
	if err := p.CheckRegion(regionID); err != nil {
		return nil, err
	}
	region := p.cfg.Regions[regionID]
	key := region + "/" + projectID

	if c := p.cachedClients(key); c != nil {
		return c, nil
	}
	v, err, _ := p.logins.Do(key, func() (any, error) {
		if c := p.cachedClients(key); c != nil {
			return c, nil
		}
		// Every caller waiting on this login shares its result, so it must not end when the
		// first caller's request does (a closed browser tab would fail a worker's create).
		loginCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loginTimeout)
		defer cancel()
		c, err := p.newClients(loginCtx, projectID, region)
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		c.lastUsed = p.now()
		p.evictIdleLocked()
		p.clients[key] = c
		p.mu.Unlock()
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*clientSet), nil
}

// cachedClients returns the cached clients of key, or nil if there are none or they sat idle
// longer than ClientIdleTTL (their project may be gone or access revoked; log in again).
func (p *Provider) cachedClients(key string) *clientSet {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.clients[key]
	if c == nil {
		return nil
	}
	now := p.now()
	if now.Sub(c.lastUsed) > p.cfg.ClientIdleTTL {
		delete(p.clients, key)
		return nil
	}
	c.lastUsed = now
	return c
}

// evictIdleLocked drops every client idle longer than ClientIdleTTL, so the cache holds only
// projects in use. Runs on each new login; p.mu must be held.
func (p *Provider) evictIdleLocked() {
	now := p.now()
	for key, c := range p.clients {
		if now.Sub(c.lastUsed) > p.cfg.ClientIdleTTL {
			delete(p.clients, key)
		}
	}
}

// login authenticates to Keystone with a token scoped to projectID.
func (p *Provider) login(ctx context.Context, projectID, region string) (*clientSet, error) {
	opts := []clouds.ParseOption{clouds.WithProjectID(projectID)}
	if region != "" {
		opts = append(opts, clouds.WithRegion(region))
	}
	ao, eo, tlsCfg, err := clouds.Parse(opts...)
	if err != nil {
		return nil, fmt.Errorf("could not read clouds.yaml: %w", err)
	}
	// Scope the token to the tenant's project, whatever project clouds.yaml names.
	ao.Scope = &gophercloud.AuthScope{ProjectID: projectID}
	ao.TenantID, ao.TenantName = projectID, ""
	ao.AllowReauth = true
	if ao.Password == "" && ao.TokenID == "" && ao.ApplicationCredentialSecret == "" {
		ao.Password = os.Getenv("OS_PASSWORD")
	}

	pc, err := osconfig.NewProviderClient(ctx, ao, osconfig.WithTLSConfig(tlsCfg))
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusUnauthorized) {
			return nil, &cloud.UserError{Msg: "the controller's OpenStack account has no access to project " + projectID}
		}
		return nil, fmt.Errorf("could not authenticate to OpenStack for project %s: %w", projectID, err)
	}
	compute, err := openstack.NewComputeV2(pc, eo)
	if err != nil {
		return nil, fmt.Errorf("no compute endpoint: %w", err)
	}
	network, err := openstack.NewNetworkV2(pc, eo)
	if err != nil {
		return nil, fmt.Errorf("no network endpoint: %w", err)
	}
	return &clientSet{compute: compute, network: network, region: eo.Region}, nil
}

// --- Networks ---

type networkWithExt struct {
	networks.Network
	external.NetworkExternalExt
}

func (p *Provider) Networks(ctx context.Context, projectID, regionID string) ([]cloud.Network, error) {
	c, err := p.clientsFor(ctx, projectID, regionID)
	if err != nil {
		return nil, err
	}
	// Filtered by Neutron itself: with an admin account an unfiltered list would hold every
	// project's networks.
	shared := true
	var candidates []networkWithExt
	for _, opts := range []networks.ListOpts{{ProjectID: projectID}, {Shared: &shared}} {
		page, err := networks.List(c.network, opts).AllPages(ctx)
		if err != nil {
			return nil, err
		}
		var list []networkWithExt
		if err := networks.ExtractNetworksInto(page, &list); err != nil {
			return nil, err
		}
		candidates = append(candidates, list...)
	}

	seen := map[string]bool{}
	var usable []networkWithExt
	for _, n := range candidates {
		if seen[n.ID] || usableNetwork(n, projectID) != "" {
			continue
		}
		seen[n.ID] = true
		routed, err := p.routedToPublic(ctx, c, projectID, n)
		if err != nil {
			return nil, err
		}
		if routed {
			usable = append(usable, n)
		}
	}

	cidrs, err := p.subnetCIDRs(ctx, c, projectID, usable)
	if err != nil {
		return nil, err
	}
	out := []cloud.Network{}
	for _, n := range usable {
		net := cloud.Network{ID: n.ID, Name: n.Name, Shared: n.Shared, Subnets: []string{}}
		for _, id := range n.Subnets {
			if cidr, ok := cidrs[id]; ok {
				net.Subnets = append(net.Subnets, cidr)
			}
		}
		out = append(out, net)
	}
	return out, nil
}

// usableNetwork returns why n cannot carry a load balancer of projectID, or "" if it can.
func usableNetwork(n networkWithExt, projectID string) string {
	switch {
	case n.External:
		return "is an external network; choose a private network of the project"
	case n.ProjectID != projectID && !n.Shared:
		return "is not in this project and not shared with it"
	case len(n.Subnets) == 0:
		return "has no subnet, so the load balancer would get no address"
	}
	return ""
}

// subnetCIDRs maps subnet ID to CIDR for the subnets of nets: the project's own subnets in one
// call, then one call per network whose subnets belong to another project (shared networks).
func (p *Provider) subnetCIDRs(ctx context.Context, c *clientSet, projectID string, nets []networkWithExt) (map[string]string, error) {
	cidrs := map[string]string{}
	add := func(opts subnets.ListOpts) error {
		page, err := subnets.List(c.network, opts).AllPages(ctx)
		if err != nil {
			return err
		}
		list, err := subnets.ExtractSubnets(page)
		for _, sn := range list {
			cidrs[sn.ID] = sn.CIDR
		}
		return err
	}
	if err := add(subnets.ListOpts{ProjectID: projectID}); err != nil {
		return nil, err
	}
	for _, n := range nets {
		for _, id := range n.Subnets {
			if _, ok := cidrs[id]; !ok {
				if err := add(subnets.ListOpts{NetworkID: n.ID}); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	return cidrs, nil
}

// CheckNetwork rejects a network the project may not attach a load balancer to. It does not
// trust the caller to have picked from Networks: with an admin account Neutron would accept
// another project's network.
func (p *Provider) CheckNetwork(ctx context.Context, projectID, regionID, networkID string) error {
	c, err := p.clientsFor(ctx, projectID, regionID)
	if err != nil {
		return err
	}
	return p.checkNetwork(ctx, c, projectID, networkID)
}

func (p *Provider) checkNetwork(ctx context.Context, c *clientSet, projectID, networkID string) error {
	var n networkWithExt
	if err := networks.Get(ctx, c.network, networkID).ExtractInto(&n); err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return &cloud.UserError{Msg: "network " + networkID + " not found in the project"}
		}
		return err
	}
	if why := usableNetwork(n, projectID); why != "" {
		return &cloud.UserError{Msg: "network " + networkID + " " + why}
	}
	routed, err := p.routedToPublic(ctx, c, projectID, n)
	if err != nil {
		return err
	}
	if !routed {
		return &cloud.UserError{Msg: "network " + networkID + " has no router to the public network, so the load balancer " +
			"could not get a public IP: add a router with its gateway on the public network and an interface on this network"}
	}
	return nil
}

// Device owners of a router's port on a network (plain, DVR and HA routers).
var routerInterfaceOwners = map[string]bool{
	"network:router_interface":               true,
	"network:router_interface_distributed":   true,
	"network:ha_router_replicated_interface": true,
}

// routedToPublic reports whether a router connects network n to the public network, which a
// floating IP needs. Only the project's own networks are checked: on a shared network the
// router belongs to its owner and the tenant cannot see it, so it gets the benefit of the doubt,
// as does a router the tenant cannot read.
func (p *Provider) routedToPublic(ctx context.Context, c *clientSet, projectID string, n networkWithExt) (bool, error) {
	if n.ProjectID != projectID {
		return true, nil
	}
	page, err := ports.List(c.network, ports.ListOpts{NetworkID: n.ID}).AllPages(ctx)
	if err != nil {
		return false, err
	}
	list, err := ports.ExtractPorts(page)
	if err != nil {
		return false, err
	}
	for _, port := range list {
		if !routerInterfaceOwners[port.DeviceOwner] {
			continue
		}
		r, err := routers.Get(ctx, c.network, port.DeviceID).Extract()
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) || gophercloud.ResponseCodeIs(err, http.StatusForbidden) {
			return true, nil // not ours to see; assume it is set up
		}
		if err != nil {
			return false, err
		}
		gw := r.GatewayInfo.NetworkID
		if gw != "" && (p.cfg.ExternalNetworkID == "" || gw == p.cfg.ExternalNetworkID) {
			return true, nil
		}
	}
	return false, nil
}

// --- Create ---

func (p *Provider) Create(ctx context.Context, spec cloud.LBSpec, res cloud.Resources, save cloud.SaveFunc) (cloud.Resources, error) {
	c, err := p.clientsFor(ctx, spec.ProjectID, spec.RegionID)
	if err != nil {
		return res, err
	}
	name := spec.LBID
	log := logrus.WithFields(logrus.Fields{"lb_id": spec.LBID, "project_id": spec.ProjectID})

	// 1. Security group: HTTP, HTTPS and HTTP/3 from anywhere.
	if res.SecurityGroupID == "" {
		if res.SecurityGroupID, err = p.ensureSecGroup(ctx, c, name); err != nil {
			return res, fmt.Errorf("security group: %w", err)
		}
		if err := save(ctx, res); err != nil {
			return res, err
		}
		log.WithField("security_group_id", res.SecurityGroupID).Info("Security group ready")
	}

	// 2. Port on the tenant's network.
	if res.PortID == "" {
		port, err := p.ensurePort(ctx, c, spec.ProjectID, name, spec.NetworkID, res.SecurityGroupID)
		if err != nil {
			return res, fmt.Errorf("port: %w", err)
		}
		res.PortID = port.ID
		if len(port.FixedIPs) > 0 {
			res.PrivateIP = port.FixedIPs[0].IPAddress
		}
		if err := save(ctx, res); err != nil {
			return res, err
		}
		log.WithFields(logrus.Fields{"port_id": res.PortID, "private_ip": res.PrivateIP}).Info("Port ready")
	}

	// 3. Server from the lb-node snapshot.
	if res.ServerID == "" {
		if res.ServerID, err = p.ensureServer(ctx, c, name, res.PortID, spec.UserData); err != nil {
			return res, fmt.Errorf("server: %w", err)
		}
		if err := save(ctx, res); err != nil {
			return res, err
		}
		log.WithField("server_id", res.ServerID).Info("Server created; waiting for ACTIVE")
	}
	// Saving on every poll also asks whether the load balancer is still wanted: a delete that
	// comes in while the VM boots stops the create here, before it takes a floating IP.
	if err := p.waitActive(ctx, c, res.ServerID, func() error { return save(ctx, res) }); err != nil {
		return res, err
	}

	// 4. Floating IP on the port.
	if res.FloatingIPID == "" {
		fip, err := p.ensureFloatingIP(ctx, c, name, res.PortID)
		if err != nil {
			return res, fmt.Errorf("floating IP: %w", err)
		}
		res.FloatingIPID, res.FloatingIP = fip.ID, fip.FloatingIP
		if err := save(ctx, res); err != nil {
			return res, err
		}
		log.WithField("floating_ip", res.FloatingIP).Info("Floating IP ready")
	}
	return res, nil
}

func (p *Provider) ensureSecGroup(ctx context.Context, c *clientSet, name string) (string, error) {
	id, err := p.findSecGroup(ctx, c, name)
	if err != nil {
		return "", err
	}
	if id == "" {
		g, err := groups.Create(ctx, c.network, groups.CreateOpts{
			Name:        name,
			Description: "Load balancer " + name + " (managed by lb-controller)",
		}).Extract()
		if err != nil {
			return "", userFacing(err)
		}
		id = g.ID
	}
	type rule struct {
		proto rules.RuleProtocol
		port  int
	}
	want := []rule{{rules.ProtocolTCP, 80}, {rules.ProtocolTCP, 443}, {rules.ProtocolUDP, 443}}
	if p.cfg.KeyName != "" {
		want = append(want, rule{rules.ProtocolTCP, 22})
	}
	for _, eth := range []rules.RuleEtherType{rules.EtherType4, rules.EtherType6} {
		for _, r := range want {
			_, err := rules.Create(ctx, c.network, rules.CreateOpts{
				Direction: rules.DirIngress, EtherType: eth, SecGroupID: id,
				Protocol: r.proto, PortRangeMin: r.port, PortRangeMax: r.port,
			}).Extract()
			if err != nil && !gophercloud.ResponseCodeIs(err, http.StatusConflict) { // 409: rule exists
				return id, userFacing(err)
			}
		}
	}
	return id, nil
}

func (p *Provider) findSecGroup(ctx context.Context, c *clientSet, name string) (string, error) {
	page, err := groups.List(c.network, groups.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return "", err
	}
	list, err := groups.ExtractGroups(page)
	if err != nil || len(list) == 0 {
		return "", err
	}
	return list[0].ID, nil
}

func (p *Provider) ensurePort(ctx context.Context, c *clientSet, projectID, name, networkID, secGroupID string) (*ports.Port, error) {
	if port, err := p.findPort(ctx, c, name); err != nil || port != nil {
		return port, err
	}
	if err := p.checkNetwork(ctx, c, projectID, networkID); err != nil {
		return nil, err
	}
	port, err := ports.Create(ctx, c.network, ports.CreateOpts{
		NetworkID:      networkID,
		Name:           name,
		Description:    "Load balancer " + name + " (managed by lb-controller)",
		SecurityGroups: &[]string{secGroupID},
	}).Extract()
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil, &cloud.UserError{Msg: "network " + networkID + " not found in the project"}
		}
		return nil, userFacing(err)
	}
	return port, nil
}

func (p *Provider) findPort(ctx context.Context, c *clientSet, name string) (*ports.Port, error) {
	page, err := ports.List(c.network, ports.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return nil, err
	}
	list, err := ports.ExtractPorts(page)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

func (p *Provider) ensureServer(ctx context.Context, c *clientSet, name, portID string, userData []byte) (string, error) {
	if id, err := p.findServer(ctx, c, name); err != nil || id != "" {
		return id, err
	}
	flavorID, err := p.flavorID(ctx, c)
	if err != nil {
		return "", err
	}
	opts := servers.CreateOpts{
		Name:             name,
		BlockDevice:      []servers.BlockDevice{p.bootVolume()},
		FlavorRef:        flavorID,
		Networks:         []servers.Network{{Port: portID}},
		UserData:         userData,
		AvailabilityZone: p.cfg.AvailabilityZone,
		Metadata:         map[string]string{"lb_id": name, "managed_by": "lb-controller"},
	}
	var create servers.CreateOptsBuilder = opts
	if p.cfg.KeyName != "" {
		create = keyPairOpts{opts, p.cfg.KeyName}
	}
	s, err := servers.Create(ctx, c.compute, create, nil).Extract()
	if err != nil {
		return "", userFacing(err)
	}
	return s.ID, nil
}

// defaultImageVolumeGB is the boot volume size for an image when LB_VOLUME_SIZE is not set:
// Nova needs a size to make a volume from an image.
const defaultImageVolumeGB = 20

// bootVolume is the VM's root disk: a new volume made from the lb-node image or volume
// snapshot, deleted with the VM. From a snapshot, no size means the snapshot's own size, so a
// bigger snapshot never gets a volume too small for it.
func (p *Provider) bootVolume() servers.BlockDevice {
	bd := servers.BlockDevice{
		SourceType:          servers.SourceSnapshot,
		UUID:                p.cfg.VolumeSnapshotID,
		DestinationType:     servers.DestinationVolume,
		BootIndex:           0,
		VolumeSize:          p.cfg.VolumeSizeGB, // 0 is left out of the request
		DeleteOnTermination: true,
	}
	if p.cfg.VolumeSnapshotID == "" {
		bd.SourceType, bd.UUID = servers.SourceImage, p.cfg.ImageID
		if bd.VolumeSize == 0 {
			bd.VolumeSize = defaultImageVolumeGB
		}
	}
	return bd
}

// keyPairOpts adds key_name, which servers.CreateOpts leaves to the keypairs extension.
type keyPairOpts struct {
	servers.CreateOptsBuilder
	keyName string
}

func (o keyPairOpts) ToServerCreateMap() (map[string]any, error) {
	m, err := o.CreateOptsBuilder.ToServerCreateMap()
	if err != nil {
		return nil, err
	}
	m["server"].(map[string]any)["key_name"] = o.keyName
	return m, nil
}

func (p *Provider) findServer(ctx context.Context, c *clientSet, name string) (string, error) {
	page, err := servers.List(c.compute, servers.ListOpts{Name: "^" + name + "$"}).AllPages(ctx)
	if err != nil {
		return "", err
	}
	list, err := servers.ExtractServers(page)
	if err != nil || len(list) == 0 {
		return "", err
	}
	return list[0].ID, nil
}

func (p *Provider) flavorID(ctx context.Context, c *clientSet) (string, error) {
	p.mu.Lock()
	id, ok := p.flavor[c.region]
	p.mu.Unlock()
	if ok {
		return id, nil
	}
	page, err := flavors.ListDetail(c.compute, flavors.ListOpts{AccessType: flavors.AllAccess}).AllPages(ctx)
	if err != nil {
		return "", err
	}
	list, err := flavors.ExtractFlavors(page)
	if err != nil {
		return "", err
	}
	for _, f := range list {
		if f.ID == p.cfg.Flavor || f.Name == p.cfg.Flavor {
			p.mu.Lock()
			p.flavor[c.region] = f.ID
			p.mu.Unlock()
			return f.ID, nil
		}
	}
	return "", fmt.Errorf("flavor %q not found (LB_FLAVOR)", p.cfg.Flavor)
}

// waitActive polls the server until it is ACTIVE; ERROR fails with Nova's fault message.
// Temporary errors (5xx, connection failures) are retried until ctx ends: one bad poll must
// not destroy a VM that is booting fine. stillWanted runs before every poll; its error (the
// load balancer is being deleted, or the lease is lost) stops the wait.
func (p *Provider) waitActive(ctx context.Context, c *clientSet, id string, stillWanted func() error) error {
	for {
		if err := stillWanted(); err != nil {
			return err
		}
		s, err := servers.Get(ctx, c.compute, id).Extract()
		switch {
		case err != nil && ctx.Err() == nil && transient(err):
			logrus.WithField("server_id", id).WithError(err).Warn("Could not read server status; retrying")
		case gophercloud.ResponseCodeIs(err, http.StatusNotFound):
			return &cloud.UserError{Msg: "the VM was deleted while it was starting"}
		case err != nil:
			return fmt.Errorf("server %s: %w", id, err)
		case s.Status == "ACTIVE":
			return nil
		case s.Status == "ERROR":
			msg := "the VM failed to start"
			if s.Fault.Message != "" {
				msg += ": " + s.Fault.Message
			}
			return &cloud.UserError{Msg: msg}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.cfg.PollInterval):
		}
	}
}

func (p *Provider) ensureFloatingIP(ctx context.Context, c *clientSet, name, portID string) (*floatingips.FloatingIP, error) {
	if fip, err := p.findFloatingIP(ctx, c, portID); err != nil || fip != nil {
		return fip, err
	}
	netID, err := p.externalNetwork(ctx, c)
	if err != nil {
		return nil, err
	}
	fip, err := floatingips.Create(ctx, c.network, floatingips.CreateOpts{
		FloatingNetworkID: netID,
		PortID:            portID,
		Description:       "Load balancer " + name + " (managed by lb-controller)",
	}).Extract()
	if err != nil {
		return nil, userFacing(err)
	}
	return fip, nil
}

func (p *Provider) findFloatingIP(ctx context.Context, c *clientSet, portID string) (*floatingips.FloatingIP, error) {
	page, err := floatingips.List(c.network, floatingips.ListOpts{PortID: portID}).AllPages(ctx)
	if err != nil {
		return nil, err
	}
	list, err := floatingips.ExtractFloatingIPs(page)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// externalNetwork returns LB_EXTERNAL_NETWORK_ID, or the region's only external network.
func (p *Provider) externalNetwork(ctx context.Context, c *clientSet) (string, error) {
	if p.cfg.ExternalNetworkID != "" {
		return p.cfg.ExternalNetworkID, nil
	}
	p.mu.Lock()
	id, ok := p.extNet[c.region]
	p.mu.Unlock()
	if ok {
		return id, nil
	}
	isExternal := true
	page, err := networks.List(c.network, external.ListOptsExt{ListOptsBuilder: networks.ListOpts{}, External: &isExternal}).AllPages(ctx)
	if err != nil {
		return "", err
	}
	list, err := networks.ExtractNetworks(page)
	if err != nil {
		return "", err
	}
	if len(list) != 1 {
		return "", fmt.Errorf("found %d external networks; set LB_EXTERNAL_NETWORK_ID to the one for floating IPs", len(list))
	}
	p.mu.Lock()
	p.extNet[c.region] = list[0].ID
	p.mu.Unlock()
	return list[0].ID, nil
}

// --- Delete ---

// Delete removes the floating IP, server, port and security group, in that order. Objects not
// recorded in res (a crash before they were saved) are found by name.
func (p *Provider) Delete(ctx context.Context, spec cloud.LBSpec, res cloud.Resources) error {
	c, err := p.clientsFor(ctx, spec.ProjectID, spec.RegionID)
	if err != nil {
		return err
	}
	name := spec.LBID

	if res.PortID == "" {
		port, err := p.findPort(ctx, c, name)
		if err != nil {
			return err
		}
		if port != nil {
			res.PortID = port.ID
		}
	}

	// Floating IP.
	if res.FloatingIPID == "" && res.PortID != "" {
		fip, err := p.findFloatingIP(ctx, c, res.PortID)
		if err != nil {
			return err
		}
		if fip != nil {
			res.FloatingIPID = fip.ID
		}
	}
	if res.FloatingIPID != "" {
		if err := ignoreNotFound(floatingips.Delete(ctx, c.network, res.FloatingIPID).ExtractErr()); err != nil {
			return fmt.Errorf("delete floating IP: %w", err)
		}
	}

	// Server, then wait until it is gone so the port is free.
	if res.ServerID == "" {
		if res.ServerID, err = p.findServer(ctx, c, name); err != nil {
			return err
		}
	}
	if res.ServerID != "" {
		if err := ignoreNotFound(servers.Delete(ctx, c.compute, res.ServerID).ExtractErr()); err != nil {
			return fmt.Errorf("delete server: %w", err)
		}
		if err := p.waitGone(ctx, c, res.ServerID); err != nil {
			return err
		}
	}

	// Port.
	if res.PortID != "" {
		if err := ignoreNotFound(ports.Delete(ctx, c.network, res.PortID).ExtractErr()); err != nil {
			return fmt.Errorf("delete port: %w", err)
		}
	}

	// Security group. Neutron may still see it in use for a moment after the port is gone.
	if res.SecurityGroupID == "" {
		if res.SecurityGroupID, err = p.findSecGroup(ctx, c, name); err != nil {
			return err
		}
	}
	if res.SecurityGroupID != "" {
		for attempt := 0; ; attempt++ {
			err := ignoreNotFound(groups.Delete(ctx, c.network, res.SecurityGroupID).ExtractErr())
			if err == nil {
				break
			}
			if !gophercloud.ResponseCodeIs(err, http.StatusConflict) || attempt >= 5 {
				return fmt.Errorf("delete security group: %w", err)
			}
			if err := sleep(ctx, 2*time.Second); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Provider) waitGone(ctx context.Context, c *clientSet, id string) error {
	deadline := time.Now().Add(5 * time.Minute)
	for {
		_, err := servers.Get(ctx, c.compute, id).Extract()
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("server %s: %w", id, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("server %s still exists 5 minutes after delete", id)
		}
		if err := sleep(ctx, p.cfg.PollInterval); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// transient reports whether err may go away on retry: a 5xx or 429 from OpenStack, or no
// HTTP response at all (connection refused, timeout).
func transient(err error) bool {
	var code gophercloud.ErrUnexpectedResponseCode
	if !errors.As(err, &code) {
		return true
	}
	return code.Actual >= 500 || code.Actual == http.StatusTooManyRequests
}

func ignoreNotFound(err error) error {
	if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// userFacing turns errors the tenant can fix (quota, bad request, forbidden) into a
// cloud.UserError with OpenStack's own message.
func userFacing(err error) error {
	var code gophercloud.ErrUnexpectedResponseCode
	if !errors.As(err, &code) {
		return err
	}
	switch code.Actual {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusRequestEntityTooLarge:
		return &cloud.UserError{Msg: "OpenStack refused the request (" + http.StatusText(code.Actual) + "): " + trim(string(code.Body))}
	}
	return err
}

func trim(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
