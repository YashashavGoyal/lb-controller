package lbs

import (
	"bytes"
	"fmt"
	"regexp"
	"text/template"
	"time"
)

// NodeParams are the settings a new load balancer VM gets through cloud-init.
type NodeParams struct {
	ControllerURL string        // http(s)://host:port the VM reaches the controller on, no path
	Token         string        // DATAPLANE_TOKEN (replaced by a per-VM ticket in roadmap #11)
	PollInterval  time.Duration // how often the pods poll
}

// The same rules lb-node applies on the VM: a value it would reject would leave an ACTIVE
// load balancer with no pods, so the controller refuses to start with it instead.
var (
	validControllerURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	validToken         = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,512}$`)
)

// UserDataFunc returns a WorkerConfig.UserData that writes /etc/lb/lb.env on the VM made from
// the lb-node snapshot and starts lb-node, which deploys the Caddy pods for lbID.
func UserDataFunc(p NodeParams) (func(lbID string) ([]byte, error), error) {
	if !validControllerURL.MatchString(p.ControllerURL) {
		return nil, fmt.Errorf("controller URL for VMs must look like http://<host>:<port> with no path (got %q); set LB_NODE_CONTROLLER_URL", p.ControllerURL)
	}
	if !validToken.MatchString(p.Token) {
		return nil, fmt.Errorf("DATAPLANE_TOKEN must be 16-512 characters of A-Z a-z 0-9 . _ ~ + / = - (lb-node rejects anything else), e.g. openssl rand -hex 32")
	}
	return func(lbID string) ([]byte, error) {
		var buf bytes.Buffer
		err := userDataTmpl.Execute(&buf, map[string]string{
			"ControllerURL": p.ControllerURL,
			"Token":         p.Token,
			"LBID":          lbID,
			"Poll":          p.PollInterval.String(),
		})
		return buf.Bytes(), err
	}, nil
}

// The snapshot must carry an lb-node that sends X-LB-ID (deploy/lb-node/lb-node.sh). An older
// one would make the pods fetch the "default" load balancer's config, so the script stops
// with an error instead of starting them.
var userDataTmpl = template.Must(template.New("userdata").Parse(`#!/bin/bash
# Written by lb-controller for load balancer {{.LBID}}. Output: /var/log/lb-node-userdata.log
set -euo pipefail
exec > >(tee -a /var/log/lb-node-userdata.log) 2>&1
chmod 600 /var/log/lb-node-userdata.log
echo "[lb-node-userdata] $(date -Is) starting for {{.LBID}}"

install -d -m 0755 -o root -g root /etc/lb
(
  umask 077
  cat > /etc/lb/lb.env <<'EOF'
CONTROLLER_URL={{.ControllerURL}}
DATAPLANE_TOKEN={{.Token}}
LB_ID={{.LBID}}
DATAPLANE_POLL_INTERVAL={{.Poll}}
EOF
)
chown root:root /etc/lb/lb.env
chmod 600 /etc/lb/lb.env

if ! grep -q 'X-LB-ID' /usr/sbin/lb-node; then
  echo "[lb-node-userdata] ERROR: /usr/sbin/lb-node does not send X-LB-ID; rebuild the snapshot with the current lb-node.sh" >&2
  exit 1
fi

systemctl start lb-pod-routes.service
if systemctl restart lb-node.service; then
  echo "[lb-node-userdata] lb-node configured"
else
  echo "[lb-node-userdata] lb-node configure failed: see journalctl -u lb-node"
fi
/usr/sbin/lb-node status || true
echo "[lb-node-userdata] $(date -Is) done"
`))
