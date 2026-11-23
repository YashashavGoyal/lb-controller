#!/usr/bin/env bash
# =============================================================================
# lb-node.sh: set up a Host360 LB VM (data plane only)
#
#   Rocky Linux 10 + K3s + 2 Caddy + Coraza WAF pods.
#   The pods pull their config from an lb-controller running somewhere else
#   (another VM) and keep their last good config on disk.
#
# Commands (run as root):
#   install            Build the Caddy + Coraza image, install K3s, install this
#                      script as /usr/sbin/lb-node (root only) and two boot services.
#                      If CONTROLLER_URL and DATAPLANE_TOKEN are set, also writes
#                      /etc/lb/lb.env and starts the pods (one-shot setup).
#   configure          Read /etc/lb/lb.env and (re)deploy the pods. Runs on every
#                      boot through lb-node.service, so a VM made from a snapshot
#                      configures itself.
#   pod-routes         Keep traffic to pods and services on this VM (see below).
#                      Runs on every boot through lb-pod-routes.service, before K3s.
#                      Also repairs pods stuck polling another URL (see below).
#   reset-config       Drop every pod's saved config and restart the pods one at a
#                      time, so they fetch a fresh config from CONTROLLER_URL. For a
#                      stuck or broken config. Refuses while the controller is down
#                      (the saved config is what keeps serving). Stops at the first pod
#                      that does not come back Ready, so the others keep serving.
#                      --force skips both checks and resets every pod.
#   prepare-snapshot   Wipe this VM's K3s state, saved Caddy config, lb.env and
#                      shell history so the snapshot boots as a fresh LB.
#   status             Show pods, the URL each one polls, and recent config fetches.
#
# One VM, quick start:
#   sudo CONTROLLER_URL=http://10.0.0.5:8080 DATAPLANE_TOKEN=<token> ./lb-node.sh install
#
# Golden image / snapshot:
#   sudo ./lb-node.sh install
#   sudo lb-node prepare-snapshot      # then power off and take the snapshot
#   New VMs get /etc/lb/lb.env from cloud-init (example at the bottom of this file).
#
# The controller must use the same token, and its CONTROLLER_URL must be this same
#   ${CONTROLLER_URL} (it adds /api/v1/dataplane/config itself)
# because every config it serves tells the pods where to fetch the next one.
#
# Stuck pods: each pod saves the last config it loaded and resumes from it after a
# restart, so it keeps serving while the controller is down. If a controller ever
# serves a config with a wrong URL, the pods keep polling that URL, even across
# restarts. configure finds such pods (it asks Caddy which URL it polls) and resets
# them; status shows them; reset-config resets every pod.
#
# Why pod-routes: some cloud images add "from <public-ip> lookup <table>" routing
# rules whose table only has a default route to the internet gateway. Replies from
# the K3s API server (on the VM's own IP) to pods then leave the VM and are lost,
# so pods time out on 10.43.0.1:443. pod-routes adds higher-priority rules that keep
# traffic to the pod and service networks on this VM.
# =============================================================================

# -E: the ERR trap in main also fires inside functions, so a crash reports its line.
set -Eeuo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log_info()    { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_success() { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $1"; }
die()         { echo -e "${RED}[ERROR]${NC} $1" >&2; exit 1; }   # prints and stops the script

# ── Settings ──────────────────────────────────────────────────────────────────
# Must match the versions built into lb-controller (go.mod), so the controller's
# validation accepts and rejects exactly what the pods do.
CADDY_VERSION="v2.11.7"
CORAZA_CADDY_VERSION="v2.6.2"
# Base images pinned by digest, so every LB VM builds from the same Go toolchain and
# Alpine packages. To update: docker buildx imagetools inspect caddy:<version>-builder
CADDY_BUILDER_IMAGE="docker.io/library/caddy:2.11.7-builder@sha256:c4cd20eaa0b69112fd5d4f721ffc9671687e1d5d0b155c8620cf7546dbef94c0"
CADDY_BASE_IMAGE="docker.io/library/caddy:2.11.7-alpine@sha256:e70b164da81ef698b3ad19af799ea6086ce6d9e48ed4079eb9fe26f6fbf14ee5"
# The tag changes whenever a build input changes (both versions + a hash of the base
# images), so K3s imports the new image and the StatefulSet rolls it out. A fixed tag
# would keep the old binary running.
IMAGE_VERSION="${CADDY_VERSION#v}-coraza${CORAZA_CADDY_VERSION#v}-$(printf '%s\n%s' "$CADDY_BUILDER_IMAGE" "$CADDY_BASE_IMAGE" | sha256sum | cut -c1-8)"
CADDY_IMAGE="localhost/caddy-coraza:${IMAGE_VERSION}"
CADDY_REPLICAS=2
POD_READY_TIMEOUT=180   # seconds a restarted pod gets to fetch its config and become Ready
K3S_READY_TIMEOUT=300   # seconds to wait for K3s; a first boot from a snapshot can be slow
PRESTOP_DRAIN_SECONDS=5 # a stopping pod keeps serving this long, until traffic stops reaching it
# Bounds one config fetch. Fixed, not the poll interval: with DATAPLANE_POLL_INTERVAL=500ms
# a slightly slow fetch would always time out. Same as lb-controller's ConfigFetchTimeout.
CONFIG_FETCH_TIMEOUT="10s"
# Pinned so every LB VM runs the same K3s. Override with K3S_VERSION=... if needed.
K3S_DEFAULT_VERSION="v1.37.2+k3s1"
K3S_VERSION="${K3S_VERSION:-$K3S_DEFAULT_VERSION}"
# sha256 of that version's install.sh. On a version bump, update both:
#   curl -sfL https://raw.githubusercontent.com/k3s-io/k3s/<version>/install.sh | sha256sum
K3S_INSTALLER_SHA256="ed01f89fd977bf20ac1516bbebf8370bf3ddbaa55dac8aba610956a4c78cc00b"

POD_CIDR="10.42.0.0/16"       # K3s default cluster-cidr
SERVICE_CIDR="10.43.0.0/16"   # K3s default service-cidr

BUILD_DIR="/opt/caddy-build"
IMAGE_TAR="${BUILD_DIR}/caddy-coraza-${IMAGE_VERSION}.tar"
DEPLOY_DIR="/opt/caddy-deploy"
LB_DIR="/etc/lb"
LB_ENV="${LB_DIR}/lb.env"
LB_ENV_EXAMPLE="${LB_DIR}/lb.env.example"
K3S_CONFIG="/etc/rancher/k3s/k3s.yaml"
K3S_SETTINGS="/etc/rancher/k3s/config.yaml"
SELF_BIN="/usr/sbin/lb-node"   # in sudo's secure_path; root only (0750). Runs at boot.
SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}")"   # this script, wherever it was run from

# kubectl against this VM's K3s. A function, not a string, so arguments pass through intact.
kctl() { /usr/local/bin/k3s kubectl --kubeconfig="$K3S_CONFIG" "$@"; }

# Values read from lb.env (or the environment on install).
CONTROLLER_URL="${CONTROLLER_URL:-}"
DATAPLANE_TOKEN="${DATAPLANE_TOKEN:-}"
LB_ID="${LB_ID:-}"
DATAPLANE_POLL_INTERVAL="${DATAPLANE_POLL_INTERVAL:-5s}"

require_root() { [[ "$EUID" -eq 0 ]] || die "Run as root: sudo $0 ${1:-}"; }

# ── Settings: read and validate ───────────────────────────────────────────────
# lb.env is parsed as plain KEY=VALUE lines, never sourced, so nothing in it runs as root.
load_env() {
  [[ -f "$LB_ENV" ]] || die "${LB_ENV} not found. Create it (see the cloud-init example in this script) or run install with CONTROLLER_URL and DATAPLANE_TOKEN."
  [[ "$(stat -c '%u' "$LB_ENV")" == "0" ]] || die "${LB_ENV} must be owned by root."
  chmod 600 "$LB_ENV"
  local line key val n=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^([A-Z_]+)=(.*)$ ]] || die "${LB_ENV} line ${n} is not KEY=VALUE."
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then val="${BASH_REMATCH[1]}"; fi
    case "$key" in
      CONTROLLER_URL|DATAPLANE_TOKEN|LB_ID|DATAPLANE_POLL_INTERVAL) printf -v "$key" '%s' "$val" ;;
      *) log_warn "Ignoring unknown setting ${key} in ${LB_ENV}." ;;
    esac
  done < "$LB_ENV"
}

default_lb_id() {
  local h; h="$(hostname -s | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-' | sed 's/^-*//; s/-*$//')"
  echo "lb-${h:-node}" | cut -c1-63 | sed 's/-*$//'
}

# Every value ends up inside YAML and JSON, so only safe characters are allowed.
validate_settings() {
  CONTROLLER_URL="${CONTROLLER_URL%/}"
  [[ -n "$LB_ID" ]] || LB_ID="$(default_lb_id)"
  [[ "$CONTROLLER_URL" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] \
    || die "CONTROLLER_URL must look like http://<host>:<port> with no path (got '${CONTROLLER_URL}')."
  [[ "$DATAPLANE_TOKEN" =~ ^[A-Za-z0-9._~+/=-]{16,512}$ ]] \
    || die "DATAPLANE_TOKEN must be 16-512 characters of A-Z a-z 0-9 . _ ~ + / = - (e.g. openssl rand -hex 32)."
  [[ "$LB_ID" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
    || die "LB_ID must be lowercase letters, digits and dashes, at most 63 characters (got '${LB_ID}')."
  [[ "$DATAPLANE_POLL_INTERVAL" =~ ^[1-9][0-9]{0,3}(ms|s|m)$ ]] \
    || die "DATAPLANE_POLL_INTERVAL must look like 5s, 500ms or 1m (got '${DATAPLANE_POLL_INTERVAL}')."
  if [[ "$CONTROLLER_URL" == http://* ]]; then
    log_warn "CONTROLLER_URL uses plain HTTP: the token and TLS keys in the config travel unencrypted. Use HTTPS in production."
  fi
}

# =============================================================================
# install
# =============================================================================
prepare_system() {
  log_info "Updating packages and loading kernel modules..."
  dnf update -y -q
  dnf install -y -q podman curl openssl iproute
  modprobe br_netfilter
  modprobe overlay
  printf 'br_netfilter\noverlay\n' > /etc/modules-load.d/k3s.conf
  cat > /etc/sysctl.d/99-kubernetes.conf <<'EOF'
net.ipv4.ip_forward                 = 1
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
EOF
  sysctl --system -q
  log_success "System prepared."

  log_info "Configuring the firewall..."
  systemctl enable --now firewalld -q
  firewall-cmd --permanent --add-port=80/tcp  > /dev/null
  firewall-cmd --permanent --add-port=443/tcp > /dev/null
  # The Caddy admin API (2019) stays on localhost inside each pod, and the K3s API
  # (6443) is only for pods on this VM: never open either to the network.
  firewall-cmd --permanent --remove-port=2019/tcp > /dev/null 2>&1 || true
  firewall-cmd --permanent --remove-port=6443/tcp > /dev/null 2>&1 || true
  for cidr in "$POD_CIDR" "$SERVICE_CIDR"; do
    firewall-cmd --permanent --zone=trusted --query-source="$cidr" > /dev/null 2>&1 \
      || firewall-cmd --permanent --zone=trusted --add-source="$cidr" > /dev/null
  done
  local api_rule="rule family=\"ipv4\" source address=\"${POD_CIDR}\" port port=\"6443\" protocol=\"tcp\" accept"
  firewall-cmd --permanent --query-rich-rule="$api_rule" > /dev/null 2>&1 \
    || firewall-cmd --permanent --add-rich-rule="$api_rule" > /dev/null
  firewall-cmd --reload > /dev/null
  log_success "Firewall: 80/tcp and 443/tcp open; 6443 only from pods; 2019 closed."
}

build_caddy_image() {
  log_info "Building Caddy ${CADDY_VERSION} + coraza-caddy ${CORAZA_CADDY_VERSION} (2-5 minutes)..."
  mkdir -p "$BUILD_DIR"
  chmod 755 "$BUILD_DIR"
  cat > "${BUILD_DIR}/Dockerfile" <<DOCKERFILE
FROM ${CADDY_BUILDER_IMAGE} AS builder
RUN xcaddy build ${CADDY_VERSION} --with github.com/corazawaf/coraza-caddy/v2@${CORAZA_CADDY_VERSION}

FROM ${CADDY_BASE_IMAGE}
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
EXPOSE 80 443 9180
# --resume starts from the last config this pod loaded, so it serves traffic even
# while the controller is down. bootstrap.json is only used on the very first start.
CMD ["caddy", "run", "--resume", "--config", "/etc/caddy/bootstrap.json"]
DOCKERFILE
  podman build -q -t "$CADDY_IMAGE" "$BUILD_DIR" > /dev/null
  # Output is read whole before it is searched: 'cmd | grep -q' can fail under pipefail when
  # grep stops reading early (SIGPIPE), which would read as "not found".
  local modules; modules="$(podman run --rm "$CADDY_IMAGE" caddy list-modules)"
  [[ "$modules" == *"http.handlers.waf"* ]] \
    || die "The Coraza WAF module is missing from the built Caddy binary."
  rm -f "$IMAGE_TAR"
  podman save -o "$IMAGE_TAR" "$CADDY_IMAGE"
  chmod 644 "$IMAGE_TAR"
  log_success "Image built and saved to ${IMAGE_TAR} (WAF module present)."
}

write_k3s_settings() {
  mkdir -p "$(dirname "$K3S_SETTINGS")"
  cat > "$K3S_SETTINGS" <<EOF
# Written by lb-node. Only Caddy owns 80/443 on an LB VM.
write-kubeconfig-mode: "0600"
cluster-cidr: "${POD_CIDR}"
service-cidr: "${SERVICE_CIDR}"
disable:
  - traefik
EOF
  chmod 600 "$K3S_SETTINGS"
}

install_k3s() {
  write_k3s_settings
  if command -v k3s &> /dev/null && systemctl is-active --quiet k3s; then
    log_info "K3s already installed; restarting it to apply ${K3S_SETTINGS}..."
    systemctl restart k3s
  else
    log_info "Installing K3s ${K3S_VERSION}..."
    # The installer from the K3s release tag, not get.k3s.io: that one is always the latest
    # installer, so two VMs installed weeks apart would run different install scripts.
    local installer; installer="$(mktemp)"
    curl -sfL "https://raw.githubusercontent.com/k3s-io/k3s/${K3S_VERSION/+/%2B}/install.sh" -o "$installer" \
      || die "Could not download the K3s ${K3S_VERSION} installer from GitHub."
    if [[ "$K3S_VERSION" == "$K3S_DEFAULT_VERSION" ]]; then
      [[ "$(sha256sum < "$installer" | cut -d' ' -f1)" == "$K3S_INSTALLER_SHA256" ]] \
        || die "The K3s ${K3S_VERSION} installer does not match its pinned checksum."
    else
      log_warn "K3S_VERSION=${K3S_VERSION} is not the pinned version: its installer is not checksum-verified."
    fi
    INSTALL_K3S_VERSION="$K3S_VERSION" sh "$installer"
    rm -f "$installer"
  fi
  ln -sf /usr/local/bin/k3s /usr/bin/k3s
  ln -sf /usr/local/bin/kubectl /usr/bin/kubectl
  wait_for_k3s
  # The kubeconfig is cluster-admin, so only root and the admin who ran sudo get a copy.
  chmod 600 "$K3S_CONFIG"
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    local home; home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    local group; group="$(id -gn "$SUDO_USER")"   # the user's real group: it need not share the user's name
    install -d -m 0700 -o "$SUDO_USER" -g "$group" "${home}/.kube"
    install -m 0600 -o "$SUDO_USER" -g "$group" "$K3S_CONFIG" "${home}/.kube/config"
    log_success "kubectl set up for ${SUDO_USER} (~/.kube/config)."
  fi
  log_success "K3s installed (Traefik disabled)."
}

install_boot_services() {
  # Run as 'lb-node install', this script already is SELF_BIN: copying it onto itself fails.
  if [[ "$SELF_PATH" != "$(readlink -f "$SELF_BIN")" ]]; then
    install -m 0750 -o root -g root "$SELF_PATH" "$SELF_BIN"
  fi
  install -d -m 0755 -o root -g root "$LB_DIR"   # lb.env inside stays 0600
  write_env_example

  cat > /etc/systemd/system/lb-pod-routes.service <<EOF
[Unit]
Description=Keep traffic to K3s pods and services on this VM
After=network-online.target
Wants=network-online.target
Before=k3s.service

[Service]
Type=oneshot
ExecStart=${SELF_BIN} pod-routes
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/lb-node.service <<EOF
[Unit]
Description=Configure Host360 LB pods from ${LB_ENV}
After=k3s.service cloud-init.service network-online.target lb-pod-routes.service
Wants=k3s.service network-online.target
ConditionPathExists=${LB_ENV}
# Retry a failed configure (slow K3s on first boot, controller briefly down), at most
# 10 times an hour, so a VM never stays idle after boot because of one bad moment.
StartLimitIntervalSec=1h
StartLimitBurst=10

[Service]
Type=oneshot
ExecStart=${SELF_BIN} configure
RemainAfterExit=yes
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/lb-pod-routes.service /etc/systemd/system/lb-node.service
  systemctl daemon-reload
  systemctl enable -q lb-pod-routes.service lb-node.service
  cmd_pod_routes
  log_success "Boot services installed: lb-pod-routes.service, lb-node.service."
}

write_env_example() {
  cat > "$LB_ENV_EXAMPLE" <<'EOF'
# =============================================================================
# Host360 LB node settings: example
#
# This file has no secrets. Copy it to lb.env, fill in real values, and lock it down:
#   1. sudo cp /etc/lb/lb.env.example /etc/lb/lb.env
#   2. sudo vi /etc/lb/lb.env               (replace every <...> below)
#   3. sudo chmod 600 /etc/lb/lb.env         (it holds the token; lb-node enforces this)
#   4. sudo lb-node configure                (or reboot: lb-node.service runs it at boot)
#   5. sudo lb-node status                   (both pods Ready, pod routes 2/2)
#
# On VMs made from the snapshot, cloud-init writes /etc/lb/lb.env instead of steps 1-3.
# Format: KEY=VALUE, one per line. Lines starting with # are ignored. Nothing here is
# run as a command. Values left as <...> are rejected, so no pods start with them.
# =============================================================================

# Where the lb-controller API is: http(s)://<host>:<port>, no path, no trailing slash.
# The pods fetch ${CONTROLLER_URL}/api/v1/dataplane/config, and the controller's own
# CONTROLLER_URL must be exactly this ${CONTROLLER_URL}.
#   Example: CONTROLLER_URL=http://10.0.0.5:8080
CONTROLLER_URL=<http://controller-ip:port>

# Shared secret the pods send to the controller. Must be the same value as the
# controller's DATAPLANE_TOKEN. 16-512 characters from A-Z a-z 0-9 . _ ~ + / = -
#   Generate one: openssl rand -hex 32
DATAPLANE_TOKEN=<token>

# Name of this load balancer: lowercase letters, digits and dashes, at most 63.
# Optional: defaults to lb-<hostname>.
#   Example: LB_ID=lb-tenant-a
LB_ID=<lb-id>

# How often each pod asks the controller for a new config: e.g. 5s, 500ms, 1m.
# Optional: defaults to 5s.
DATAPLANE_POLL_INTERVAL=5s
EOF
  chown root:root "$LB_ENV_EXAMPLE"
  chmod 644 "$LB_ENV_EXAMPLE"
}

write_env_from_vars() {
  [[ -n "$CONTROLLER_URL" && -n "$DATAPLANE_TOKEN" ]] || return 1
  validate_settings
  install -d -m 0755 -o root -g root "$LB_DIR"
  (
    umask 077
    cat > "$LB_ENV" <<EOF
CONTROLLER_URL=${CONTROLLER_URL}
DATAPLANE_TOKEN=${DATAPLANE_TOKEN}
LB_ID=${LB_ID}
DATAPLANE_POLL_INTERVAL=${DATAPLANE_POLL_INTERVAL}
EOF
  )
  log_success "Wrote ${LB_ENV} (root only)."
}

cmd_install() {
  require_root install
  # Check the settings before the long build, not after it. Only one of the two set is
  # a typo, not "no controller yet": stop instead of silently starting no pods.
  if [[ -n "$CONTROLLER_URL" && -n "$DATAPLANE_TOKEN" ]]; then
    validate_settings
  elif [[ -n "$CONTROLLER_URL" || -n "$DATAPLANE_TOKEN" ]]; then
    die "Set both CONTROLLER_URL and DATAPLANE_TOKEN to configure during install, or neither to only install."
  fi
  log_info "======= Installing LB node ======="
  prepare_system
  build_caddy_image
  install_boot_services   # pod-routes must be in place before K3s starts
  install_k3s
  if write_env_from_vars; then
    cmd_configure
  else
    echo ""
    log_success "Install complete. No controller set yet, so no pods were started."
    echo "  Next, either:"
    echo "    sudo CONTROLLER_URL=http://<controller-ip>:8080 DATAPLANE_TOKEN=<token> ./lb-node.sh install"
    echo "  or fill in ${LB_ENV} (see ${LB_ENV_EXAMPLE}) and run:  sudo lb-node configure"
    echo "  or, for a golden image:      sudo lb-node prepare-snapshot   # then power off and snapshot"
  fi
}

# =============================================================================
# pod-routes
# =============================================================================
cmd_pod_routes() {
  require_root pod-routes
  local cidr prio=900 rules
  rules="$(ip rule show)"   # read whole, then search (see build_caddy_image)
  for cidr in "$POD_CIDR" "$SERVICE_CIDR"; do
    if [[ "$rules" == *"to ${cidr} lookup main"* ]]; then
      :
    else
      ip rule add to "$cidr" lookup main priority "$prio"
    fi
    prio=$((prio + 1))
  done
  log_success "Routing: traffic to ${POD_CIDR} and ${SERVICE_CIDR} stays on this VM."
}

# =============================================================================
# configure
# =============================================================================
wait_for_k3s() {
  local timeout="$K3S_READY_TIMEOUT" end
  log_info "Waiting for K3s to be Ready (up to ${timeout}s)..."
  end=$((SECONDS + timeout))
  until [[ "$(kctl get nodes 2>/dev/null || true)" == *" Ready"* ]]; do
    (( SECONDS < end )) || die "K3s did not become Ready. Check: journalctl -u k3s"
    sleep 3
  done
  log_success "K3s is Ready."
}

ensure_image_in_k3s() {
  local images; images="$(/usr/local/bin/k3s ctr images list -q 2>/dev/null || true)"
  if grep -qxF "$CADDY_IMAGE" <<< "$images"; then   # exact line, read whole first
    return
  fi
  [[ -f "$IMAGE_TAR" ]] || die "Caddy image not found in K3s and ${IMAGE_TAR} is missing. Run: ./lb-node.sh install"
  log_info "Importing the Caddy image into K3s..."
  /usr/local/bin/k3s ctr images import "$IMAGE_TAR" > /dev/null
  log_success "Caddy image imported."
}

# Prints the pod manifests. Every value has passed validate_settings.
render_manifests() {
  local config_url="$1" poll="$2" lb_id="$3"
  local token_sha; token_sha="$(printf '%s' "$DATAPLANE_TOKEN" | sha256sum | cut -c1-16)"
  cat <<YAML
# Bootstrap config: used only on a pod's very first start. It tells Caddy where to
# fetch its real config; every fetched config carries the same fetch settings.
apiVersion: v1
kind: ConfigMap
metadata:
  name: caddy-bootstrap
  namespace: default
data:
  bootstrap.json: |
    {
      "admin": {
        "listen": "localhost:2019",
        "config": {
          "load": {
            "module": "http",
            "url": "${config_url}",
            "header": {
              "Authorization": ["Bearer {env.DATAPLANE_TOKEN}"],
              "X-Pod-Name": ["{env.POD_NAME}"],
              "X-LB-ID": ["${LB_ID}"],
              "X-Config-Revision": ["0"]
            },
            "timeout": "${CONFIG_FETCH_TIMEOUT}"
          },
          "load_delay": "${poll}"
        }
      }
    }
---
# ${CADDY_REPLICAS} Caddy + Coraza WAF pods. Each keeps its last good config on its own volume.
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: caddy-waf
  namespace: default
  labels: { app: caddy-waf, lb-id: "${lb_id}" }
spec:
  serviceName: caddy-waf-headless
  replicas: ${CADDY_REPLICAS}
  podManagementPolicy: Parallel
  updateStrategy: { type: RollingUpdate }
  selector:
    matchLabels: { app: caddy-waf }
  template:
    metadata:
      labels: { app: caddy-waf, lb-id: "${lb_id}" }
      annotations:
        lb.host360.ai/config-url: "${config_url}"
        # A new token changes this, so the pods restart and read it (env is read at start).
        lb.host360.ai/token-sha: "${token_sha}"
    spec:
      terminationGracePeriodSeconds: 30
      automountServiceAccountToken: false   # Caddy never talks to the K3s API
      containers:
        - name: caddy
          image: ${CADDY_IMAGE}
          imagePullPolicy: Never
          # On stop, keep serving ${PRESTOP_DRAIN_SECONDS}s before Caddy shuts down: the load balancer takes a
          # moment to stop sending this pod traffic, and requests in that window would fail.
          lifecycle:
            preStop:
              exec: { command: ["sleep", "${PRESTOP_DRAIN_SECONDS}"] }
          ports:
            - { containerPort: 80, name: http }
            - { containerPort: 443, name: https }
            - { containerPort: 9180, name: health }
          env:
            - name: POD_NAME
              valueFrom: { fieldRef: { fieldPath: metadata.name } }
            - name: DATAPLANE_TOKEN
              valueFrom: { secretKeyRef: { name: lb-dataplane, key: DATAPLANE_TOKEN } }
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
              add: ["NET_BIND_SERVICE"]   # bind 80/443
          resources:
            requests: { cpu: 250m, memory: 256Mi }
            limits: { cpu: "2", memory: 2Gi }
          volumeMounts:
            - { name: bootstrap, mountPath: /etc/caddy, readOnly: true }
            - { name: caddy-state, mountPath: /config, subPath: config }
            - { name: caddy-state, mountPath: /data, subPath: data }
          # Ready only once a real config (with the :9180 health server) is loaded.
          readinessProbe:
            httpGet: { path: /healthz, port: 9180 }
            periodSeconds: 5
          livenessProbe:
            # 127.0.0.1, not localhost: busybox wget tries ::1 first, and Caddy binds admin on IPv4.
            exec: { command: ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:2019/config/"] }
            initialDelaySeconds: 10
            periodSeconds: 15
      volumes:
        - name: bootstrap
          configMap: { name: caddy-bootstrap }
  volumeClaimTemplates:
    - metadata: { name: caddy-state }
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: local-path
        resources: { requests: { storage: 1Gi } }
---
apiVersion: v1
kind: Service
metadata: { name: caddy-waf-headless, namespace: default }
spec:
  clusterIP: None
  selector: { app: caddy-waf }
  ports: [ { name: http, port: 80 } ]
---
# Public traffic: K3s ServiceLB binds 80/443 on the VM and spreads it over the pods.
# externalTrafficPolicy: Local keeps the real client IP for the WAF and logs.
apiVersion: v1
kind: Service
metadata: { name: caddy-waf, namespace: default }
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  selector: { app: caddy-waf }
  ports:
    - { name: http, port: 80, targetPort: 80 }
    - { name: https, port: 443, targetPort: 443 }
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: { name: caddy-waf, namespace: default }
spec:
  minAvailable: 1
  selector:
    matchLabels: { app: caddy-waf }
YAML
}

# ── Saved config: find and reset pods polling the wrong URL ───────────────────
pod_names() {
  kctl get pods -l app=caddy-waf -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true
}

# The URL a running pod polls for its next config, read from Caddy itself; empty if
# the pod cannot be asked (not running yet).
pod_poll_url() {
  kctl exec "$1" -c caddy -- wget -q -T 5 -O - http://127.0.0.1:2019/config/admin/config/load/url 2>/dev/null \
    | tr -d '"[:space:]' || true
}

# HTTP status of the controller's /healthz, or 000 if it cannot be reached. Uses /healthz,
# not the config endpoint: every config fetch is recorded as a pod in the controller.
controller_http_code() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${CONTROLLER_URL}/healthz" || true
}

controller_up() { [[ "$(controller_http_code)" == "200" ]]; }

# Waits until pod $1 exists again and is Ready (it is Ready only once it has loaded a
# config from the controller). Returns 1 after $2 seconds (default POD_READY_TIMEOUT).
wait_pod_ready() {
  local pod="$1" timeout="${2:-$POD_READY_TIMEOUT}"
  kctl wait --for=create "pod/${pod}" --timeout="${timeout}s" > /dev/null 2>&1 || return 1
  kctl wait --for=condition=Ready "pod/${pod}" --timeout="${timeout}s" > /dev/null 2>&1
}

# Deletes pod $1's saved config and restarts it, then waits until that pod is Ready again
# with a freshly fetched config. Returns 1 if it is not Ready in time.
reset_pod() {
  local pod="$1"
  kctl exec "$pod" -c caddy -- rm -f /config/caddy/autosave.json > /dev/null 2>&1 \
    || log_warn "${pod}: could not delete its saved config; restarting it anyway."
  kctl delete pod "$pod" --wait=true > /dev/null
  if wait_pod_ready "$pod"; then
    log_success "${pod}: restarted from bootstrap and fetched its config."
  else
    log_warn "${pod}: not Ready after ${POD_READY_TIMEOUT}s. Check 'kubectl logs ${pod}' and the controller."
    return 1
  fi
}

# True if pod $1 is Ready right now.
pod_ready() {
  [[ "$(kctl get pod "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" == "True" ]]
}

# Number of caddy-waf pods that are Ready right now.
ready_pod_count() {
  local pod n=0
  for pod in $(pod_names); do
    if pod_ready "$pod"; then n=$((n + 1)); fi
  done
  echo "$n"
}

# Resets pods one at a time and stops at the first one that does not come back Ready:
# that usually means the controller serves a bad config, and resetting the next pod
# would take down the last one still serving. Returns 1 if a pod failed.
# Pods that are not Ready go first (they serve nothing), and a Ready pod is never reset
# while it is the last Ready one: a retry after a failed reset (lb-node.service restarts
# configure) would otherwise reset the pod that is still serving.
# With --force as $1, resets every pod in the given order and only reports the failures.
reset_pods() {
  local force=""
  [[ "${1:-}" == "--force" ]] && { force=1; shift; }
  local pods=() failed=() i pod
  if [[ -n "$force" ]]; then
    pods=("$@")
  else
    for pod in "$@"; do if ! pod_ready "$pod"; then pods+=("$pod"); fi; done   # not Ready first
    for pod in "$@"; do if pod_ready "$pod"; then pods+=("$pod"); fi; done
  fi
  for ((i = 0; i < ${#pods[@]}; i++)); do
    if [[ -z "$force" ]] && pod_ready "${pods[i]}" && [[ "$(ready_pod_count)" -le 1 ]]; then
      log_warn "${pods[i]} is the last Ready pod: not resetting it, so the LB keeps serving."
      log_warn "Fix the controller (logs, token, config), then run 'lb-node reset-config' (or --force)."
      return 1
    fi
    reset_pod "${pods[i]}" && continue
    failed+=("${pods[i]}")
    if [[ -z "$force" ]]; then
      local rest=("${pods[@]:i+1}")
      if [[ ${#rest[@]} -gt 0 ]]; then
        log_warn "Stopped resetting: ${rest[*]} left untouched on their saved config, so they keep serving."
      fi
      log_warn "Fix the controller (logs, token, config), then run 'lb-node reset-config'."
      return 1
    fi
  done
  [[ ${#failed[@]} -eq 0 ]] || { log_warn "Not Ready after reset: ${failed[*]}."; return 1; }
}

# Resets every pod that polls another URL than config_url. Skipped while the controller
# is down: the stuck pods still serve their last config, and a reset would stop that.
# Returns 1 if a reset pod did not come back Ready (see reset_pods).
repair_stale_pods() {
  local config_url="$1" pod url stale=()
  for pod in $(pod_names); do
    url="$(pod_poll_url "$pod")"
    if [[ -n "$url" && "$url" != "$config_url" ]]; then
      log_warn "${pod} polls ${url}, not ${config_url}."
      stale+=("$pod")
    fi
  done
  [[ ${#stale[@]} -gt 0 ]] || return 0
  if ! controller_up; then
    log_warn "Controller is down: leaving ${stale[*]} on their saved config. Run 'lb-node reset-config' once it is up."
    return 0
  fi
  reset_pods "${stale[@]}"
}

cmd_reset_config() {
  require_root reset-config
  load_env
  validate_settings
  local force="${1:-}" pods ok=1
  [[ -z "$force" || "$force" == "--force" ]] || die "Usage: lb-node reset-config [--force]"
  if ! controller_up; then
    [[ "$force" == "--force" ]] \
      || die "Controller not reachable at ${CONTROLLER_URL}. The pods' saved config is what keeps them serving; reset once it is up (or use --force)."
    log_warn "Controller not reachable: pods will not be Ready until it is."
  fi
  log_info "======= Resetting the saved config of every pod ======="
  read -r -a pods <<< "$(pod_names)"
  [[ ${#pods[@]} -gt 0 ]] || die "No caddy-waf pods found. Run: lb-node configure"
  reset_pods ${force:+--force} "${pods[@]}" || ok=""
  cmd_status
  [[ -n "$ok" ]] || die "Reset did not finish: some pods are not Ready (see above)."
}

cmd_configure() {
  require_root configure
  load_env
  validate_settings
  local config_url="${CONTROLLER_URL}/api/v1/dataplane/config"

  log_info "======= Configuring LB node ${LB_ID} ======="
  cmd_pod_routes
  wait_for_k3s
  ensure_image_in_k3s

  # Check the controller before deploying, so a wrong URL shows up now.
  local code
  code="$(controller_http_code)"
  case "$code" in
    200) log_success "Controller reachable at ${CONTROLLER_URL}." ;;
    000) log_warn "Controller not reachable at ${CONTROLLER_URL}. Pods will keep retrying; check the URL and firewall." ;;
    *)   log_warn "Controller answered HTTP ${code} on /healthz." ;;
  esac

  # The token goes in through stdin, never on a command line (visible in ps).
  printf '%s' "$DATAPLANE_TOKEN" | kctl create secret generic lb-dataplane \
    --from-file=DATAPLANE_TOKEN=/dev/stdin --dry-run=client -o yaml | kctl apply -f - > /dev/null
  install -d -m 0700 -o root -g root "$DEPLOY_DIR"
  render_manifests "$config_url" "$DATAPLANE_POLL_INTERVAL" "$LB_ID" > "${DEPLOY_DIR}/caddy.yaml"
  chmod 600 "${DEPLOY_DIR}/caddy.yaml"
  kctl apply -f "${DEPLOY_DIR}/caddy.yaml" > /dev/null
  log_success "Manifests applied."

  # Let Kubernetes finish the restarts the new manifests started (a new URL, token or
  # image restarts the pods) before looking for stuck pods, so the repair below never
  # resets a pod that Kubernetes is restarting at the same moment.
  log_info "Waiting for ${CADDY_REPLICAS} pods to fetch config and become Ready (up to ${POD_READY_TIMEOUT}s)..."
  if kctl rollout status statefulset/caddy-waf --timeout="${POD_READY_TIMEOUT}s" > /dev/null; then
    log_success "All Caddy pods are Ready."
  else
    log_warn "Pods are not Ready yet. They become Ready after fetching a config from the controller."
    log_warn "Check that the controller has CONTROLLER_URL=${CONTROLLER_URL%/}"
  fi

  if ! repair_stale_pods "$config_url"; then
    # A reset pod did not come back, or the last Ready pod was kept on its old config.
    # Exit non-zero so lb-node.service shows as failed.
    cmd_status
    die "Configure did not finish: not every pod serves a config from ${config_url} yet (see above)."
  fi
  cmd_status
  warn_if_boot_copy_differs
}

# Where the boot copy (SELF_BIN, run by lb-node.service) stands against this script:
# same, differs or missing.
boot_copy_state() {
  [[ -f "$SELF_BIN" ]] || { echo missing; return 0; }
  # sha256sum, not cmp: cmp is in diffutils, which minimal Rocky images may not have.
  if [[ "$SELF_PATH" == "$(readlink -f "$SELF_BIN")" ]] \
     || [[ "$(sha256sum < "$SELF_PATH")" == "$(sha256sum < "$SELF_BIN")" ]]; then
    echo same
  else
    echo differs
  fi
}

# Running a newer script without 'install' leaves the old copy in place, and the next
# boot would silently switch the LB back to it. Warn only: install stays the one step
# that changes what runs at boot.
warn_if_boot_copy_differs() {
  case "$(boot_copy_state)" in
    differs) log_warn "This script differs from ${SELF_BIN}, which runs at boot."
             log_warn "Run '${SELF_PATH} install' to update it, or the next reboot uses the old one." ;;
    missing) log_warn "${SELF_BIN} is missing, so nothing configures this LB at boot. Run '${SELF_PATH} install'." ;;
  esac
}

# =============================================================================
# prepare-snapshot
# =============================================================================
cmd_prepare_snapshot() {
  require_root prepare-snapshot
  log_info "======= Preparing this VM for a snapshot ======="
  log_warn "This deletes this VM's K3s cluster state, the pods' saved config, ${LB_ENV} and shell history."
  [[ -f "$IMAGE_TAR" ]] || die "${IMAGE_TAR} missing. Run './lb-node.sh install' first."
  [[ -x "$SELF_BIN" ]]  || die "${SELF_BIN} missing. Run './lb-node.sh install' first."

  systemctl stop lb-node.service 2>/dev/null || true
  systemctl stop k3s 2>/dev/null || true
  /usr/local/bin/k3s-killall.sh > /dev/null 2>&1 || true

  # Cluster state, certificates and node identity are tied to this VM's hostname and IP.
  # Keep agent/containerd so the Caddy image stays loaded; configure re-imports it anyway.
  rm -rf /var/lib/rancher/k3s/server /var/lib/rancher/k3s/storage /etc/rancher/node
  find /var/lib/rancher/k3s/agent -mindepth 1 -maxdepth 1 ! -name containerd -exec rm -rf {} + 2>/dev/null || true
  rm -f "$K3S_CONFIG"
  rm -rf "$DEPLOY_DIR"
  rm -f "$LB_ENV"          # holds the token; the new VM gets its own from cloud-init

  # Old cluster-admin kubeconfigs and shell history (may contain the token).
  rm -f /root/.kube/config /home/*/.kube/config
  rm -f /root/.bash_history /home/*/.bash_history

  # Let cloud-init run again on the new VM (hostname, SSH keys, /etc/lb/lb.env).
  if command -v cloud-init &> /dev/null; then
    cloud-init clean --logs --seed > /dev/null 2>&1 || cloud-init clean --logs > /dev/null 2>&1 || true
  fi
  truncate -s 0 /etc/machine-id
  rm -f /var/lib/dbus/machine-id
  rm -f /etc/ssh/ssh_host_*

  log_success "Clean. Power off now and take the snapshot:  sudo poweroff"
  echo "  Do not reboot this VM before the snapshot: it would boot without ${LB_ENV} and stay idle."
  echo "  Your current shell still has its history in memory; log out with 'history -c && exit' if it held the token."
}

# =============================================================================
# status
# =============================================================================
cmd_status() {
  local url="(not configured)"
  if [[ -f "$LB_ENV" && "$EUID" -eq 0 ]]; then
    load_env
    url="${CONTROLLER_URL%/}/api/v1/dataplane/config"
  fi
  echo ""
  echo -e "${GREEN}==================== LB node status ====================${NC}"
  echo -e "  ${BLUE}Caddy + WAF :${NC} ${CADDY_VERSION} + coraza-caddy ${CORAZA_CADDY_VERSION}, ${CADDY_REPLICAS} pods"
  echo -e "  ${BLUE}LB ID       :${NC} ${LB_ID:-(not configured)}"
  echo -e "  ${BLUE}Config from :${NC} ${url}"
  echo -e "  ${BLUE}Pod routes  :${NC} $(ip rule show | grep -cE "to (${POD_CIDR}|${SERVICE_CIDR}) lookup main" || true)/2 rules"
  case "$(boot_copy_state)" in
    same)    echo -e "  ${BLUE}Boot script :${NC} ${SELF_BIN} ${GREEN}(same as this script)${NC}" ;;
    differs) echo -e "  ${BLUE}Boot script :${NC} ${SELF_BIN} ${RED}(differs from this script: run install)${NC}" ;;
    missing) echo -e "  ${BLUE}Boot script :${NC} ${RED}${SELF_BIN} missing: run install${NC}" ;;
  esac
  echo -e "  ${BLUE}Pods        :${NC}"
  kctl get pods -l app=caddy-waf -o wide 2>/dev/null || echo "  (K3s not running)"
  echo -e "  ${BLUE}Polling     :${NC}"
  local pod polled
  for pod in $(pod_names); do
    polled="$(pod_poll_url "$pod")"
    if [[ -z "$polled" ]]; then
      echo "    ${pod}: (cannot ask Caddy)"
    elif [[ ! -f "$LB_ENV" ]]; then
      echo "    ${pod}: ${polled}"
    elif [[ "$polled" == "$url" ]]; then
      echo -e "    ${pod}: ${polled} ${GREEN}(ok)${NC}"
    else
      echo -e "    ${pod}: ${polled} ${RED}(stuck: not lb.env's URL; run 'lb-node reset-config')${NC}"
    fi
  done
  echo -e "  ${BLUE}Volumes     :${NC}"
  kctl get pvc 2>/dev/null || true
  echo -e "  ${BLUE}Last config fetches (caddy-waf-0):${NC}"
  kctl logs caddy-waf-0 --tail=200 2>/dev/null | grep -iE 'config_loader|load|error' | tail -n 5 || true
  echo ""
  echo "  Test:  curl -i http://<this-vm-ip>/"
  echo "  WAF:   curl -i 'http://<this-vm-ip>/?id=1%27%20OR%20%271%27=%271'   # 403 when the WAF is On"
  echo -e "${GREEN}=========================================================${NC}"
}

# =============================================================================
main() {
  trap 'echo -e "${RED}[ERROR]${NC} lb-node stopped at line ${LINENO}: ${BASH_COMMAND}" >&2' ERR
  case "${1:-}" in
    install)          cmd_install ;;
    configure)        cmd_configure ;;
    pod-routes)       cmd_pod_routes ;;
    reset-config)     cmd_reset_config "${2:-}" ;;
    prepare-snapshot) cmd_prepare_snapshot ;;
    status)           require_root status; cmd_status ;;
    *)
      sed -n '2,/^# =====/p' "$0" | sed 's/^# \{0,1\}//'   # the header comment, whatever its length
      exit 1 ;;
  esac
}

# Run only when executed, so tests can source the functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

# -----------------------------------------------------------------------------
# cloud-init user-data for a VM made from the snapshot:
#
# #cloud-config
# write_files:
#   - path: /etc/lb/lb.env
#     owner: root:root
#     permissions: "0600"
#     content: |
#       CONTROLLER_URL=http://<controller-vm-ip>:8080
#       DATAPLANE_TOKEN=<same token as the controller>
#       LB_ID=lb-tenant-a
#       DATAPLANE_POLL_INTERVAL=5s
#
# Without cloud-init: create that file by hand (root, 0600), then run  sudo lb-node configure
# -----------------------------------------------------------------------------
