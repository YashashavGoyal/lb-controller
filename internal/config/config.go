package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Config holds runtime configuration for the control plane.
type Config struct {
	Server    ServerConfig
	Storage   StorageConfig
	DataPlane DataPlaneConfig
	Cloud     CloudConfig
}

type ServerConfig struct {
	Host            string
	Port            int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	AllowedOrigins  []string
}

type StorageConfig struct {
	DatabaseURL string
}

// DataPlaneConfig controls how Caddy pods fetch their config from the controller.
type DataPlaneConfig struct {
	// ControllerURL is how the LB VMs and their pods reach this controller: http(s)://host:port,
	// no path. The VM gets it at boot; the pods poll ControllerURL + caddy.ConfigPath.
	ControllerURL string
	Token         string        // shared secret the pods send; required
	PollInterval  time.Duration // how often each pod asks for a new config
}

// CloudConfig selects where load balancer VMs are created.
type CloudConfig struct {
	// Provider is "fake" (in memory, the default) or "openstack" (gophercloud).
	Provider      string
	FakeBootDelay time.Duration

	// OpenStack. Credentials come from clouds.yaml: OS_CLOUD names the entry, and
	// OS_CLIENT_CONFIG_FILE may point at the file. OS_PASSWORD fills in a missing password.
	Regions           map[string]string // platform region_id -> OpenStack region name; empty: every region_id uses clouds.yaml's region
	ImageID           string            // lb-node Glance image (or VolumeSnapshotID)
	VolumeSnapshotID  string            // lb-node Cinder volume snapshot (or ImageID)
	VolumeSizeGB      int               // boot volume size; 0: the snapshot's size (20 for an image)
	Flavor            string            // flavor name or ID
	AvailabilityZone  string            // optional
	ExternalNetworkID string            // floating IP pool; empty: the only external network
	KeyName           string            // optional SSH key pair for debugging the VMs
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		Server: ServerConfig{
			Host:            getEnv("SERVER_HOST", "0.0.0.0"),
			Port:            getEnvAsInt("SERVER_PORT", 8080),
			ReadTimeout:     getEnvAsDuration("SERVER_READ_TIMEOUT", 10*time.Second),
			WriteTimeout:    getEnvAsDuration("SERVER_WRITE_TIMEOUT", 15*time.Second),
			IdleTimeout:     getEnvAsDuration("SERVER_IDLE_TIMEOUT", 60*time.Second),
			ShutdownTimeout: getEnvAsDuration("SERVER_SHUTDOWN_TIMEOUT", 15*time.Second),
			AllowedOrigins:  getEnvAsList("ALLOWED_ORIGINS", []string{"*"}),
		},
		Storage: StorageConfig{
			DatabaseURL: getEnv("DATABASE_URL", ""),
		},
		DataPlane: DataPlaneConfig{
			ControllerURL: strings.TrimRight(getEnv("CONTROLLER_URL", "http://localhost:8080"), "/"),
			Token:         getEnv("DATAPLANE_TOKEN", ""),
			PollInterval:  getEnvAsDuration("DATAPLANE_POLL_INTERVAL", 5*time.Second),
		},
		Cloud: CloudConfig{
			Provider:          getEnv("CLOUD_PROVIDER", "fake"),
			FakeBootDelay:     getEnvAsDuration("FAKE_BOOT_DELAY", 5*time.Second),
			Regions:           getEnvAsMap("REGIONS"),
			ImageID:           getEnv("LB_IMAGE_ID", ""),
			VolumeSnapshotID:  getEnv("LB_VOLUME_SNAPSHOT_ID", ""),
			Flavor:            getEnv("LB_FLAVOR", ""),
			AvailabilityZone:  getEnv("LB_AVAILABILITY_ZONE", ""),
			ExternalNetworkID: getEnv("LB_EXTERNAL_NETWORK_ID", ""),
			KeyName:           getEnv("LB_KEY_NAME", ""),
		},
	}

	// The old pair was replaced by CONTROLLER_URL; fail loudly rather than silently fall back to
	// localhost, which the VMs cannot reach.
	for _, old := range []string{"DATAPLANE_CONFIG_URL", "LB_NODE_CONTROLLER_URL"} {
		if getEnv(old, "") != "" {
			return nil, fmt.Errorf("%s is no longer used: set CONTROLLER_URL=http(s)://<host>:<port> (no path) instead", old)
		}
	}
	if err := checkControllerURL(cfg.DataPlane.ControllerURL); err != nil {
		return nil, err
	}
	// Strict, unlike the other numbers: a typo here ("40GB") would otherwise become a default
	// size and fail every create at Cinder, far from the cause.
	if raw := getEnv("LB_VOLUME_SIZE", ""); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("LB_VOLUME_SIZE must be a whole number of GB greater than 0 (got %q)", raw)
		}
		cfg.Cloud.VolumeSizeGB = n
	}
	switch cfg.Cloud.Provider {
	case "fake":
	case "openstack":
		if (cfg.Cloud.ImageID == "") == (cfg.Cloud.VolumeSnapshotID == "") {
			return nil, fmt.Errorf("CLOUD_PROVIDER=openstack needs exactly one of LB_IMAGE_ID (Glance image) and LB_VOLUME_SNAPSHOT_ID (volume snapshot)")
		}
		if cfg.Cloud.Flavor == "" {
			return nil, fmt.Errorf("CLOUD_PROVIDER=openstack needs LB_FLAVOR")
		}
	default:
		return nil, fmt.Errorf("CLOUD_PROVIDER must be fake or openstack (got %q)", cfg.Cloud.Provider)
	}

	if cfg.DataPlane.Token == "" {
		return nil, fmt.Errorf("DATAPLANE_TOKEN is required: Caddy pods send it to fetch their config")
	}
	return cfg, nil
}

// checkControllerURL accepts http(s)://host[:port] with nothing after it.
func checkControllerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("CONTROLLER_URL must look like http(s)://<host>:<port> with no path (got %q)", raw)
	}
	return nil
}

func (c *ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func getEnv(key, defaultVal string) string {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		return val
	}
	return defaultVal
}

func getEnvAsList(key string, defaultVal []string) []string {
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return defaultVal
	}
	var out []string
	for _, item := range strings.Split(val, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// getEnvAsMap reads "k1:v1,k2:v2".
func getEnvAsMap(key string) map[string]string {
	out := map[string]string{}
	for _, item := range getEnvAsList(key, nil) {
		if k, v, ok := strings.Cut(item, ":"); ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func getEnvAsInt(key string, defaultVal int) int {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
	}
	return defaultVal
}

func getEnvAsFloat(key string, defaultVal float64) float64 {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
	}
	return defaultVal
}

func getEnvAsDuration(key string, defaultVal time.Duration) time.Duration {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		if d, err := time.ParseDuration(val); err == nil {
			return d
		}
	}
	return defaultVal
}
