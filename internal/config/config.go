package config

import (
	"fmt"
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
	ConfigURL    string        // URL the pods call, written into every config
	Token        string        // shared secret the pods send; required
	PollInterval time.Duration // how often each pod asks for a new config
}

// CloudConfig selects where load balancer VMs are created.
type CloudConfig struct {
	// Provider is "fake" (in memory, the default) or "openstack" (gophercloud).
	Provider      string
	FakeBootDelay time.Duration
	// NodeControllerURL is how a new VM reaches this controller: http(s)://host:port, no path.
	// Default: DATAPLANE_CONFIG_URL without its path.
	NodeControllerURL string

	// OpenStack. Credentials come from clouds.yaml: OS_CLOUD names the entry, and
	// OS_CLIENT_CONFIG_FILE may point at the file. OS_PASSWORD fills in a missing password.
	Regions           map[string]string // platform region_id -> OpenStack region name; empty: every region_id uses clouds.yaml's region
	ImageID           string            // the lb-node snapshot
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
			ConfigURL:    getEnv("DATAPLANE_CONFIG_URL", "http://lb-controller:8080/api/v1/dataplane/config"),
			Token:        getEnv("DATAPLANE_TOKEN", ""),
			PollInterval: getEnvAsDuration("DATAPLANE_POLL_INTERVAL", 5*time.Second),
		},
		Cloud: CloudConfig{
			Provider:          getEnv("CLOUD_PROVIDER", "fake"),
			FakeBootDelay:     getEnvAsDuration("FAKE_BOOT_DELAY", 5*time.Second),
			NodeControllerURL: getEnv("LB_NODE_CONTROLLER_URL", ""),
			Regions:           getEnvAsMap("REGIONS"),
			ImageID:           getEnv("LB_IMAGE_ID", ""),
			Flavor:            getEnv("LB_FLAVOR", ""),
			AvailabilityZone:  getEnv("LB_AVAILABILITY_ZONE", ""),
			ExternalNetworkID: getEnv("LB_EXTERNAL_NETWORK_ID", ""),
			KeyName:           getEnv("LB_KEY_NAME", ""),
		},
	}

	if cfg.Cloud.NodeControllerURL == "" {
		cfg.Cloud.NodeControllerURL = strings.TrimSuffix(cfg.DataPlane.ConfigURL, "/api/v1/dataplane/config")
	}
	switch cfg.Cloud.Provider {
	case "fake":
	case "openstack":
		if cfg.Cloud.ImageID == "" || cfg.Cloud.Flavor == "" {
			return nil, fmt.Errorf("CLOUD_PROVIDER=openstack needs LB_IMAGE_ID and LB_FLAVOR")
		}
	default:
		return nil, fmt.Errorf("CLOUD_PROVIDER must be fake or openstack (got %q)", cfg.Cloud.Provider)
	}

	if cfg.DataPlane.Token == "" {
		return nil, fmt.Errorf("DATAPLANE_TOKEN is required: Caddy pods send it to fetch their config")
	}
	return cfg, nil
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
