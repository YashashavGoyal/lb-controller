package config

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/joho/godotenv"
)

// Config holds all runtime configuration for the load balancer control plane.
type Config struct {
	Server   ServerConfig
	Storage  StorageConfig
	Caddy    CaddyConfig
	Provider ProviderConfig
	Worker   WorkerConfig
}

// ServerConfig holds HTTP server parameters.
type ServerConfig struct {
	Host            string
	Port            int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	AllowedOrigins  []string
	RateLimitRPS    float64
	RateLimitBurst  int
}

// StorageConfig holds database / persistence settings.
type StorageConfig struct {
	Driver      string // "postgres" or "memory"
	DatabaseURL string
}

// CaddyConfig specifies connection details for the Rocky VM Caddy Admin API.
type CaddyConfig struct {
	AdminURL string // e.g. "http://10.0.0.5:2019"
	Timeout  time.Duration
}

// ProviderConfig specifies infrastructure backend targets.
type ProviderConfig struct {
	DefaultProvider string // "caddy", "kubernetes", "vm", "mock"
	KubeConfigPath  string
	KubeNamespace   string
	VMClusterURL    string
	VMClusterAPIKey string
}

// WorkerConfig defines reconciler worker loop parameters.
type WorkerConfig struct {
	PollInterval  time.Duration
	MaxRetries    int
	WorkerPoolCap int
}

// Load reads configuration from environment variables with sensible production defaults.
func Load() (*Config, error) {
	// Attempt to load .env if present (ignore error if missing in container)
	_ = godotenv.Load()

	cfg := &Config{
		Server: ServerConfig{
			Host:            getEnv("SERVER_HOST", "0.0.0.0"),
			Port:            getEnvAsInt("SERVER_PORT", 8080),
			ReadTimeout:     getEnvAsDuration("SERVER_READ_TIMEOUT", 10*time.Second),
			WriteTimeout:    getEnvAsDuration("SERVER_WRITE_TIMEOUT", 15*time.Second),
			IdleTimeout:     getEnvAsDuration("SERVER_IDLE_TIMEOUT", 60*time.Second),
			ShutdownTimeout: getEnvAsDuration("SERVER_SHUTDOWN_TIMEOUT", 15*time.Second),
			AllowedOrigins:  []string{"*"},
			RateLimitRPS:    getEnvAsFloat("RATE_LIMIT_RPS", 100.0),
			RateLimitBurst:  getEnvAsInt("RATE_LIMIT_BURST", 200),
		},
		Storage: StorageConfig{
			Driver:      getEnv("STORAGE_DRIVER", "postgres"),
			DatabaseURL: getEnv("DATABASE_URL", ""),
		},
		Caddy: CaddyConfig{
			AdminURL: getEnv("CADDY_ADMIN_URL", "http://127.0.0.1:2019"),
			Timeout:  getEnvAsDuration("CADDY_TIMEOUT", 10*time.Second),
		},
		Provider: ProviderConfig{
			DefaultProvider: getEnv("DEFAULT_PROVIDER", "caddy"),
			KubeConfigPath:  getEnv("KUBECONFIG", ""),
			KubeNamespace:   getEnv("KUBE_NAMESPACE", "lb-system"),
			VMClusterURL:    getEnv("VM_CLUSTER_URL", "http://127.0.0.1:5555"),
			VMClusterAPIKey: getEnv("VM_CLUSTER_API_KEY", ""),
		},
		Worker: WorkerConfig{
			PollInterval:  getEnvAsDuration("WORKER_POLL_INTERVAL", 2*time.Second),
			MaxRetries:    getEnvAsInt("WORKER_MAX_RETRIES", 5),
			WorkerPoolCap: getEnvAsInt("WORKER_POOL_CAPACITY", 10),
		},
	}

	return cfg, nil
}

// Address returns formatted host:port.
func (c *ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func getEnv(key, defaultVal string) string {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		return val
	}
	return defaultVal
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
