// Configuration from process environment: one call for a ready Client.

package mpesa

import (
	"fmt"
	"os"
	"strings"
)

// ConfigFromEnv builds a Config from the four required MPESA_* variables.
// MPESA_ENVIRONMENT accepts sandbox (default), production or prod.
//
// Missing variables are NAMED in the error instead of flowing into a generic
// field error, because os.Getenv returns "" for both "unset" and "empty".
// NewClient(Config) never reads the environment; use this function to opt in
// explicitly.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	var missing []string

	read := func(name string, dst *string) {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			missing = append(missing, name)
			return
		}
		*dst = value
	}
	read("MPESA_CONSUMER_KEY", &cfg.ConsumerKey)
	read("MPESA_CONSUMER_SECRET", &cfg.ConsumerSecret)
	read("MPESA_SHORTCODE", &cfg.Shortcode)
	read("MPESA_PASSKEY", &cfg.Passkey)

	if len(missing) > 0 {
		return Config{}, fmt.Errorf(
			"mpesa: missing required env var(s): %s", strings.Join(missing, ", "))
	}

	switch raw := os.Getenv("MPESA_ENVIRONMENT"); raw {
	case "", "sandbox":
		cfg.Environment = Sandbox
	case "production", "prod":
		cfg.Environment = Production
	default:
		return Config{}, fmt.Errorf(
			"mpesa: MPESA_ENVIRONMENT must be sandbox, production or prod, got %q", raw)
	}
	return cfg, nil
}

// NewClientFromEnv is the shortest path to a configured Client.
// NewClient(Config) never reads the environment; use this constructor to opt
// in explicitly.
func NewClientFromEnv() (*Client, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return NewClient(cfg)
}
