// Configuration from process environment: one call for a ready Client.

package mpesa

import (
	"fmt"
	"os"
	"strings"
)

// ConfigFromEnv builds a Config from the environment. MPESA_CONSUMER_KEY and
// MPESA_CONSUMER_SECRET are the only hard requirements: the SDK treats
// Shortcode as optional (some APIs don't use one) and the Passkey as
// STK-only, validated lazily by STKPush/STKQuery at the endpoint. Requiring
// either here would make NewClientFromEnv reject clients that never call an
// STK endpoint. MPESA_ENVIRONMENT accepts sandbox (default), production or
// prod.
//
// Missing required variables are NAMED in the error instead of flowing into
// a generic field error, because os.Getenv returns "" for both "unset" and
// "empty". All four values are TrimSpace'd; a blank optional value simply
// leaves the field empty. NewClient(Config) never reads the environment; use
// this function to opt in explicitly.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	var missing []string

	// Required: a blank (including whitespace-only) value is an error that
	// names the variable.
	readRequired := func(name string, dst *string) {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			missing = append(missing, name)
			return
		}
		*dst = value
	}
	// Optional: trim like the required vars, but never fail construction.
	readOptional := func(name string, dst *string) {
		*dst = strings.TrimSpace(os.Getenv(name))
	}
	readRequired("MPESA_CONSUMER_KEY", &cfg.ConsumerKey)
	readRequired("MPESA_CONSUMER_SECRET", &cfg.ConsumerSecret)
	readOptional("MPESA_SHORTCODE", &cfg.Shortcode)
	readOptional("MPESA_PASSKEY", &cfg.Passkey)

	if len(missing) > 0 {
		return Config{}, fmt.Errorf(
			"mpesa: missing required env var(s): %s", strings.Join(missing, ", "))
	}

	switch raw := strings.ToLower(strings.TrimSpace(os.Getenv("MPESA_ENVIRONMENT"))); raw {
	case "", "sandbox":
		cfg.Environment = Sandbox
	case "production", "prod":
		cfg.Environment = Production
	default:
		return Config{}, fmt.Errorf(
			"mpesa: MPESA_ENVIRONMENT must be sandbox, production or prod (got %d bytes)", len(raw))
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
