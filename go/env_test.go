package mpesa

import (
	"strings"
	"testing"
)

func setEnvCredentials(t *testing.T) {
	t.Helper()
	t.Setenv("MPESA_CONSUMER_KEY", "key")
	t.Setenv("MPESA_CONSUMER_SECRET", "secret")
	t.Setenv("MPESA_SHORTCODE", "174379")
	t.Setenv("MPESA_PASSKEY", "passkey")
}

func TestConfigFromEnvNamesMissingVariable(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_PASSKEY", "")
	t.Setenv("MPESA_ENVIRONMENT", "")

	_, err := ConfigFromEnv()
	if err == nil || !strings.Contains(err.Error(), "MPESA_PASSKEY") {
		t.Fatalf("want an error naming MPESA_PASSKEY, got %v", err)
	}
}

func TestConfigFromEnvParsesEnvironmentSpellings(t *testing.T) {
	setEnvCredentials(t)
	for raw, want := range map[string]Environment{
		"": Sandbox, "sandbox": Sandbox,
		"production": Production, "prod": Production,
	} {
		t.Setenv("MPESA_ENVIRONMENT", raw)
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("env %q: unexpected error: %v", raw, err)
		}
		if cfg.Environment != want {
			t.Errorf("env %q: got %v, want %v", raw, cfg.Environment, want)
		}
	}
}

func TestConfigFromEnvRejectsUnknownEnvironment(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_ENVIRONMENT", "live")

	if _, err := ConfigFromEnv(); err == nil ||
		!strings.Contains(err.Error(), "MPESA_ENVIRONMENT") {
		t.Fatalf("want an error naming MPESA_ENVIRONMENT, got %v", err)
	}
}

func TestNewClientFromEnvBuildsClient(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_ENVIRONMENT", "")

	c, err := NewClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
}
