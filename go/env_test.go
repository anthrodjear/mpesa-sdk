package mpesa

import (
	"context"
	"strconv"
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

func TestConfigFromEnvNamesMissingRequiredVariable(t *testing.T) {
	for _, name := range []string{"MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET"} {
		t.Run(name, func(t *testing.T) {
			setEnvCredentials(t)
			t.Setenv(name, "")
			t.Setenv("MPESA_ENVIRONMENT", "")

			_, err := ConfigFromEnv()
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("want an error naming %s, got %v", name, err)
			}
		})
	}
}

func TestConfigFromEnvRejectsWhitespaceRequiredCredentials(t *testing.T) {
	for _, blank := range []string{" ", "\t", "\n"} {
		for _, name := range []string{"MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET"} {
			t.Run(name+"/"+strconv.Quote(blank), func(t *testing.T) {
				setEnvCredentials(t)
				t.Setenv("MPESA_ENVIRONMENT", "")
				t.Setenv(name, blank)

				_, err := ConfigFromEnv()
				if err == nil || !strings.Contains(err.Error(), name) {
					t.Fatalf("blank %q: want an error naming %s, got %v", blank, name, err)
				}
			})
		}
	}
}

func TestConfigFromEnvTrimsOptionalVariables(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_SHORTCODE", " 174379 ")
	t.Setenv("MPESA_PASSKEY", " passkey ")
	t.Setenv("MPESA_ENVIRONMENT", "")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shortcode != "174379" || cfg.Passkey != "passkey" {
		t.Fatalf("optional vars not trimmed: shortcode=%q passkey=%q", cfg.Shortcode, cfg.Passkey)
	}
}

func TestConfigFromEnvTreatsBlankOptionalVariablesAsUnset(t *testing.T) {
	setEnvCredentials(t)
	for _, name := range []string{"MPESA_SHORTCODE", "MPESA_PASSKEY"} {
		t.Setenv(name, " \t ")
	}
	t.Setenv("MPESA_ENVIRONMENT", "")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shortcode != "" || cfg.Passkey != "" {
		t.Fatalf("blank optional vars: shortcode=%q passkey=%q, want empty", cfg.Shortcode, cfg.Passkey)
	}
}

func TestConfigFromEnvWorksWithKeyAndSecretOnly(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_SHORTCODE", "")
	t.Setenv("MPESA_PASSKEY", "")
	t.Setenv("MPESA_ENVIRONMENT", "")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv with only key+secret: %v", err)
	}
	if cfg.ConsumerKey != "key" || cfg.ConsumerSecret != "secret" {
		t.Fatalf("credentials = %q/%q, want key/secret", cfg.ConsumerKey, cfg.ConsumerSecret)
	}
	if cfg.Shortcode != "" || cfg.Passkey != "" {
		t.Fatalf("optional fields = %q/%q, want empty", cfg.Shortcode, cfg.Passkey)
	}

	c, err := NewClientFromEnv()
	if err != nil {
		t.Fatalf("NewClientFromEnv with only key+secret: %v", err)
	}
	defer c.Close()
}

func TestSTKWithoutPasskeyFailsFieldSpecificError(t *testing.T) {
	setEnvCredentials(t)
	t.Setenv("MPESA_SHORTCODE", "174379")
	t.Setenv("MPESA_PASSKEY", "")
	t.Setenv("MPESA_ENVIRONMENT", "")

	c, err := NewClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := c.STKPush(context.Background(), validSTKPushRequest()); err == nil ||
		!strings.Contains(err.Error(), "Config.Passkey") {
		t.Fatalf("STKPush without passkey err = %v, want field-specific Config.Passkey error", err)
	}
	if _, err := c.STKQuery(context.Background(), STKQueryRequest{CheckoutRequestID: "ws_CO_nopasskey"}); err == nil ||
		!strings.Contains(err.Error(), "Config.Passkey") {
		t.Fatalf("STKQuery without passkey err = %v, want field-specific Config.Passkey error", err)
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
