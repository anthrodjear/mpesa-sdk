package mpesa

// Regression tests for the 1.0.0 review-hardening findings on the Go engine.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hardeningClient builds a daily-tracking Client pointed at baseURL (package
// test seam) with the standard test credentials.
func hardeningClient(t *testing.T, baseURL string, edit func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		ConsumerKey: "test-key", ConsumerSecret: "test-secret",
		Shortcode: testShortcode, Passkey: testPasskey,
		Environment: Sandbox,
		Now:         func() time.Time { return fixedClock },
		TrackDaily:  true,
	}
	if edit != nil {
		edit(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.baseURL = baseURL
	return c
}

func hardeningOAuthOK(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"access_token":"tok-hardening","expires_in":"3599"}`))
}

// Finding 1 (HIGH): a pre-business failure (closed client, rate-limited
// refresh, OAuth non-2xx, OAuth decode failure) never dispatched the business
// request, so the daily reservation MUST be refunded even though the failure
// is not a transport error. The wrapper preserves the original message and
// joins ErrNotDispatched with the original cause.
func TestPreBusinessDispatchFailuresRefundDailyQuota(t *testing.T) {
	ctx := context.Background()
	type endpoint struct {
		name string
		svc  Service
		path string
		call func(*Client) error
	}
	endpoints := []endpoint{
		{"STKPush", ServiceSTK, stkPushPath, func(c *Client) error {
			_, err := c.STKPush(ctx, stkAmount(100))
			return err
		}},
		{"B2CPayout", ServiceB2C, b2cPath, func(c *Client) error {
			_, err := c.B2CPayout(ctx, b2cAmount(100))
			return err
		}},
	}

	type scenario struct {
		name       string
		oauth      http.HandlerFunc
		prepare    func(*Client)
		checkCause func(*testing.T, error)
	}
	scenarios := []scenario{
		{
			name: "closed client",
			checkCause: func(t *testing.T, err error) {
				if !errors.Is(err, ErrClientClosed) {
					t.Errorf("errors.Is(err, ErrClientClosed) = false; err = %v", err)
				}
				if err.Error() != ErrClientClosed.Error() {
					t.Errorf("visible message = %q, want %q preserved", err.Error(), ErrClientClosed.Error())
				}
			},
			prepare: func(c *Client) { c.Close() },
		},
		{
			name: "rate-limited refresh",
			checkCause: func(t *testing.T, err error) {
				if !errors.Is(err, ErrRefreshRateLimited) {
					t.Errorf("errors.Is(err, ErrRefreshRateLimited) = false; err = %v", err)
				}
			},
			prepare: func(c *Client) {
				c.mu.Lock()
				c.refreshFailures = 3
				c.lastRefreshFailureMono = time.Now()
				c.mu.Unlock()
			},
		},
		{
			name: "oauth non-2xx",
			oauth: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"requestId":"req-oauth","errorCode":"500.001.1001","errorMessage":"oauth down"}`))
			},
			checkCause: func(t *testing.T, err error) {
				var me *MpesaError
				if !errors.As(err, &me) || me.StatusCode != http.StatusInternalServerError || me.ErrorCode != "500.001.1001" {
					t.Errorf("errors.As(*MpesaError) = %v; err = %v", me, err)
				}
			},
		},
		{
			name: "oauth decode failure",
			oauth: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{not-json`))
			},
			checkCause: func(t *testing.T, err error) {
				if !strings.Contains(err.Error(), "decode oauth response") {
					t.Errorf("error %q lost the original oauth decode message", err.Error())
				}
			},
		},
	}

	for _, ep := range endpoints {
		for _, sc := range scenarios {
			t.Run(ep.name+"/"+sc.name, func(t *testing.T) {
				var businessHits atomic.Int32
				var oauthHits atomic.Int32
				mux := http.NewServeMux()
				mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
					oauthHits.Add(1)
					if sc.oauth != nil {
						sc.oauth(w, r)
						return
					}
					hardeningOAuthOK(w, r)
				})
				mux.HandleFunc(ep.path, func(w http.ResponseWriter, r *http.Request) {
					businessHits.Add(1)
					writeJSON(t, w, http.StatusOK, map[string]any{"ResponseCode": "0"})
				})
				srv := httptest.NewServer(mux)
				defer srv.Close()

				c := hardeningClient(t, srv.URL, nil)
				if sc.prepare != nil {
					sc.prepare(c)
				}
				err := ep.call(c)
				if err == nil {
					t.Fatal("call succeeded, want a pre-dispatch error")
				}
				if !errors.Is(err, ErrNotDispatched) {
					t.Errorf("errors.Is(err, ErrNotDispatched) = false; err = %v", err)
				}
				if sc.checkCause != nil {
					sc.checkCause(t, err)
				}
				if got := businessHits.Load(); got != 0 {
					t.Errorf("business endpoint hit %d times, want 0 (never dispatched)", got)
				}
				if got := oauthHits.Load(); got != 0 && sc.prepare != nil {
					t.Errorf("oauth endpoint hit %d times, want 0", got)
				}
				if got := dailyUsed(&c.daily, ep.svc); got != 0 {
					t.Errorf("daily %s used after pre-dispatch failure = %d, want 0 (refunded)", ep.svc, got)
				}
			})
		}
	}
}

// Finding 1 control: a post-dispatch business gateway error DID reach Daraja,
// so the daily reservation is kept (never refunded).
func TestBusinessGatewayErrorsKeepDailyReservation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		svc  Service
		path string
		call func(*Client) error
	}{
		{"STKPush", ServiceSTK, stkPushPath, func(c *Client) error {
			_, err := c.STKPush(ctx, stkAmount(100))
			return err
		}},
		{"B2CPayout", ServiceB2C, b2cPath, func(c *Client) error {
			_, err := c.B2CPayout(ctx, b2cAmount(100))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
			mux.HandleFunc(tc.path, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"requestId":"req-1","errorCode":"500.001.11","errorMessage":"Service unavailable"}`))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := hardeningClient(t, srv.URL, nil)
			err := tc.call(c)
			if err == nil {
				t.Fatal("business 500 call succeeded, want error")
			}
			var me *MpesaError
			if !errors.As(err, &me) || me.StatusCode != http.StatusInternalServerError {
				t.Fatalf("err = %T (%v), want *MpesaError 500", err, err)
			}
			if errors.Is(err, ErrNotDispatched) {
				t.Errorf("business 500 classified ErrNotDispatched; must keep the reservation")
			}
			if got := dailyUsed(&c.daily, tc.svc); got != 100 {
				t.Errorf("daily %s used after business 500 = %d, want 100 (kept)", tc.svc, got)
			}
		})
	}
}

// Finding 1 rollback wiring: Reversal, C2BSimulate and GenerateQRCode must
// refund on transport failure (ErrNotDispatched) and keep on a gateway error.
func TestReversalC2BSimulateQRRollbackWiring(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		path string
		svc  Service
		call func(*Client) error
	}{
		{"Reversal", reversalPath, ServiceReversal, func(c *Client) error {
			_, err := c.Reversal(ctx, reversalAmount(100))
			return err
		}},
		{"C2BSimulate", c2bSimulatePath, ServiceC2B, func(c *Client) error {
			_, err := c.C2BSimulate(ctx, c2bAmount(100))
			return err
		}},
		{"GenerateQRCode", qrCodePath, ServiceQR, func(c *Client) error {
			_, err := c.GenerateQRCode(ctx, qrAmount(100))
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/transport failure refunds", func(t *testing.T) {
			var abortNext atomic.Bool
			abortNext.Store(true)
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
			mux.HandleFunc(tc.path, func(w http.ResponseWriter, r *http.Request) {
				if abortNext.CompareAndSwap(true, false) {
					panic(http.ErrAbortHandler)
				}
				writeJSON(t, w, http.StatusOK, map[string]any{"ResponseCode": "0"})
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := hardeningClient(t, srv.URL, nil)
			err := tc.call(c)
			if err == nil {
				t.Fatal("aborted request succeeded, want transport error")
			}
			if !errors.Is(err, ErrNotDispatched) {
				t.Fatalf("err = %v, want errors.Is ErrNotDispatched", err)
			}
			if got := dailyUsed(&c.daily, tc.svc); got != 0 {
				t.Fatalf("daily %s used after transport failure = %d, want 0 (refunded)", tc.svc, got)
			}
			if err := tc.call(c); err != nil {
				t.Fatalf("retry after refund failed: %v", err)
			}
			if got := dailyUsed(&c.daily, tc.svc); got != 100 {
				t.Fatalf("daily %s used after retry = %d, want 100", tc.svc, got)
			}
		})
		t.Run(tc.name+"/gateway error keeps reservation", func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
			mux.HandleFunc(tc.path, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"requestId":"req-1","errorCode":"500.001.11","errorMessage":"Service unavailable"}`))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := hardeningClient(t, srv.URL, nil)
			err := tc.call(c)
			if err == nil {
				t.Fatal("gateway 500 call succeeded, want error")
			}
			var me *MpesaError
			if !errors.As(err, &me) {
				t.Fatalf("err = %T (%v), want *MpesaError", err, err)
			}
			if errors.Is(err, ErrNotDispatched) {
				t.Errorf("gateway error classified ErrNotDispatched; must keep the reservation")
			}
			if got := dailyUsed(&c.daily, tc.svc); got != 100 {
				t.Errorf("daily %s used after gateway error = %d, want 100 (kept)", tc.svc, got)
			}
		})
	}
}

// Finding 2 (HIGH): STKQuery must validate the EFFECTIVE shortcode (request
// override else cfg.Shortcode) before deriving the password. An empty or
// malformed configured shortcode with no valid override must fail locally,
// never dispatch a password derived from "" and an empty BusinessShortCode.
func TestSTKQueryValidatesEffectiveShortcode(t *testing.T) {
	ctx := context.Background()

	t.Run("empty cfg.Shortcode without override fails locally", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			t.Errorf("unexpected network hit: %s %s", r.Method, r.URL.Path)
			http.Error(w, "must not be reached", http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := hardeningClient(t, srv.URL, func(cfg *Config) { cfg.Shortcode = "" })
		_, err := c.STKQuery(ctx, STKQueryRequest{CheckoutRequestID: "ws_CO_1"})
		if err == nil {
			t.Fatal("STKQuery with empty cfg.Shortcode succeeded, want local error")
		}
		if !strings.Contains(err.Error(), "BusinessShortCode") {
			t.Errorf("error %q does not name BusinessShortCode", err)
		}
		if got := hits.Load(); got != 0 {
			t.Errorf("network hits = %d, want 0", got)
		}
	})

	t.Run("malformed cfg.Shortcode without override fails locally", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			t.Errorf("unexpected network hit: %s %s", r.Method, r.URL.Path)
			http.Error(w, "must not be reached", http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := hardeningClient(t, srv.URL, nil)
		c.cfg.Shortcode = "12ab" // simulate a malformed configured shortcode
		_, err := c.STKQuery(ctx, STKQueryRequest{CheckoutRequestID: "ws_CO_1"})
		if err == nil {
			t.Fatal("STKQuery with malformed cfg.Shortcode succeeded, want local error")
		}
		if !strings.Contains(err.Error(), "BusinessShortCode") {
			t.Errorf("error %q does not name BusinessShortCode", err)
		}
		if got := hits.Load(); got != 0 {
			t.Errorf("network hits = %d, want 0", got)
		}
	})

	t.Run("explicit valid override works when cfg.Shortcode empty", func(t *testing.T) {
		var mu sync.Mutex
		var bodies []map[string]any
		mux := http.NewServeMux()
		mux.HandleFunc("/oauth/v1/generate", hardeningOAuthOK)
		mux.HandleFunc(stkQueryPath, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Errorf("bad query body %s: %v", raw, err)
			}
			mu.Lock()
			bodies = append(bodies, m)
			mu.Unlock()
			writeJSON(t, w, http.StatusOK, STKQueryResponse{ResponseCode: "0", ResultCode: "0"})
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		c := hardeningClient(t, srv.URL, func(cfg *Config) { cfg.Shortcode = "" })
		if _, err := c.STKQuery(ctx, STKQueryRequest{
			CheckoutRequestID: "ws_CO_override",
			BusinessShortCode: "999888",
		}); err != nil {
			t.Fatalf("STKQuery with explicit override: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 1 {
			t.Fatalf("captured %d bodies, want 1", len(bodies))
		}
		if bodies[0]["BusinessShortCode"] != "999888" {
			t.Errorf("wire BusinessShortCode = %v, want 999888", bodies[0]["BusinessShortCode"])
		}
		verifyPasswordBinding(t, bodies[0], "999888")
	})
}
