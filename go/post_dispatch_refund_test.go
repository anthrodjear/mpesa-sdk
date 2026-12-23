package mpesa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Once the first business attempt reached the gateway and answered
// 401.003.01, failures on the retry leg are POST-DISPATCH: a forced-refresh
// transport failure or a retry-attempt transport failure must preserve the
// visible message and cause while keeping ErrNotDispatched out of the chain,
// so endpoints keep the daily reservation. Only pre-business failures and the
// FIRST business attempt's transport failure remain refundable.
func TestUnauthorizedRetryLegFailuresKeepDailyReservation(t *testing.T) {
	const amount int64 = 100

	// Disable keep-alives so a server-side abort can never be retried by
	// net/http's transparent reused-connection retry (which applies to GET):
	// every hit counter below reflects exactly one SDK attempt.
	newTestClient := func(t *testing.T, baseURL string) *Client {
		t.Helper()
		return hardeningClient(t, baseURL, func(cfg *Config) {
			cfg.HTTPClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		})
	}

	endpoints := []struct {
		name string
		svc  Service
		path string
		call func(*Client) error
	}{
		{"STKPush", ServiceSTK, stkPushPath, func(c *Client) error {
			_, err := c.STKPush(context.Background(), stkAmount(amount))
			return err
		}},
		{"B2CPayout", ServiceB2C, b2cPath, func(c *Client) error {
			_, err := c.B2CPayout(context.Background(), b2cAmount(amount))
			return err
		}},
	}

	for _, ep := range endpoints {
		t.Run(ep.name+"/forced refresh transport failure keeps reservation", func(t *testing.T) {
			var oauthHits, businessHits atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
				if oauthHits.Add(1) == 1 {
					hardeningOAuthOK(w, r)
					return
				}
				// Forced refresh transport dies with no gateway answer.
				panic(http.ErrAbortHandler)
			})
			mux.HandleFunc(ep.path, func(w http.ResponseWriter, r *http.Request) {
				businessHits.Add(1)
				writeJSON(t, w, http.StatusUnauthorized, errorEnvelope{
					ErrorCode:    errCodeInvalidToken,
					ErrorMessage: "Invalid access token",
				})
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := newTestClient(t, srv.URL)
			err := ep.call(c)
			if err == nil {
				t.Fatal("call succeeded, want forced-refresh transport error")
			}
			if errors.Is(err, ErrNotDispatched) {
				t.Errorf("forced-refresh transport after 401 classified ErrNotDispatched; must keep the reservation")
			}
			var ue *url.Error
			if !errors.As(err, &ue) {
				t.Errorf("errors.As(*url.Error) = false; err = %T (%v)", err, err)
			} else if want := "mpesa: oauth request: " + ue.Error(); err.Error() != want {
				t.Errorf("visible message = %q, want %q preserved", err.Error(), want)
			}
			if got := oauthHits.Load(); got != 2 {
				t.Errorf("oauth hits = %d, want 2 (initial token + forced refresh)", got)
			}
			if got := businessHits.Load(); got != 1 {
				t.Errorf("business hits = %d, want 1 (no retry after refresh failure)", got)
			}
			if got := dailyUsed(&c.daily, ep.svc); got != amount {
				t.Errorf("daily %s used = %d, want %d kept (first attempt reached the gateway)", ep.svc, got, amount)
			}
		})

		t.Run(ep.name+"/retry transport failure keeps reservation", func(t *testing.T) {
			var oauthHits, businessHits atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
				oauthHits.Add(1)
				hardeningOAuthOK(w, r)
			})
			mux.HandleFunc(ep.path, func(w http.ResponseWriter, r *http.Request) {
				if businessHits.Add(1) == 1 {
					writeJSON(t, w, http.StatusUnauthorized, errorEnvelope{
						ErrorCode:    errCodeInvalidToken,
						ErrorMessage: "Invalid access token",
					})
					return
				}
				// Retry business attempt dies with no gateway answer.
				panic(http.ErrAbortHandler)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := newTestClient(t, srv.URL)
			err := ep.call(c)
			if err == nil {
				t.Fatal("call succeeded, want retry-attempt transport error")
			}
			if errors.Is(err, ErrNotDispatched) {
				t.Errorf("retry-attempt transport after 401 classified ErrNotDispatched; must keep the reservation")
			}
			var ue *url.Error
			if !errors.As(err, &ue) {
				t.Errorf("errors.As(*url.Error) = false; err = %T (%v)", err, err)
			} else if want := "mpesa: POST " + ep.path + ": " + ue.Error(); err.Error() != want {
				t.Errorf("visible message = %q, want %q preserved", err.Error(), want)
			}
			if got := oauthHits.Load(); got != 2 {
				t.Errorf("oauth hits = %d, want 2 (initial token + forced refresh)", got)
			}
			if got := businessHits.Load(); got != 2 {
				t.Errorf("business hits = %d, want 2 (first attempt + one retry)", got)
			}
			if got := dailyUsed(&c.daily, ep.svc); got != amount {
				t.Errorf("daily %s used = %d, want %d kept (first attempt reached the gateway)", ep.svc, got, amount)
			}
		})

		t.Run(ep.name+"/first-attempt transport failure still refunds", func(t *testing.T) {
			var oauthHits, businessHits atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/oauth/v1/generate", func(w http.ResponseWriter, r *http.Request) {
				oauthHits.Add(1)
				hardeningOAuthOK(w, r)
			})
			mux.HandleFunc(ep.path, func(w http.ResponseWriter, r *http.Request) {
				businessHits.Add(1)
				panic(http.ErrAbortHandler)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := newTestClient(t, srv.URL)
			err := ep.call(c)
			if err == nil {
				t.Fatal("call succeeded, want first-attempt transport error")
			}
			if !errors.Is(err, ErrNotDispatched) {
				t.Errorf("first-attempt transport failure = %v, want errors.Is ErrNotDispatched", err)
			}
			var ue *url.Error
			if !errors.As(err, &ue) {
				t.Errorf("errors.As(*url.Error) = false; err = %T (%v)", err, err)
			}
			if got := oauthHits.Load(); got != 1 {
				t.Errorf("oauth hits = %d, want 1", got)
			}
			if got := businessHits.Load(); got != 1 {
				t.Errorf("business hits = %d, want 1", got)
			}
			if got := dailyUsed(&c.daily, ep.svc); got != 0 {
				t.Errorf("daily %s used = %d, want 0 (refunded on ErrNotDispatched)", ep.svc, got)
			}
		})
	}
}

// postDispatch masks ErrNotDispatched while preserving the visible message and
// every other cause for errors.Is/errors.As.
func TestPostDispatchPreservesCausesAndHidesErrNotDispatched(t *testing.T) {
	t.Run("ErrClientClosed", func(t *testing.T) {
		err := postDispatch(ErrClientClosed)
		if errors.Is(err, ErrNotDispatched) || !errors.Is(err, ErrClientClosed) {
			t.Errorf("postDispatch(ErrClientClosed) = %v; want ErrClientClosed and not ErrNotDispatched", err)
		}
		if err.Error() != ErrClientClosed.Error() {
			t.Errorf("visible message = %q, want %q preserved", err.Error(), ErrClientClosed.Error())
		}
	})

	t.Run("ErrRefreshRateLimited", func(t *testing.T) {
		inner := fmt.Errorf("mpesa: refresh rate limited after 3 consecutive failures: %w", ErrRefreshRateLimited)
		err := postDispatch(inner)
		if errors.Is(err, ErrNotDispatched) || !errors.Is(err, ErrRefreshRateLimited) {
			t.Errorf("postDispatch(rate limited) = %v; want ErrRefreshRateLimited and not ErrNotDispatched", err)
		}
		if err.Error() != inner.Error() {
			t.Errorf("visible message = %q, want %q preserved", err.Error(), inner.Error())
		}
	})

	t.Run("MpesaError", func(t *testing.T) {
		inner := &MpesaError{StatusCode: http.StatusUnauthorized, ErrorCode: errCodeInvalidToken}
		err := postDispatch(inner)
		var me *MpesaError
		if errors.Is(err, ErrNotDispatched) || !errors.As(err, &me) || me.StatusCode != http.StatusUnauthorized {
			t.Errorf("postDispatch(*MpesaError) = %v; want *MpesaError and not ErrNotDispatched", err)
		}
		if err.Error() != inner.Error() {
			t.Errorf("visible message = %q, want %q preserved", err.Error(), inner.Error())
		}
	})

	t.Run("context deadline inside notDispatchedError", func(t *testing.T) {
		inner := &notDispatchedError{
			msg: "mpesa: token refresh wait cancelled: context deadline exceeded",
			err: context.DeadlineExceeded,
		}
		err := postDispatch(inner)
		if errors.Is(err, ErrNotDispatched) {
			t.Errorf("postDispatch(waiter cancellation) matched ErrNotDispatched; want false")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("postDispatch(waiter cancellation) lost context.DeadlineExceeded: %v", err)
		}
		if err.Error() != inner.Error() {
			t.Errorf("visible message = %q, want %q preserved", err.Error(), inner.Error())
		}
		if !strings.Contains(err.Error(), "token refresh wait cancelled") {
			t.Errorf("visible message %q lost the wait-cancelled context", err.Error())
		}
	})
}
