package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/PoriyaVali/V2bX/conf"
)

func TestGetUserList_PreservesTransportError(t *testing.T) {
	// Start and immediately close a listener so the TCP connection is refused.
	srv := httptest.NewServer(http.NewServeMux())
	addr := srv.URL
	srv.Close()

	const secret = "transport-secret-token"
	c, err := New(&conf.ApiConfig{APIHost: addr, Key: secret, NodeID: 1, NodeType: "anytls", Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	c.client.SetRetryCount(0)

	_, err = c.GetUserList()
	if err == nil {
		t.Fatal("expected transport error, got nil")
	}
	if strings.Contains(err.Error(), "received nil response or raw response") {
		t.Fatalf("transport error was swallowed as nil response: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("transport error leaked token: %v", err)
	}
}

func TestGetUserList_ReadsUnparsedErrorBodyAndDetectsNotFound(t *testing.T) {
	const secret = "super-secret-panel-token"

	t.Run("server is not exist", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"message":"server is not exist"}`)
		}))
		defer srv.Close()

		c, err := New(&conf.ApiConfig{APIHost: srv.URL, Key: secret, NodeID: 7, NodeType: "anytls", Timeout: 2})
		if err != nil {
			t.Fatal(err)
		}
		c.client.SetRetryCount(0)

		_, err = c.GetUserList()
		if !errors.Is(err, ErrNodeNotFound) {
			t.Fatalf("GetUserList error = %v, want ErrNodeNotFound", err)
		}
	})

	t.Run("error body redacted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, "denied for token=%s", secret)
		}))
		defer srv.Close()

		c, err := New(&conf.ApiConfig{APIHost: srv.URL, Key: secret, NodeID: 7, NodeType: "anytls", Timeout: 2})
		if err != nil {
			t.Fatal(err)
		}
		c.client.SetRetryCount(0)

		_, err = c.GetUserList()
		if err == nil {
			t.Fatal("expected HTTP 403 error, got nil")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret token: %v", err)
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("expected redacted error body, got: %v", err)
		}
	})
}

func TestDiscoverNodeConfigs_RedactsBoundaryTokenAndPreservesUTF8(t *testing.T) {
	const secret = "tok/en+secret=value"
	encodedSecret := url.QueryEscape(secret)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"raw token crossing byte 256", strings.Repeat("x", 250) + secret + " trailing"},
		{"encoded token crossing byte 256", strings.Repeat("y", 250) + encodedSecret + " trailing"},
		{"multibyte utf8 crossing byte 256", strings.Repeat("a", 255) + "سلام" + strings.Repeat("b", 20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := panelMessage([]byte(tc.body), secret)
			if len(got) > 256 {
				t.Fatalf("panelMessage length = %d, want <= 256", len(got))
			}
			if !utf8.ValidString(got) {
				t.Fatalf("panelMessage produced invalid UTF-8: %q", got)
			}
			if strings.Contains(got, "tok/en") || strings.Contains(got, "tok%2F") || strings.Contains(got, secret) {
				t.Fatalf("panelMessage leaked token prefix: %q", got)
			}
		})
	}

	// End-to-end check through DiscoverNodeConfigs on a 501 non-JSON body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = fmt.Fprint(w, strings.Repeat("z", 250)+secret+" tail")
	}))
	defer srv.Close()

	_, err := DiscoverNodeConfigs(context.Background(), conf.ApiConfig{APIHost: srv.URL, Key: secret, NodeID: 1}, []string{"socks5"})
	if err == nil {
		t.Fatal("expected ErrNoNode, got nil")
	}
	if strings.Contains(err.Error(), "tok/en") || strings.Contains(err.Error(), secret) {
		t.Fatalf("DiscoverNodeConfigs leaked token prefix: %v", err)
	}
}

func TestAnyToInt64_DefinedStringTypes(t *testing.T) {
	type customString string
	cases := []struct {
		in   any
		want int64
	}{
		{json.Number("42"), 42},
		{json.Number("5000000000"), 5000000000},
		{customString("99"), 99},
		{customString("not-a-number"), 0},
		{"123", 123},
		{nil, 0},
	}
	for _, tc := range cases {
		if got := anyToInt64(tc.in); got != tc.want {
			t.Fatalf("anyToInt64(%T(%v)) = %d, want %d", tc.in, tc.in, got, tc.want)
		}
	}
}
