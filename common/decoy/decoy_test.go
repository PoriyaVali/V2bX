package decoy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func decoyGet(t *testing.T, seed, path string) *http.Response {
	t.Helper()
	d, err := Start(seed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	resp, err := http.Get(d.URL() + path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// Every node's decoy used to send the same ETag: sha256.New().Sum(page)
// appends the hash of NOTHING to the page, and the first 8 bytes of that are
// the page's own "<!DOCTYP". One header value then identified the whole fleet
// to an active prober. Entity tags now identify the actual resource bytes.
func TestDecoy_ETagIdentifiesResourceContent(t *testing.T) {
	seen := map[string]string{}
	entityTag := regexp.MustCompile(`^"[0-9a-f]{32}"$`)
	for _, seed := range []string{"node-a", "node-b", "node-c", "node-d", "node-e", "node-f"} {
		resp := decoyGet(t, seed, "/")
		etag := resp.Header.Get("ETag")
		if !entityTag.MatchString(etag) {
			t.Fatalf("seed %s: invalid entity tag %q", seed, etag)
		}
		if other, dup := seen[etag]; dup {
			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), "<title>") || other == "" {
				t.Fatalf("seed %s: no page", seed)
			}
			t.Fatalf("seeds %s and %s send the same ETag %s", seed, other, etag)
		}
		seen[etag] = seed
	}
}

// Error pages belong to the same site and make no software-version claims.
func TestDecoy_404MatchesSiteAndOmitsSoftwareBanner(t *testing.T) {
	resp := decoyGet(t, "node-a", "/nope")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "404") && !strings.Contains(string(body), "Not Found") {
		t.Fatalf("404 page is missing: %s", body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" || resp.Header.Get("Server") != "" {
		t.Fatalf("inconsistent 404 headers: %v", resp.Header)
	}
}

// A fallback hands the decoy the stream the prober's TLS negotiated. When the
// node offers ALPN h2 - xray's TLS does by default - a browser-like prober
// arrives speaking HTTP/2, and an HTTP/1-only decoy answered it with a 400 no
// web server would send.
func TestDecoy_ServesPriorKnowledgeHTTP2(t *testing.T) {
	d, err := Start("node-h2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &p}}
	resp, err := client.Get(d.URL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<title>") {
		t.Fatalf("h2c GET: %s %d, %d bytes", resp.Proto, resp.StatusCode, len(body))
	}
}

// Hysteria2's masquerade serves the site in-process; it must be the same site
// the node's listener serves, or one host would show two faces.
func TestDecoy_HandlerIsTheSameSite(t *testing.T) {
	title := regexp.MustCompile(`<title>[^<]*</title>`)
	resp := decoyGet(t, "node-a", "/")
	body, _ := io.ReadAll(resp.Body)
	rec := httptest.NewRecorder()
	Handler("node-a").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	// Both serving paths use the same immutable domain profile.
	got, want := title.FindString(rec.Body.String()), title.FindString(string(body))
	if rec.Code != http.StatusOK || want == "" || got != want {
		t.Fatalf("in-process site %q (status %d) differs from the listener's %q", got, rec.Code, want)
	}
}

func TestDecoy_FastStartCloseClosesListener(t *testing.T) {
	for range 50 {
		d, err := Start("fast-close")
		if err != nil {
			t.Fatal(err)
		}
		addr := d.Addr()
		if err := d.Close(); err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
		// Listener must already be closed immediately after Close returns,
		// even if Serve goroutine had not started tracking it yet.
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("listener on %s still accepted connections after Close", addr)
		}
	}
}

func TestDecoy_FleetDiversityPreventsStaticFingerprint(t *testing.T) {
	cssPaths := map[string]struct{}{}
	cssETags := map[string]struct{}{}
	iconPaths := map[string]struct{}{}
	aboutBodies := map[string]struct{}{}
	cssRe := regexp.MustCompile(`rel="stylesheet" href="([^"]+)"`)
	iconRe := regexp.MustCompile(`rel="icon" href="([^"]+)"`)

	for i := 0; i < 16; i++ {
		seed := "fleet-node-" + string(rune('a'+i)) + ".example.test"
		h := Handler(seed)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("seed %s: status %d", seed, rec.Code)
		}
		if rec.Header().Get("Referrer-Policy") == "" {
			t.Fatalf("seed %s: missing Referrer-Policy header", seed)
		}
		body := rec.Body.String()
		cm := cssRe.FindStringSubmatch(body)
		im := iconRe.FindStringSubmatch(body)
		if cm == nil || im == nil {
			t.Fatalf("seed %s: missing stylesheet or icon link", seed)
		}
		cssPaths[cm[1]] = struct{}{}
		iconPaths[im[1]] = struct{}{}

		cssRec := httptest.NewRecorder()
		h.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, cm[1], nil))
		if cssRec.Code != http.StatusOK {
			t.Fatalf("seed %s: css %s returned %d", seed, cm[1], cssRec.Code)
		}
		cssETags[cssRec.Header().Get("ETag")] = struct{}{}

		iconRec := httptest.NewRecorder()
		h.ServeHTTP(iconRec, httptest.NewRequest(http.MethodGet, im[1], nil))
		if iconRec.Code != http.StatusOK {
			t.Fatalf("seed %s: icon %s returned %d", seed, im[1], iconRec.Code)
		}

		aboutRec := httptest.NewRecorder()
		h.ServeHTTP(aboutRec, httptest.NewRequest(http.MethodGet, "/about", nil))
		if aboutRec.Code != http.StatusOK {
			t.Fatalf("seed %s: /about returned %d", seed, aboutRec.Code)
		}
		aboutBodies[aboutRec.Body.String()] = struct{}{}
	}
	if len(cssPaths) < 3 || len(cssETags) < 8 || len(iconPaths) < 2 || len(aboutBodies) < 8 {
		t.Fatalf("insufficient fleet diversity: cssPaths=%d cssETags=%d iconPaths=%d aboutBodies=%d",
			len(cssPaths), len(cssETags), len(iconPaths), len(aboutBodies))
	}
}
