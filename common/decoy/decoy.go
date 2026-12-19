// Package decoy serves static cover sites for supported inbound fallbacks and
// HTTP masquerades. Certificate domains select a stable built-in profile;
// operators can instead supply a dedicated directory of public assets.
// Content is prepared once, and public requests have bounded concurrency and
// rate budgets independent of authenticated proxy traffic.
//
// Loopback fallbacks accept HTTP/1.1 and prior-knowledge HTTP/2. UDP nodes may
// also own a TCP HTTPS listener on their port using the node's certificate.
// Protocol integration remains the caller's responsibility: a cover page does
// not conceal an address, certificate, or TLS/QUIC fingerprint.
package decoy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/tlscert"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/netutil"
)

// Site owns a loopback cover listener and, optionally, a public TLS companion.
type Site struct {
	listener    net.Listener
	server      *http.Server
	addr        string
	once        sync.Once
	mu          sync.Mutex
	closed      bool
	companion   *Site
	connections int
}

// decoyTemplate is one plausible site. Kept intentionally dull: a site with
// nothing to say attracts no follow-up.
type decoyTemplate struct {
	title    string
	tagline  string
	sections []string
	footer   string
}

var decoyTemplates = []decoyTemplate{
	{
		title:   "Aperture Notes",
		tagline: "Field notes on light, film and slow photography.",
		sections: []string{
			"On metering for shadow detail",
			"Developing at home without a darkroom",
			"Why I went back to a fixed lens",
		},
		footer: "Written irregularly. No newsletter, no tracking.",
	},
	{
		title:   "The Proof Kitchen",
		tagline: "Bread, mostly. Occasionally something else.",
		sections: []string{
			"A sourdough starter that survives neglect",
			"Hydration, and why the number lies",
			"Cold ferment: a schedule for people with jobs",
		},
		footer: "Recipes are tested at home, in an ordinary oven.",
	},
	{
		title:   "Ledger & Line",
		tagline: "Small tools for small businesses.",
		sections: []string{
			"Invoices that do not need an account",
			"A stock counter for one shelf",
			"Export everything, always",
		},
		footer: "Independent. Nothing here phones home.",
	},
	{
		title:   "Two Rivers Cycling",
		tagline: "Routes, repairs and weekend rides.",
		sections: []string{
			"A loop that avoids every main road",
			"Truing a wheel with the frame as your gauge",
			"Winter gloves: an unscientific comparison",
		},
		footer: "Ride reports posted when the weather allows.",
	},
	{
		title:   "Quiet Hours Audio",
		tagline: "Listening notes and room acoustics.",
		sections: []string{
			"Treating a room you are not allowed to drill",
			"Why the first reflection matters most",
			"A cheap measurement microphone, tested",
		},
		footer: "No affiliate links. Opinions are stubbornly personal.",
	},
	{
		title:   "Marginalia Press",
		tagline: "A very small publisher of very short books.",
		sections: []string{
			"Our next four titles",
			"Submissions: what we actually read",
			"On printing in runs of two hundred",
		},
		footer: "Set in Georgia. Printed on paper.",
	},
	{
		title:   "Northwind Allotments",
		tagline: "Notes from plot 14.",
		sections: []string{
			"Tomatoes that survived a bad August",
			"Composting when you have no space",
			"A watering rota that nobody follows",
		},
		footer: "Updated whenever there is something to report.",
	},
	{
		title:   "Sable & Co Joinery",
		tagline: "Hand-cut furniture, made to order.",
		sections: []string{
			"A bench that fits through a doorway",
			"Choosing between oak and ash",
			"Lead times and how we quote",
		},
		footer: "Workshop visits by arrangement.",
	},
	{
		title:   "Harbor Tide Log",
		tagline: "Rowing schedules, wind bearings and seasonal water notes.",
		sections: []string{
			"Reading slack water before the morning launch",
			"Oarlock maintenance after salt spray",
			"Autumn fog markers along the outer channel",
		},
		footer: "Kept by the boathouse volunteers.",
	},
	{
		title:   "Kiln & Slip",
		tagline: "Stoneware glazes, firing curves and studio records.",
		sections: []string{
			"Testing iron-rich clay at cone six",
			"Cooling schedules for matte surfaces",
			"Reclaiming trimmings without a pugmill",
		},
		footer: "Studio archive. Open Saturdays by notice.",
	},
	{
		title:   "Calibre Bench",
		tagline: "Mechanical watch servicing and small-parts restoration.",
		sections: []string{
			"Oiling pallet jewels under low magnification",
			"Checking amplitude across six positions",
			"When a worn mainspring is worth replacing",
		},
		footer: "Bench notes from a one-person repair shop.",
	},
	{
		title:   "Cedar & Spruce Luthier",
		tagline: "Acoustic bracing, setup logs and timber seasoning.",
		sections: []string{
			"Tap-tuning a spruce soundboard in winter humidity",
			"Compensating a bone saddle for lighter strings",
			"Shellac french polish over open-pore walnut",
		},
		footer: "Built slowly in small batches.",
	},
	{
		title:   "Mercator Field Index",
		tagline: "Footpath surveys, elevation notes and paper maps.",
		sections: []string{
			"Cross-checking ridge bearings without a signal",
			"Folding waterproof sheets for wet weather",
			"Seasonal stream crossings on the north loop",
		},
		footer: "Survey notes revised each spring.",
	},
	{
		title:   "Foundry & Kerning",
		tagline: "Type specimens, optical sizes and editorial layout.",
		sections: []string{
			"Setting tabular figures in narrow schedules",
			"Spacing small caps so they breathe on screen",
			"Notes on dark-on-light contrast ratios",
		},
		footer: "Independent type studies.",
	},
	{
		title:   "Watershed Almanac",
		tagline: "Local rainfall gauges, soil moisture and creek levels.",
		sections: []string{
			"Calibrating a manual rain gauge after frost",
			"Comparing spring runoff across five dry years",
			"Mulch depth and summer retention measurements",
		},
		footer: "Community observations, recorded weekly.",
	},
	{
		title:   "Hearth & Loom",
		tagline: "Natural dye baths, wool weights and weaving drafts.",
		sections: []string{
			"Mordanting raw fleece at low simmer",
			"Balancing warp tension on a table loom",
			"Colorfastness tests on walnut hulls",
		},
		footer: "Textile notebook. Static pages only.",
	},
}

type decoyPalette struct {
	bg, fg, muted, border, link string
}

type decoyProfile struct {
	tpl          decoyTemplate
	accent       string
	palette      decoyPalette
	fontStack    string
	maxWidth     string
	cssPath      string
	iconPath     string
	navHome      string
	navAbout     string
	layout       int
	iconShape    int
	aboutIdx     int
	proseOffset  int
	cacheControl string
	built        time.Time
}

// pickDecoy derives stable, per-seed visual and structural content from a
// trusted domain or node identity so different servers do not share a static
// HTML/CSS/asset fingerprint while one domain stays consistent across restarts.
func pickDecoy(seed string) decoyProfile {
	sum := sha256.Sum256([]byte(seed))
	pick := func(byteIdx, n int) int {
		return int(sum[byteIdx]) % n
	}
	idx := int(binary.BigEndian.Uint32(sum[0:4]) % uint32(len(decoyTemplates)))
	accents := []string{"#2f4858", "#33658a", "#55606e", "#3d5a54", "#6b4d3b", "#4a4e69", "#2b5848", "#614357"}
	palettes := []decoyPalette{
		{bg: "#faf9f6", fg: "#252b30", muted: "#64696d", border: "#dcdad3", link: "#355c68"},
		{bg: "#ffffff", fg: "#1f2428", muted: "#586069", border: "#e1e4e8", link: "#24577a"},
		{bg: "#f7f8fa", fg: "#22272e", muted: "#5c6670", border: "#d8dee4", link: "#2f5d50"},
		{bg: "#fbfaf5", fg: "#2b2620", muted: "#6c655c", border: "#e3ddd0", link: "#6b4d3b"},
		{bg: "#f5f7f6", fg: "#212b27", muted: "#57655f", border: "#d4ddd8", link: "#2e5a4c"},
		{bg: "#fcfcfd", fg: "#262630", muted: "#616170", border: "#dedee6", link: "#434873"},
	}
	fonts := []string{
		`Georgia,"Times New Roman",serif`,
		`system-ui,-apple-system,"Segoe UI",Roboto,sans-serif`,
		`Charter,"Bitstream Charter","Sitka Text",Cambria,serif`,
		`"Iowan Old Style","Palatino Linotype",Palatino,serif`,
		`ui-sans-serif,-apple-system,BlinkMacSystemFont,sans-serif`,
		`"Helvetica Neue",Helvetica,Arial,sans-serif`,
	}
	widths := []string{"38rem", "42rem", "44rem", "48rem", "50rem"}
	cssPaths := []string{"/assets/site.css", "/static/main.css", "/css/style.css", "/styles/base.css", "/assets/theme.css", "/static/layout.css"}
	iconPaths := []string{"/favicon.svg", "/icon.svg", "/assets/favicon.svg", "/static/icon.svg"}
	navPairs := [][2]string{
		{"Notes", "About"},
		{"Journal", "Info"},
		{"Entries", "Colophon"},
		{"Archive", "About"},
		{"Writing", "Profile"},
		{"Log", "Overview"},
	}
	caches := []string{"public, max-age=300", "public, max-age=600", "public, max-age=1800", "public, max-age=3600"}
	days := int(binary.BigEndian.Uint32(sum[8:12]) % 1461)
	built := time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, days)
	nav := navPairs[pick(15, len(navPairs))]
	return decoyProfile{
		tpl:          decoyTemplates[idx],
		accent:       accents[pick(4, len(accents))],
		palette:      palettes[pick(5, len(palettes))],
		fontStack:    fonts[pick(6, len(fonts))],
		maxWidth:     widths[pick(7, len(widths))],
		cssPath:      cssPaths[pick(12, len(cssPaths))],
		iconPath:     iconPaths[pick(13, len(iconPaths))],
		navHome:      nav[0],
		navAbout:     nav[1],
		layout:       pick(14, 4),
		iconShape:    pick(16, 6),
		aboutIdx:     pick(17, 8),
		proseOffset:  int(sum[18]),
		cacheControl: caches[pick(19, len(caches))],
		built:        built,
	}
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// Handler is the site for seed as an http.Handler, for a server that answers
// unauthenticated requests in-process (Hysteria2's masquerade) instead of
// forwarding a connection to a listener.
func Handler(seed string) http.Handler {
	handler, _ := HandlerWithConfig(seed, nil)
	return handler
}

// Start binds a loopback listener and serves the site. The port is chosen by
// the OS and is reachable only through a core's fallback or HTTP masquerade.
func Start(seed string) (*Site, error) {
	return StartWithConfig(seed, nil)
}

func StartWithConfig(seed string, config *Config) (*Site, error) {
	handler, err := HandlerWithConfig(seed, config)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen decoy: %w", err)
	}
	connections := 128
	if config != nil && config.MaxConnections > 0 {
		connections = config.MaxConnections
	}
	ln = netutil.LimitListener(ln, connections)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	d := &Site{
		listener:    ln,
		addr:        ln.Addr().String(),
		connections: connections,
		server: &http.Server{
			Handler:           handler,
			Protocols:         &protocols,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    32 << 10,
			HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 32, MaxReceiveBufferPerConnection: 64 << 10, MaxReceiveBufferPerStream: 64 << 10},
		},
	}
	go func() {
		if err := d.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.WithField("err", err).Warn("decoy site stopped")
		}
	}()
	log.WithFields(log.Fields{
		"addr": d.addr,
	}).Info("decoy site serving unauthenticated connections")
	return d, nil
}

// StartTLSCompanion serves the same handler on a UDP node's TCP address. It
// shares the public request budget and never replaces an existing TCP service.
func (d *Site) StartTLSCompanion(address, certFile, keyFile string) error {
	return d.StartTLSCompanionForDomain(address, certFile, keyFile, "")
}

func (d *Site) StartTLSCompanionForDomain(address, certFile, keyFile, domain string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.companion != nil {
		return fmt.Errorf("cover site is closed or already has a TLS listener")
	}
	loader, err := tlscert.NewForDomain(certFile, keyFile, domain, time.Second)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	ln = netutil.LimitListener(ln, d.connections)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	server := &http.Server{Handler: d.server.Handler, Protocols: &protocols,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: 32, MaxReceiveBufferPerConnection: 64 << 10, MaxReceiveBufferPerStream: 64 << 10},
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: loader.GetCertificate},
	}
	child := &Site{listener: ln, server: server, addr: ln.Addr().String()}
	d.companion = child
	go func() {
		defer ln.Close()
		if err := server.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			log.WithError(err).Warn("TCP cover site stopped")
		}
	}()
	return nil
}

// Close stops the site. Safe on a nil Site and safe to repeat.
func (d *Site) Close() error {
	if d == nil {
		return nil
	}
	var err error
	d.once.Do(func() {
		d.mu.Lock()
		d.closed = true
		child := d.companion
		d.mu.Unlock()
		serverErr := d.server.Close()
		var lnErr error
		if d.listener != nil {
			if cerr := d.listener.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				lnErr = cerr
			}
		}
		err = errors.Join(serverErr, lnErr, child.Close())
	})
	return err
}

// Addr is the site's loopback address, "127.0.0.1:port".
func (d *Site) Addr() string { return d.addr }

// URL is the site's address as an http URL, for a reverse-proxy masquerade.
func (d *Site) URL() string { return "http://" + d.addr }

// HostPort splits Addr, for a sing-box fallback's ServerOptions.
func (d *Site) HostPort() (string, uint16) {
	host, portStr, err := net.SplitHostPort(d.addr)
	if err != nil {
		return "127.0.0.1", 0
	}
	var port uint16
	_, _ = fmt.Sscan(portStr, &port)
	return host, port
}

// Seed keeps the site stable for a node: same node, same site, restart after
// restart. format.UserTag-style joining keeps it readable in logs.
func Seed(tag string) string {
	return format.UserTag("decoy", tag)
}
