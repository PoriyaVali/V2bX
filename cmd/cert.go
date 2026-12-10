package cmd

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
	"github.com/spf13/cobra"
)

const certDir = "/etc/V2bX"

var certCommand = cobra.Command{
	Use:   "cert",
	Short: "Show TLS certificate expiry for all domains | نمایش انقضای گواهی دامنه‌ها",
	Run: func(_ *cobra.Command, _ []string) {
		showCerts()
	},
}

func init() {
	command.AddCommand(&certCommand)
}

type certCandidate struct {
	path   string
	domain string
}

type certInfo struct {
	domain   string
	path     string
	notAfter time.Time
	daysLeft int
	err      error
}

func showCerts() {
	renderCerts(os.Stdout, certDir, configPath, time.Now())
}

func renderCerts(out io.Writer, baseDir, cfgPath string, now time.Time) {
	candidates := discoverCertCandidates(baseDir, cfgPath)
	if len(candidates) == 0 {
		fmt.Fprintln(out, Warn("No certificates found | گواهی‌ای یافت نشد در ", baseDir))
		fmt.Fprintf(out, "  (ACME certs appear here after a node with cert mode http/dns starts)\n")
		return
	}

	infos := inspectCerts(candidates, now)

	fmt.Fprintf(out, "%-32s %-12s %-10s %s\n", "Domain | دامنه", "Expires", "Days Left", "Status")
	fmt.Fprintln(out, strings.Repeat("-", 72))
	for _, ci := range infos {
		if ci.err != nil {
			fmt.Fprintf(out, "%-32s %s\n", ci.domain, Err("parse error: ", ci.err))
			continue
		}
		status := certStatus(ci, now)
		fmt.Fprintf(out, "%-32s %-12s %-10d %s\n",
			ci.domain, ci.notAfter.Format("2006-01-02"), ci.daysLeft, status)
	}
	fmt.Fprintf(out, "\n%sV2bX auto-renews certs when under 30 days left (checked every 6h).%s\n", yellow, plain)
}

func discoverCertCandidates(baseDir, cfgPath string) []certCandidate {
	var candidates []certCandidate
	seen := make(map[string]bool)
	add := func(path, domain string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		cleaned := filepath.Clean(path)
		if seen[cleaned] {
			return
		}
		seen[cleaned] = true
		candidates = append(candidates, certCandidate{path: cleaned, domain: strings.TrimSpace(domain)})
	}

	// (a) Configured node certificates from config.json
	for _, c := range loadConfigCerts(cfgPath) {
		add(c.path, c.domain)
	}

	// (b) Managed ACME certificates under <baseDir>/certs/*/fullchain.pem
	if managed, err := filepath.Glob(filepath.Join(baseDir, "certs", "*", "fullchain.pem")); err == nil {
		for _, p := range managed {
			add(p, filepath.Base(filepath.Dir(p)))
		}
	}

	// (c) Legacy certificates under <baseDir>/*.cer
	if legacy, err := filepath.Glob(filepath.Join(baseDir, "*.cer")); err == nil {
		for _, p := range legacy {
			add(p, strings.TrimSuffix(filepath.Base(p), ".cer"))
		}
	}

	return candidates
}

func loadConfigCerts(cfgPath string) []certCandidate {
	if cfgPath == "" {
		return nil
	}
	c := conf.New()
	if err := c.LoadFromPath(cfgPath); err == nil {
		var out []certCandidate
		for i := range c.NodeConfig {
			cc := c.NodeConfig[i].Options.CertConfig
			if cc == nil || cc.CertMode == "" || cc.CertMode == "none" {
				continue
			}
			copy := *cc
			copy.ExpandPaths()
			if copy.CertFile != "" {
				out = append(out, certCandidate{path: copy.CertFile, domain: copy.CertDomain})
			}
		}
		return out
	}

	// Fallback if config fails non-cert validation (e.g., shield or path conflict)
	f, err := os.Open(cfgPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var raw struct {
		Nodes []struct {
			CertConfig *conf.CertConfig
			Options    struct{ CertConfig *conf.CertConfig }
		}
	}
	if json.NewDecoder(io.LimitReader(f, 2<<20)).Decode(&raw) != nil {
		return nil
	}
	var out []certCandidate
	for _, n := range raw.Nodes {
		cc := n.CertConfig
		if n.Options.CertConfig != nil {
			cc = n.Options.CertConfig
		}
		if cc == nil || cc.CertMode == "" || cc.CertMode == "none" {
			continue
		}
		copy := *cc
		copy.ExpandPaths()
		if copy.CertFile != "" {
			out = append(out, certCandidate{path: copy.CertFile, domain: copy.CertDomain})
		}
	}
	return out
}

func inspectCerts(candidates []certCandidate, now time.Time) []certInfo {
	infos := make([]certInfo, 0, len(candidates))
	for _, cand := range candidates {
		ci := certInfo{
			path:   cand.path,
			domain: certDisplayDomain(nil, cand.path, cand.domain),
		}
		data, err := os.ReadFile(cand.path)
		if err != nil {
			ci.err = err
		} else if cert, perr := parseLeafCert(data); perr != nil {
			ci.err = perr
		} else {
			ci.domain = certDisplayDomain(cert, cand.path, cand.domain)
			ci.notAfter = cert.NotAfter
			ci.daysLeft = int(cert.NotAfter.Sub(now).Hours() / 24)
		}
		infos = append(infos, ci)
	}

	// Most urgent first (earliest expiry first, errors sink to the bottom).
	sort.Slice(infos, func(i, j int) bool {
		if (infos[i].err == nil) != (infos[j].err == nil) {
			return infos[i].err == nil
		}
		if !infos[i].notAfter.Equal(infos[j].notAfter) {
			return infos[i].notAfter.Before(infos[j].notAfter)
		}
		return infos[i].domain < infos[j].domain
	})

	return infos
}

func certDisplayDomain(cert *x509.Certificate, path, fallbackDomain string) string {
	if cert != nil {
		for _, dnsName := range cert.DNSNames {
			if name := strings.TrimSpace(dnsName); name != "" {
				return name
			}
		}
		if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
			return cn
		}
		if len(cert.IPAddresses) > 0 {
			return cert.IPAddresses[0].String()
		}
	}
	if d := strings.TrimSpace(fallbackDomain); d != "" {
		return d
	}
	base := filepath.Base(path)
	if base == "fullchain.pem" {
		if parent := filepath.Base(filepath.Dir(path)); parent != "" && parent != "." && parent != string(filepath.Separator) {
			return parent
		}
	}
	return strings.TrimSuffix(base, filepath.Ext(base))
}

func certStatus(ci certInfo, now time.Time) string {
	switch {
	case now.After(ci.notAfter):
		return Err("EXPIRED | منقضی")
	case ci.daysLeft <= 30:
		return Warn("Renew soon | تمدید نزدیک")
	default:
		return Ok("OK")
	}
}

// parseLeafCert returns the first CERTIFICATE block (the leaf) from a PEM file.
func parseLeafCert(pemData []byte) (*x509.Certificate, error) {
	for {
		block, rest := pem.Decode(pemData)
		if block == nil {
			return nil, fmt.Errorf("no certificate block found")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
		pemData = rest
	}
}
