package trusttunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"maps"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/file"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/pelletier/go-toml/v2"
)

// ACME issuance may need several network round trips and challenge polls, but
// a stalled wizard must not block V2bX startup or a node update indefinitely.
const wizardTimeout = 5 * time.Minute

// generateConfig delegates the native configuration format to the wizard that
// ships with the endpoint. TrustTunnel takes its certificate from the panel's
// own fields; of the node's CertConfig, only how a Let's Encrypt challenge is
// answered applies (useLocalChallenge).
func (t *TrustTunnel) generateConfig(dir string, p *panel.TrustTunnelNode, metricsPort int, opts *conf.Options) error {
	addr, err := validateNodeParams(dir, p, opts)
	if err != nil {
		return err
	}
	if metricsPort < 1 || metricsPort > 65535 {
		return fmt.Errorf("metrics port must be between 1 and 65535")
	}
	snapshot, err := t.prepareCertificate(dir, p, opts)
	if err != nil {
		return err
	}
	// Issuance and renewal belong to the shared V2bX certificate manager; the
	// endpoint is pointed at its validated snapshot below, after the wizard.
	//
	// 🔴 The wizard itself only ever runs its self-signed branch. Its other two
	// non-interactive branches deadlock in the shipped setup_wizard (TrustTunnel
	// v1.0.41-dm.3): build_with_runtime holds the guard of its parameters'
	// std::sync::Mutex across `if let ... = get_predefined_params().cert_type`,
	// and the provided and letsencrypt helpers lock it again - one thread
	// waiting on itself in futex. 1.9.3 passed `--cert-type provided` on every
	// node, so the wizard sat out wizardTimeout and the endpoint never started
	// (measured on the UK3 node and in the native test, 2026-10-24). The
	// self-signed branch runs after that guard is dropped; the throwaway pair
	// it writes is replaced in hosts.toml before the endpoint reads the file.
	certArgs := []string{"--cert-type", "self-signed"}

	// The native wizard requires at least one client. Its temporary credential
	// must be unpredictable even if generation fails before start replaces it.
	credential, err := bootstrapCredential()
	if err != nil {
		return fmt.Errorf("create wizard credential: %w", err)
	}
	args := []string{
		"-m", "non-interactive",
		"-n", p.Hostname,
		"-a", net.JoinHostPort(addr.String(), strconv.Itoa(p.ServerPort)),
		"-c", credential,
		"--lib-settings", "./vpn.toml",
		"--hosts-settings", "./hosts.toml",
	}
	args = append(args, certArgs...)
	ctx, cancel := context.WithTimeout(context.Background(), wizardTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.binPath(wizardBin), args...)
	cmd.Dir = dir
	// The wizard can echo its arguments, including credentials and private
	// certificate material. Never include stdout or stderr in logs or errors.
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("wizard exceeded its %s timeout", wizardTimeout)
		}
		return fmt.Errorf("wizard failed: %w", err)
	}
	if err := setHostCertificate(filepath.Join(dir, "hosts.toml"), p.Hostname, p.AllowedSNI, snapshot.certPath, snapshot.keyPath); err != nil {
		return err
	}
	// The wizard's own self-signed pair (its DEFAULT_CERTIFICATE_FOLDER, relative
	// to the working directory) is no longer referenced by anything.
	_ = os.RemoveAll(filepath.Join(dir, wizardCertificateDir))

	vpn := filepath.Join(dir, "vpn.toml")
	if err := enableMetrics(vpn, metricsPort); err != nil {
		return err
	}
	if p.HasIPv6 != nil {
		return setTopLevel(vpn, "ipv6_available", strconv.FormatBool(*p.HasIPv6))
	}
	return nil
}

// validateNodeParams rejects what the panel sent before anything is issued or
// written for it, and returns the address the endpoint listens on.
func validateNodeParams(dir string, p *panel.TrustTunnelNode, opts *conf.Options) (netip.Addr, error) {
	if p == nil {
		return netip.Addr{}, fmt.Errorf("missing TrustTunnel parameters")
	}
	if !validEndpointHostname(p.Hostname) {
		return netip.Addr{}, fmt.Errorf("hostname must be a DNS hostname or IP address without a scheme, path, or port")
	}
	if p.ServerPort < 1 || p.ServerPort > 65535 {
		return netip.Addr{}, fmt.Errorf("server_port must be between 1 and 65535")
	}
	listenIP := "::" // The same default as conf.NodeConfig.
	if opts != nil && opts.ListenIP != "" {
		listenIP = opts.ListenIP
	}
	addr, err := netip.ParseAddr(listenIP)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("ListenIP must be a numeric IPv4 or IPv6 address without a zone or port")
	}

	switch p.CertType {
	case "self-signed":
	case "letsencrypt":
		// Reject display names and control characters: this field is an ACME
		// account address, rather than an email message's recipient header.
		email, err := mail.ParseAddress(p.AcmeEmail)
		if err != nil || email.Address != p.AcmeEmail || hasControl(p.AcmeEmail) {
			return netip.Addr{}, fmt.Errorf("letsencrypt requires a valid acme_email address")
		}
	case "provided":
		if strings.TrimSpace(p.CertChainPath) == "" || hasControl(p.CertChainPath) {
			return netip.Addr{}, fmt.Errorf("provided requires a cert_chain_path without control characters")
		}
		if strings.TrimSpace(p.CertKeyPath) == "" || hasControl(p.CertKeyPath) {
			return netip.Addr{}, fmt.Errorf("provided requires a cert_key_path without control characters")
		}
		if err := verifyProvidedCertificate(dir, p); err != nil {
			return netip.Addr{}, err
		}
	default:
		return netip.Addr{}, fmt.Errorf("cert_type must explicitly be self-signed, letsencrypt, or provided")
	}
	return addr, nil
}

// prepareCertificate issues, or confirms, the node's certificate and returns
// the immutable snapshot the endpoint is to be pointed at.
func (t *TrustTunnel) prepareCertificate(dir string, p *panel.TrustTunnelNode, opts *conf.Options) (*certificateSnapshot, error) {
	certificates, err := t.newCertificateLifecycle(dir, p, opts)
	if err != nil {
		return nil, err
	}
	return certificates.prepare()
}

// PrepareNode does a reload's certificate work while the node's previous
// endpoint still serves: AddNode, which follows once that endpoint is retired,
// then finds the certificate in place and asks no authority. Nothing the
// running endpoint reads is touched - a new certificate gets its own source
// and snapshot directories, and hosts.toml is AddNode's to rewrite.
func (t *TrustTunnel) PrepareNode(tag string, info *panel.NodeInfo, opts *conf.Options) error {
	if info == nil || info.TrustTunnel == nil {
		return nil // AddNode reports it
	}
	dir := filepath.Join(t.workDir, sanitizeTag(tag))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("trusttunnel: create dir for %s: %w", tag, err)
	}
	if _, err := validateNodeParams(dir, info.TrustTunnel, opts); err != nil {
		return fmt.Errorf("trusttunnel: configure %s: %w", tag, err)
	}
	if _, err := t.prepareCertificate(dir, info.TrustTunnel, opts); err != nil {
		return fmt.Errorf("trusttunnel: certificate for %s: %w", tag, err)
	}
	return nil
}

func verifyProvidedCertificate(dir string, p *panel.TrustTunnelNode) error {
	resolve := func(path string) string {
		if filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(dir, path)
	}
	pair, err := tls.LoadX509KeyPair(resolve(p.CertChainPath), resolve(p.CertKeyPath))
	if err != nil {
		// PEM parser errors and filesystem errors can include private data or
		// paths. Give the operator the failing contract without echoing either.
		return fmt.Errorf("provided certificate and private key must be readable PEM files and form a matching pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("provided certificate is not a valid X.509 leaf")
	}
	if err := leaf.VerifyHostname(p.Hostname); err != nil {
		return fmt.Errorf("provided certificate does not cover the panel hostname")
	}
	return nil
}

// wizardCertificateDir is where the native wizard's self-signed branch writes
// its pair (DEFAULT_CERTIFICATE_FOLDER in tools/setup_wizard).
const wizardCertificateDir = "certs"

// setHostCertificate points the wizard's one main TLS host at the panel
// hostname and V2bX's managed certificate snapshot, keeping every other
// setting it generated. The host's name must be the panel's: the native
// demultiplexer selects a host by that name or its allowed_sni, and the wizard
// derives it from a certificate subject rather than the requested hostname.
//
// It refuses a TLS name that belongs to no host, so each of the others that
// subscribers present gets a copy of the host. In allowed_sni, a name right
// below the hostname would not work: the endpoint takes its first label for
// credentials.
func setHostCertificate(path, hostname string, others []string, certPath, keyPath string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read generated hosts.toml: %w", err)
	}
	var settings map[string]any
	if err := toml.Unmarshal(raw, &settings); err != nil {
		return fmt.Errorf("wizard generated invalid hosts.toml")
	}
	hosts, ok := settings["main_hosts"].([]any)
	if !ok || len(hosts) != 1 {
		return fmt.Errorf("wizard must generate exactly one main TLS host")
	}
	host, ok := hosts[0].(map[string]any)
	if !ok {
		return fmt.Errorf("wizard generated an invalid main TLS host")
	}
	host["hostname"], host["cert_chain_path"], host["private_key_path"] = hostname, certPath, keyPath
	known := map[string]bool{"": true, hostname: true}
	for _, name := range others {
		if known[name] || hasControl(name) {
			continue
		}
		known[name] = true
		other := maps.Clone(host)
		other["hostname"] = name
		// One name, one host.
		delete(other, "allowed_sni")
		hosts = append(hosts, other)
	}
	settings["main_hosts"] = hosts
	raw, err = toml.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode generated hosts.toml")
	}
	if err := file.WriteAtomic(path, raw, 0o600); err != nil {
		return fmt.Errorf("write generated hosts.toml: %w", err)
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

func validEndpointHostname(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	// A trailing root dot is valid in an otherwise ordinary DNS hostname.
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}
