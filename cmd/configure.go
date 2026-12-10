package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/decoy"
	"github.com/PoriyaVali/V2bX/common/file"
	"github.com/PoriyaVali/V2bX/common/tlscert"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/node"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type configureOptions struct {
	panel, nodes, keyEnv, keyFile, output, core, listen                           string
	certMode, certDomain, certFile, keyPath, provider, dnsEnvFile, email, webroot string
	coverRoot, coverTitle                                                         string
	mihomoJLSAddr, mihomoJLSSNI                                                   string
	coverTCP                                                                      bool
	nodeCores                                                                     map[string]string
	detectedNode                                                                  *panel.NodeInfo
	existingCert                                                                  *conf.CertConfig
	certificateFlags                                                              map[string]bool
}

func newConfigureCommand() *cobra.Command {
	o := configureOptions{}
	c := &cobra.Command{Use: "configure", Short: "Build node configuration from the panel | راه‌اندازی خودکار از پنل", Args: cobra.NoArgs}
	f := c.Flags()
	f.StringVar(&o.panel, "panel", "", "Panel URL")
	f.StringVar(&o.nodes, "nodes", "", "Comma-separated type:id entries, e.g. vless:1,mdns:2,hysteria2:3")
	f.StringVar(&o.keyEnv, "api-key-env", "", "Environment variable holding the panel API key")
	f.StringVar(&o.keyFile, "api-key-file", "", "File holding the panel API key")
	f.StringVar(&o.output, "output", "/etc/V2bX/config.json", "Configuration path; existing file is backed up with mode 0600")
	f.StringVar(&o.core, "core", "auto", "Proxy core: auto (protocol/TLS aware), sing, xray, hysteria2, mihomo")
	f.StringToStringVar(&o.nodeCores, "node-cores", nil, "Per-node core overrides, e.g. hysteria2:3=hysteria2,vless:2=xray")
	guided := false
	f.BoolVar(&guided, "guided", false, "Step-by-step wizard: choose mux, node ID and core; detect the remaining settings")
	f.StringVar(&o.mihomoJLSAddr, "mihomo-jls-upstream", "", "ShadowQUIC decoy QUIC host:port (required for managed ShadowQUIC)")
	f.StringVar(&o.mihomoJLSSNI, "mihomo-jls-sni", "", "ShadowQUIC decoy TLS server name")
	f.StringVar(&o.listen, "listen-ip", "::", "Listener IP")
	f.StringVar(&o.certMode, "cert-mode", "auto", "auto (HTTP, or DNS with --dns-provider), http, dns, file")
	f.StringVar(&o.certDomain, "cert-domain", "", "Certificate domain you control; defaults to the node host, never SNI")
	f.StringVar(&o.certFile, "cert-file", "", "Existing certificate path for file mode")
	f.StringVar(&o.keyPath, "key-file", "", "Existing private-key path for file mode")
	f.StringVar(&o.provider, "dns-provider", "", "Lego DNS provider, e.g. cloudflare")
	f.StringVar(&o.dnsEnvFile, "dns-env-file", "", "JSON object containing DNS provider environment values")
	f.StringVar(&o.email, "acme-email", "", "Optional ACME account email")
	f.StringVar(&o.webroot, "http-webroot", "", "Existing web server document root for HTTP-01, avoiding a second port-80 listener")
	f.StringVar(&o.coverRoot, "cover-root", "", "Dedicated public static website directory for supported fallbacks/masquerades")
	f.StringVar(&o.coverTitle, "cover-title", "", "Optional title for the built-in cover site")
	f.BoolVar(&o.coverTCP, "cover-tcp", true, "Serve HTTPS on the TCP port of supported UDP TLS nodes when available")
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		o.certificateFlags = make(map[string]bool)
		for _, name := range []string{"cert-mode", "cert-file", "key-file", "dns-provider", "dns-env-file", "acme-email", "http-webroot"} {
			o.certificateFlags[name] = cmd.Flags().Changed(name)
		}
		if guided && cmd.Flags().Changed("nodes") {
			return fmt.Errorf("use --guided for step-by-step input or --nodes for unattended setup")
		}
		interactive := guided || (!cmd.Flags().Changed("nodes") && o.nodes == "")
		reader := bufio.NewReader(cmd.InOrStdin())
		ask := func(prompt string) (string, error) {
			fmt.Fprint(cmd.OutOrStdout(), prompt)
			line, err := reader.ReadString('\n')
			if err != nil && !(err == io.EOF && len(line) > 0) {
				return "", fmt.Errorf("input required: %s", prompt)
			}
			return strings.TrimSpace(line), nil
		}
		var key string
		var err error
		if o.keyEnv != "" && o.keyFile != "" {
			return fmt.Errorf("choose either --api-key-env or --api-key-file")
		}
		if o.keyEnv != "" {
			key = os.Getenv(o.keyEnv)
		}
		if o.keyFile != "" {
			data, readErr := os.ReadFile(o.keyFile)
			if readErr != nil {
				return readErr
			}
			key = strings.TrimSpace(string(data))
		}
		if interactive {
			fmt.Fprintln(cmd.OutOrStdout(), "V2bX Config Wizard | راهنمای ساخت تنظیمات")
			fmt.Fprintln(cmd.OutOrStdout(), "Existing configuration is replaced only after all nodes are confirmed; backup: config.json.bak | ذخیره پس از تأیید نودها، همراه نسخه پشتیبان")
			if o.panel == "" {
				if o.panel, err = ask("Panel URL | آدرس پنل: "); err != nil {
					return err
				}
			}
			if key == "" {
				if input, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(input.Fd())) {
					fmt.Fprint(cmd.OutOrStdout(), "API key | کلید API: ")
					secret, readErr := term.ReadPassword(int(input.Fd()))
					fmt.Fprintln(cmd.OutOrStdout())
					if readErr != nil {
						return readErr
					}
					key = string(secret)
				} else if key, err = ask("API key: "); err != nil {
					return err
				}
			}
		}
		if o.output, err = filepath.Abs(o.output); err != nil {
			return err
		}
		if o.coverRoot != "" {
			if o.coverRoot, err = filepath.Abs(o.coverRoot); err != nil {
				return err
			}
		}
		if o.certFile != "" {
			if o.certFile, err = filepath.Abs(o.certFile); err != nil {
				return err
			}
		}
		if o.keyPath != "" {
			if o.keyPath, err = filepath.Abs(o.keyPath); err != nil {
				return err
			}
		}
		if o.webroot != "" {
			if o.webroot, err = filepath.Abs(o.webroot); err != nil {
				return err
			}
		}
		var config map[string]any
		var summaries []string
		if interactive {
			config, summaries, err = guidedPanelConfig(cmd, o, strings.TrimSpace(key), reader)
		} else {
			config, summaries, err = buildPanelConfig(o, strings.TrimSpace(key), nil)
		}
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(config, "", "  ")
		if err != nil {
			return err
		}
		// Round-trip through the runtime parser before touching the old config.
		parsed := conf.New()
		if err := json.Unmarshal(data, parsed); err != nil {
			return fmt.Errorf("validate generated configuration: %w", err)
		}
		if err := parsed.ShieldConfig.Validate(); err != nil {
			return fmt.Errorf("validate generated configuration: %w", err)
		}
		if err := conf.ValidateCertificatePaths(parsed.NodeConfig); err != nil {
			return fmt.Errorf("validate generated configuration: %w", err)
		}
		if err := savePanelConfig(o.output, append(data, '\n')); err != nil {
			return err
		}
		for _, line := range summaries {
			fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Saved | ذخیره شد: %s (0600)\n", o.output)
		fmt.Fprintln(cmd.OutOrStdout(), "Restart to apply | اعمال تغییرات: v2bx restart")
		return nil
	}
	return c
}

func init() { command.AddCommand(newConfigureCommand()) }

func validateSetupPanel(panelURL, key string) error {
	u, err := url.Parse(panelURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("provide an http(s) panel URL without credentials or query parameters")
	}
	if key == "" {
		return fmt.Errorf("panel API key is required")
	}
	return nil
}

func buildPanelConfig(o configureOptions, key string, askDomain func(string) (string, error)) (map[string]any, []string, error) {
	if err := validateSetupPanel(o.panel, key); err != nil {
		return nil, nil, err
	}
	if net.ParseIP(o.listen) == nil {
		return nil, nil, fmt.Errorf("invalid listen IP")
	}
	if !validSetupCore(o.core) {
		return nil, nil, fmt.Errorf("unsupported core")
	}
	mode := o.certMode
	if o.existingCert != nil {
		mode = o.existingCert.CertMode
		o.provider = o.existingCert.Provider
	}
	if mode == "auto" {
		mode = "http"
		if o.provider != "" {
			mode = "dns"
		}
	}
	if mode != "http" && mode != "dns" && mode != "file" {
		return nil, nil, fmt.Errorf("use http, dns or file certificates")
	}
	if mode == "dns" && o.provider == "" {
		return nil, nil, fmt.Errorf("DNS certificates require --dns-provider")
	}
	var dnsEnv map[string]string
	if o.dnsEnvFile != "" {
		data, err := os.ReadFile(o.dnsEnvFile)
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(data, &dnsEnv); err != nil {
			return nil, nil, fmt.Errorf("DNS environment file must contain a JSON string object")
		}
	}
	var nodes, cores []map[string]any
	cover := &decoy.Config{Root: o.coverRoot, Title: o.coverTitle, ServeTCP: &o.coverTCP}
	if o.coverRoot != "" || o.coverTitle != "" {
		if _, err := decoy.HandlerWithConfig("setup-validation", cover); err != nil {
			return nil, nil, err
		}
	}
	var summaries []string
	seenCores, seenNodes := map[string]bool{}, map[string]bool{}
	unusedOverrides := make(map[string]bool, len(o.nodeCores))
	for label := range o.nodeCores {
		unusedOverrides[label] = true
	}
	for _, entry := range strings.Split(o.nodes, ",") {
		parts := strings.Split(strings.TrimSpace(entry), ":")
		if len(parts) != 2 {
			return nil, nil, fmt.Errorf("nodes must use type:id, e.g. vless:1,mdns:2")
		}
		id, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || id < 1 {
			return nil, nil, fmt.Errorf("node ID must be positive")
		}
		apiConfig := conf.ApiConfig{APIHost: strings.TrimRight(o.panel, "/"), Key: key, NodeType: strings.TrimSpace(parts[0]), NodeID: id, Timeout: 10}
		info := o.detectedNode
		if info == nil {
			client, err := panel.New(&apiConfig)
			if err != nil {
				return nil, nil, err
			}
			info, err = client.GetNodeInfo()
			if err != nil {
				return nil, nil, fmt.Errorf("read node %s: %w", entry, err)
			}
		} else if info.Id != id || info.Type != apiConfig.NodeType {
			return nil, nil, fmt.Errorf("detected node does not match the selected node")
		}
		if info == nil || info.Common == nil || info.Common.ServerPort < 1 || info.Common.ServerPort > 65535 {
			return nil, nil, fmt.Errorf("node %s: panel must return a complete configuration with a valid server port", entry)
		}
		label := fmt.Sprintf("%s:%d", info.Type, id)
		if seenNodes[label] {
			return nil, nil, fmt.Errorf("duplicate node %s", label)
		}
		seenNodes[label] = true
		core := o.core
		if override, ok := o.nodeCores[label]; ok {
			core = override
			delete(unusedOverrides, label)
		}
		if !validSetupCore(core) {
			return nil, nil, fmt.Errorf("unsupported core for %s", label)
		}
		core = resolveSetupCore(core, info)
		if err := validateSetupCore(core, info); err != nil {
			return nil, nil, err
		}
		if !seenCores[core] {
			cores = append(cores, map[string]any{"Type": core})
			seenCores[core] = true
		}
		nodeConfig := map[string]any{"Core": core, "ApiHost": apiConfig.APIHost, "ApiKey": key, "NodeType": info.Type, "NodeID": id, "Timeout": 30, "ListenIP": o.listen}
		if o.coverRoot != "" || o.coverTitle != "" || !o.coverTCP {
			nodeConfig["Decoy"] = cover
		}
		if core == "mihomo" && info.Type == "shadowquic" {
			if o.mihomoJLSAddr == "" {
				return nil, nil, fmt.Errorf("ShadowQUIC requires --mihomo-jls-upstream with a real QUIC endpoint")
			}
			if _, _, err := net.SplitHostPort(o.mihomoJLSAddr); err != nil {
				return nil, nil, fmt.Errorf("invalid --mihomo-jls-upstream")
			}
			nodeConfig["MihomoOptions"] = map[string]any{"JLSUpstream": map[string]string{"Addr": o.mihomoJLSAddr, "SNI": o.mihomoJLSSNI}}
		}
		certSummary := "certificate not required"
		if info.Security == panel.Tls && (info.Type != "trusttunnel" || core == "mihomo") {
			domain := o.certDomain
			if domain == "" && o.existingCert != nil {
				domain = o.existingCert.CertDomain
			}
			if domain == "" {
				domain = panelCertificateDomain(info)
			}
			domain, err = setupCertificateDomain(domain, mode)
			if err != nil && askDomain != nil {
				domain, err = askDomain(label)
				if err == nil {
					domain, err = setupCertificateDomain(domain, mode)
				}
			}
			if err != nil {
				return nil, nil, fmt.Errorf("%s: no valid certificate domain; set the node host to a domain you control or use --cert-domain (SNI is not a certificate issuance domain)", label)
			}
			cert := conf.CertConfig{CertMode: mode, CertDomain: domain, Email: o.email, Provider: o.provider, DNSEnv: dnsEnv,
				AccountDir: filepath.Join(filepath.Dir(o.output), "certs", "accounts"), HTTPWebRoot: o.webroot,
				CertFile: filepath.Join(filepath.Dir(o.output), "certs", domain, "fullchain.pem"), KeyFile: filepath.Join(filepath.Dir(o.output), "certs", domain, "private.key")}
			if o.existingCert != nil {
				cert = retargetSetupCertificate(*o.existingCert, domain, o.output)
				if o.dnsEnvFile != "" {
					cert.DNSEnv = dnsEnv
				}
			}
			if cert.CertMode != "dns" {
				cert.Provider = ""
				cert.DNSEnv = nil
			}
			if cert.CertMode != "http" {
				cert.HTTPWebRoot = ""
			}
			if mode == "file" {
				if o.existingCert == nil && (o.certFile == "" || o.keyPath == "") {
					return nil, nil, fmt.Errorf("file mode requires --cert-file and --key-file")
				}
				if o.existingCert == nil {
					cert.CertFile, cert.KeyFile = o.certFile, o.keyPath
				}
				loader, err := tlscert.New(cert.CertFile, cert.KeyFile, time.Minute)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: invalid certificate files: %w", label, err)
				}
				pair, _ := loader.GetCertificate(nil)
				if pair.Leaf != nil {
					if err := pair.Leaf.VerifyHostname(domain); err != nil {
						return nil, nil, fmt.Errorf("%s: certificate does not cover the node hostname", label)
					}
				}
			} else {
				// Constructor validation is local; issuing is deferred to startup.
				if _, err := node.NewLego(&cert); err != nil {
					return nil, nil, fmt.Errorf("%s: %w", label, err)
				}
			}
			nodeConfig["CertConfig"] = cert
			certSummary = "TLS; certificate domain=" + domain + " (" + mode + ")"
			if sni := panelTLSName(info); sni != "" && !sameSetupDomain(sni, domain) {
				certSummary += "; panel SNI=" + sni + "; the client's verification name must be covered by the certificate"
			}
		} else if info.Type == "trusttunnel" {
			certSummary = "certificate managed by TrustTunnel using panel settings"
		}
		nodes = append(nodes, nodeConfig)
		summaries = append(summaries, label+" -> "+core+"; "+certSummary)
	}
	if len(unusedOverrides) > 0 {
		return nil, nil, fmt.Errorf("--node-cores contains a node not selected by --nodes")
	}
	return map[string]any{"Log": map[string]string{"Level": "info", "Output": ""}, "Cores": cores, "Nodes": nodes}, summaries, nil
}

func setupCertificateDomain(value, mode string) (string, error) {
	value = strings.TrimSpace(value)
	if mode == "file" {
		if ip := net.ParseIP(value); ip != nil {
			return ip.String(), nil
		}
	}
	return tlscert.Domain(value)
}

func savePanelConfig(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	previous, err := os.ReadFile(path)
	if err == nil {
		if err := file.WriteAtomic(path+".bak", previous, 0600); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return file.WriteAtomic(path, data, 0600)
}
