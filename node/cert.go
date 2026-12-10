package node

import (
	"fmt"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/certmanager"
	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
	"strings"
)

func (c *Controller) renewCertTask() error {
	tag, _, _ := c.state()
	err := certmanager.Renew(c.CertConfig)
	if err != nil {
		log.WithField("tag", tag).Error("renew cert error: ", err)
		err = fmt.Errorf("certificate renewal: %w", err)
	}
	storeProblem(&c.certProblem, err)
	// A transient authority/provider failure must not stop the periodic task.
	return nil
}

func (c *Controller) requestCert() error { return certmanager.Ensure(c.CertConfig) }

func validCertificatePair(config *conf.CertConfig) error {
	return certmanager.ValidCertificatePair(config)
}

func generateSelfSslCertificate(domain, certPath, keyPath string) error {
	return certmanager.GenerateSelf(domain, certPath, keyPath)
}

func (c *Controller) effectiveCoreType(n *panel.NodeInfo) string {
	if c.Options != nil && strings.TrimSpace(c.Options.Core) != "" && strings.TrimSpace(c.Options.CoreName) == "" {
		return strings.TrimSpace(c.Options.Core)
	}
	if c.server != nil {
		if typed, ok := c.server.(interface {
			CoreType(*panel.NodeInfo, *conf.Options) string
		}); ok {
			if coreType := strings.TrimSpace(typed.CoreType(n, c.Options)); coreType != "" {
				return coreType
			}
		} else if c.Options == nil || strings.TrimSpace(c.Options.Core) == "" {
			return strings.TrimSpace(c.server.Type())
		}
	}
	if c.Options != nil {
		return strings.TrimSpace(c.Options.Core)
	}
	return ""
}

// The standalone TrustTunnel core manages certificates itself; its embedded
// Mihomo listener uses the same certificate lifecycle as other TLS nodes.
func (c *Controller) needsCertificate(n *panel.NodeInfo) bool {
	if n == nil || n.Security != panel.Tls {
		return false
	}
	if !strings.EqualFold(n.Type, "trusttunnel") {
		return true
	}
	return strings.EqualFold(c.effectiveCoreType(n), "mihomo")
}
