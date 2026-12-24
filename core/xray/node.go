package xray

import (
	"context"
	"errors"
	"fmt"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/decoy"
	"github.com/PoriyaVali/V2bX/common/sockopt"
	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
)

type DNSConfig struct {
	Servers []interface{} `json:"servers"`
	Tag     string        `json:"tag"`
}

func (c *Xray) AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error {
	if config == nil || config.XrayOptions == nil {
		return fmt.Errorf("xray: node %s options are missing", tag)
	}
	if info == nil {
		return fmt.Errorf("xray: node %s info is missing", tag)
	}
	// Under the users lock, which GetUserTrafficSlice holds while it reads this
	// map: one node's reload writing it while another node's report read it
	// could end the process with "concurrent map read and map write".
	c.users.mapLock.Lock()
	c.nodeReportMinTrafficBytes[tag] = config.ReportMinTraffic * 1024
	c.users.mapLock.Unlock()
	if n := config.XrayOptions.NotSentLowat(info.SharesConnections()); n > 0 && sockopt.NotSentLowat() {
		c.dispatcher.NotSentLowat.Store(tag, n)
	} else {
		c.dispatcher.NotSentLowat.Delete(tag)
	}
	err := updateDNSConfig(info)
	if err != nil {
		return fmt.Errorf("build dns error: %s", err)
	}
	// A stranger who completes this node's TLS handshake and is not a user -
	// an active prober - is answered by the node's decoy site rather than a
	// closed socket. Losing the disguise must not cost every user the node, so
	// a site that cannot start is logged and the node comes up without it.
	var decoyAddr string
	if wantsDecoy(config, info) {
		if d, derr := decoy.StartWithConfig(config.DecoyIdentity(tag), config.Decoy); derr != nil {
			if config.Decoy != nil {
				return fmt.Errorf("configure cover site: %w", derr)
			}
			log.WithField("err", derr).Warn("decoy site unavailable; unauthenticated connections will be closed")
		} else {
			decoyAddr = d.Addr()
			c.setDecoy(tag, d)
		}
	}
	inboundConfig, err := buildInboundWithDecoy(config, info, tag, decoyAddr)
	if err != nil {
		c.setDecoy(tag, nil)
		return fmt.Errorf("build inbound error: %s", err)
	}
	err = c.addInbound(inboundConfig)
	if err != nil {
		c.setDecoy(tag, nil)
		return fmt.Errorf("add inbound error: %s", err)
	}
	outBoundConfig, err := buildOutbound(config, tag, c.allowPrivate)
	if err != nil {
		_ = c.removeInbound(tag)
		c.setDecoy(tag, nil)
		return fmt.Errorf("build outbound error: %s", err)
	}
	err = c.addOutbound(outBoundConfig)
	if err != nil {
		_ = c.removeInbound(tag)
		c.setDecoy(tag, nil)
		return fmt.Errorf("add outbound error: %s", err)
	}
	c.addRouteRules(tag, info.RouteRules)
	return nil
}

func (c *Xray) addInbound(config *core.InboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.Server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.ihm.AddHandler(context.Background(), handler); err != nil {
		return err
	}
	return nil
}

func (c *Xray) addOutbound(config *core.OutboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.Server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(outbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.ohm.AddHandler(context.Background(), handler); err != nil {
		return err
	}
	return nil
}

// setDecoy records d as tag's decoy site, closing the one it replaces; nil
// just closes it.
func (c *Xray) setDecoy(tag string, d *decoy.Site) {
	c.decoysMu.Lock()
	defer c.decoysMu.Unlock()
	if old := c.decoys[tag]; old != nil && old != d {
		_ = old.Close()
	}
	if d == nil {
		delete(c.decoys, tag)
		return
	}
	c.decoys[tag] = d
}

func (c *Xray) DelNode(tag string) error {
	_, err := c.teardownNode(tag, false)
	return err
}

func (c *Xray) RetireNode(tag string) ([]panel.UserTraffic, error) {
	return c.teardownNode(tag, true)
}

func (c *Xray) teardownNode(tag string, drainTraffic bool) ([]panel.UserTraffic, error) {
	if c.dispatcher != nil {
		c.dispatcher.NotSentLowat.Delete(tag)
	}
	c.removeRouteRules(tag)

	var errs []error
	if err := c.removeInbound(tag); err != nil {
		errs = append(errs, fmt.Errorf("remove in error: %w", err))
	}
	// Closed even when the removal failed: at worst a stranger then meets a
	// closed socket, as before the site existed, and adding the node again
	// starts a new one.
	c.setDecoy(tag, nil)
	if err := c.removeOutbound(tag); err != nil {
		errs = append(errs, fmt.Errorf("remove out error: %w", err))
	}

	c.users.mapLock.RLock()
	emails := make([]string, 0, len(c.users.nodeUsers[tag]))
	for email := range c.users.nodeUsers[tag] {
		emails = append(emails, email)
	}
	c.users.mapLock.RUnlock()

	if c.dispatcher != nil {
		for _, email := range emails {
			c.dispatcher.RevokeUser(email)
		}
	}

	c.users.mapLock.Lock()
	var traffic []panel.UserTraffic
	if c.dispatcher != nil {
		if v, ok := c.dispatcher.Counter.LoadAndDelete(tag); ok && drainTraffic {
			tc := v.(*counter.TrafficCounter)
			tc.Counters.Range(func(key, value interface{}) bool {
				email := key.(string)
				if uid := c.users.uidMap[email]; uid != 0 {
					c.users.departedOf(tag).Keep(uid, value.(*counter.TrafficStorage))
				}
				return true
			})
		}
	}
	if drainTraffic {
		for _, d := range c.users.departedOf(tag).Take(true) {
			traffic = append(traffic, panel.UserTraffic{UID: d.UID, Upload: d.Upload, Download: d.Download})
		}
	}
	for email := range c.users.nodeUsers[tag] {
		delete(c.users.uidMap, email)
	}
	delete(c.users.nodeUsers, tag)
	delete(c.nodeReportMinTrafficBytes, tag)
	c.users.deleteDeparted(tag)
	c.users.mapLock.Unlock()

	return traffic, errors.Join(errs...)
}

func (c *Xray) removeInbound(tag string) error {
	return c.ihm.RemoveHandler(context.Background(), tag)
}

func (c *Xray) removeOutbound(tag string) error {
	err := c.ohm.RemoveHandler(context.Background(), tag)
	return err
}
