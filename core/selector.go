package core

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
)

type Selector struct {
	cores map[string]Core
	// order lists the cores' keys as the config lists them, so every walk over
	// the cores - and above all the choice of core for a node - is the same
	// on every run.
	order []string
	nodes sync.Map
}

func NewSelector(c []conf.CoreConfig) (selected Core, err error) {
	cs := make(map[string]Core, len(c))
	order := make([]string, 0, len(c))
	defer func() {
		if err != nil {
			for i := len(order) - 1; i >= 0; i-- {
				if closeErr := cs[order[i]].Close(); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("close core %q after failed construction: %w", order[i], closeErr))
				}
			}
		}
	}()
	for _, t := range c {
		key := t.Type
		if t.Name != "" {
			key = t.Name
		}
		if _, dup := cs[key]; dup {
			return nil, fmt.Errorf("duplicate core name %q", key)
		}
		f, ok := cores[strings.ToLower(t.Type)]
		if !ok {
			return nil, errors.New("unknown core type: " + t.Type)
		}
		core1, err := f(&t)
		if err != nil {
			return nil, err
		}
		if core1 == nil {
			return nil, fmt.Errorf("core %q returned no instance", key)
		}
		order = append(order, key)
		cs[key] = core1
	}
	return &Selector{
		cores: cs,
		order: order,
	}, nil
}

func (s *Selector) Start() error {
	for _, name := range s.order {
		err := s.cores[name].Start()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Selector) Close() error {
	var errs []error
	for _, name := range s.order {
		if err := s.cores[name].Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func isSupported(protocol string, protocols []string) bool {
	for i := range protocols {
		if protocol == protocols[i] {
			return true
		}
	}
	return false
}

// pick is the core AddNode places a node on. It only reads: placing and
// pinning the choice is AddNode's.
func (s *Selector) pick(info *panel.NodeInfo, option *conf.Options) Core {
	if option == nil {
		return nil
	}
	if len(option.CoreName) > 0 {
		// use name to select core
		return s.cores[option.CoreName]
	}
	// use type to select core: the first one in config order that fits.
	// This ranged over a map and kept the LAST match, so when two cores
	// could serve the protocol the node landed on either at random.
	for _, name := range s.order {
		c := s.cores[name]
		if len(option.Core) == 0 {
			if info == nil || !isSupported(info.Type, c.Protocols()) {
				continue
			}
		} else if option.Core != c.Type() {
			continue
		}
		return c
	}
	return nil
}

// CoreType returns the type of the core AddNode would place this node on, or ""
// when no configured core serves it.
func (s *Selector) CoreType(info *panel.NodeInfo, option *conf.Options) string {
	if c := s.pick(info, option); c != nil {
		return c.Type()
	}
	return ""
}

// PrepareNode runs the preparation of the core AddNode would place this node
// on, if that core has any. A node no core serves is AddNode's to report.
func (s *Selector) PrepareNode(tag string, info *panel.NodeInfo, option *conf.Options) error {
	if p, ok := s.pick(info, option).(NodePreparer); ok {
		return p.PrepareNode(tag, info, option)
	}
	return nil
}

func (s *Selector) AddNode(tag string, info *panel.NodeInfo, option *conf.Options) error {
	core := s.pick(info, option)
	if core == nil {
		return errors.New("the node type is not support")
	}
	if len(option.Core) == 0 {
		// First placement of this node: parse its options for the core it
		// landed on.
		raw := option.RawOptions
		if len(raw) == 0 {
			raw = []byte("{}")
		}
		option.Core = core.Type()
		err := option.UnmarshalJSON(raw)
		if err != nil {
			option.Core = ""
			return fmt.Errorf("unmarshal option error: %s", err)
		}
		option.RawOptions = nil
		// Pin the choice. UnmarshalJSON clears Core for a core that has no
		// options of its own (mdns, trusttunnel); with RawOptions already
		// consumed, the next AddNode - every reload of the node - then tried
		// to parse nothing, failed, and the node never came back.
		option.Core = core.Type()
	}
	err := core.AddNode(tag, info, option)
	if err != nil {
		return err
	}
	s.nodes.Store(tag, core)
	warnRulesNotEnforced(tag, core.Type(), info)
	return nil
}

// warnRulesNotEnforced says so when a node carries panel rules its core does
// not apply. The blocking rules are enforced where connections are routed
// through the limiter - the xray, sing and Mihomo cores (Mihomo refuses a
// node with route rules) - and the per-node outbounds by xray alone (sing
// warns for those itself). The hysteria2 core's destination guard applies
// the domain, address and port rules and a UDP block, but no other protocol
// rule: it does not sniff. Without this an operator had no way to learn that
// a rule set in the panel did nothing on this node.
func warnRulesNotEnforced(tag, coreType string, info *panel.NodeInfo) {
	if coreType == "xray" || coreType == "sing" || coreType == "mihomo" {
		return
	}
	r := info.Rules
	blocking := len(r.Regexp) + len(r.Domain) + len(r.Protocol) + len(r.IP) + len(r.Port)
	if coreType == "hysteria2" {
		// It warned for every rule, after its guard came to apply them.
		blocking = 0
		for _, p := range r.Protocol {
			if p != "udp" {
				blocking++
			}
		}
	}
	if blocking == 0 && len(info.RouteRules) == 0 {
		return
	}
	message := "The panel's route rules are not applied by this core; they take effect on xray (all of them) and sing (blocking only)"
	if coreType == "hysteria2" {
		message = "This core applies the panel's domain, address and port rules and a UDP block, but not its other protocol rules or its outbound routes; they take effect on xray (all of them) and sing (blocking only)"
	}
	log.WithFields(log.Fields{
		"tag":         tag,
		"core":        coreType,
		"block_rules": blocking,
		"route_rules": len(info.RouteRules),
	}).Warn(message)
}

func (s *Selector) DelNode(tag string) error {
	if t, e := s.nodes.Load(tag); e {
		err := t.(Core).DelNode(tag)
		if err != nil {
			return err
		}
		s.nodes.Delete(tag)
		return nil
	}
	return errors.New("the node is not have")
}

// Capture the owning core before removing the selector entry. A post-close
// read through GetUserTrafficSlice would otherwise have no route to it.
func (s *Selector) RetireNode(tag string) ([]panel.UserTraffic, error) {
	value, found := s.nodes.Load(tag)
	if !found {
		return nil, errors.New("the node is not have")
	}
	owner := value.(Core)
	var traffic []panel.UserTraffic
	var err error
	if retiring, ok := owner.(NodeRetirer); ok {
		traffic, err = retiring.RetireNode(tag)
	} else {
		var readErr error
		traffic, readErr = owner.GetUserTrafficSlice(tag, true)
		if readErr != nil {
			log.WithField("tag", tag).WithError(readErr).Warn("Read final user traffic failed")
		}
		err = owner.DelNode(tag)
	}
	if err == nil {
		s.nodes.CompareAndDelete(tag, owner)
	}
	return traffic, err
}

func (s *Selector) AddUsers(p *AddUsersParams) (added int, err error) {
	t, e := s.nodes.Load(p.Tag)
	if !e {
		return 0, errors.New("the node is not have")
	}
	return t.(Core).AddUsers(p)
}

func (s *Selector) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	t, e := s.nodes.Load(tag)
	if !e {
		return nil, errors.New("the node is not have")
	}
	return t.(Core).GetUserTrafficSlice(tag, reset)
}

// GetDeviceTrafficSlice forwards to whichever core owns the tag, for the cores
// that can answer it.
//
// This forwarding is load-bearing rather than tidy: a node running more than one
// core - "Core Selector(sing mdns)" in the startup log, which is every node here
// - hands the controller a *Selector, not the core itself. The caller reaches
// this through a type assertion, so without this method the assertion simply
// fails and per-device traffic goes unused: no error, no log, the online report
// quietly keeps its old per-user behaviour. Cores that do not implement it (xray,
// hysteria2, mdns) return nil, and the caller falls back the same way.
func (s *Selector) GetDeviceTrafficSlice(tag string, reset bool) (map[int]map[string]int64, error) {
	t, e := s.nodes.Load(tag)
	if !e {
		return nil, errors.New("the node is not have")
	}
	dp, ok := t.(interface {
		GetDeviceTrafficSlice(tag string, reset bool) (map[int]map[string]int64, error)
	})
	if !ok {
		return nil, nil
	}
	return dp.GetDeviceTrafficSlice(tag, reset)
}

// ErrOnlineDevicesUnsupported distinguishes a handshake-only view from a
// complete, empty connection snapshot. Only the latter can clear panel state.
var ErrOnlineDevicesUnsupported = errors.New("core does not report active devices")

// OnlineDevices forwards to whichever core owns the tag.
//
// Same reason GetDeviceTrafficSlice is forwarded: every node here runs a
// selector, so the controller holds a *Selector and its type assertion would
// fail without a method on this type — silently, leaving mdns users invisible
// to device counting. Cores that do not implement it return nothing.
func (s *Selector) OnlineDevices(tag string) ([]panel.OnlineUser, error) {
	t, e := s.nodes.Load(tag)
	if !e {
		return nil, errors.New("the node is not have")
	}
	op, ok := t.(interface {
		OnlineDevices(tag string) ([]panel.OnlineUser, error)
	})
	if !ok {
		return nil, ErrOnlineDevicesUnsupported
	}
	return op.OnlineDevices(tag)
}

// UpdateUserLimits pushes changed speed limits to a core that enforces them
// itself. Most cores read limits through the limiter on every connection and
// need nothing here.
func (s *Selector) UpdateUserLimits(tag string, users []panel.UserInfo) {
	t, e := s.nodes.Load(tag)
	if !e {
		return
	}
	if up, ok := t.(interface {
		UpdateUserLimits(tag string, users []panel.UserInfo)
	}); ok {
		up.UpdateUserLimits(tag, users)
	}
}

func (s *Selector) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	t, e := s.nodes.Load(tag)
	if !e {
		return errors.New("the node is not have")
	}
	return t.(Core).DelUsers(users, tag, info)
}

func (s *Selector) Protocols() []string {
	protocols := make([]string, 0)
	for _, name := range s.order {
		protocols = append(protocols, s.cores[name].Protocols()...)
	}
	return protocols
}

func (s *Selector) Type() string {
	t := "Selector("
	for i, name := range s.order {
		if i > 0 {
			t += " "
		}
		if len(name) == 0 {
			t += s.cores[name].Type()
		} else {
			t += name
		}
	}
	t += ")"
	return t
}
