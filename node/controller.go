package node

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/shield"
	"github.com/PoriyaVali/V2bX/common/task"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/limiter"
	log "github.com/sirupsen/logrus"
)

type Controller struct {
	server    vCore.Core
	apiClient *panel.Client
	// stateMu guards tag, limiter and info. The node-info goroutine replaces
	// them while the report, speed-check and status goroutines read them; they
	// used to be plain fields shared between those goroutines, a data race the
	// race detector reported on every node reload. Readers go through state().
	stateMu                   sync.RWMutex
	tag                       string
	limiter                   *limiter.Limiter
	info                      *panel.NodeInfo
	traffic                   map[int]int64  // UID -> bytes accumulated in the current dynamic-speed window
	uidToUUID                 map[int]string // UID -> UUID snapshot, so SpeedChecker can resolve users without touching userList
	trafficMu                 sync.Mutex     // guards traffic + uidToUUID (accessed by the report and speed-checker goroutines)
	userList                  []panel.UserInfo
	aliveMap                  map[int]int
	reportAccum               map[int][2]int64 // UID -> [up,down] carried over below node_report_min_traffic
	pendingReports            []pendingReport  // traffic batches not yet accepted by the panel, oldest first
	reportedOnline            map[int]struct{} // UIDs whose addresses may still be held by the panel; report task owns it
	retiredTrafficMu          sync.Mutex
	retiredTraffic            map[int][2]int64 // final samples from reload; report task drains them
	removedTrafficUIDs        map[int]struct{} // users whose final report bypasses the traffic minimum
	nodeInfoMonitorPeriodic   *task.Task
	userReportPeriodic        *task.Task
	renewCertPeriodic         *task.Task
	dynamicSpeedLimitPeriodic *task.Task
	onlineIpReportPeriodic    *task.Task
	statusReportPeriodic      *task.Task
	// opMu serialises what the node-info goroutine does to the core with
	// Close, so a reload that is under way cannot put the node back into the
	// core after Close has taken it out. It also guards the three flags below.
	opMu sync.Mutex
	// nodeUp: the node is registered in the core right now.
	nodeUp bool
	// needsReload: the core does not reflect info/userList - a reload failed
	// part-way - and the next poll must rebuild the node whatever the panel
	// says. Without it a failed reload looked "unchanged" on the next poll and
	// the node stayed out of the core until the panel's config changed again.
	needsReload bool
	closed      bool
	// removed pauses a node deleted or handed off by the panel.
	removed   atomic.Bool
	unmanaged atomic.Bool
	// forgetTraffic: the report task has yet to drop what the deleted node
	// left unsent. It outlives removed, which the panel may clear before the
	// report task next runs.
	forgetTraffic atomic.Bool
	// The node's health for the panel's status report: the problem of the
	// last reload or user change, the last certificate renewal's, and how
	// many users the last list held. Read by the status goroutine.
	reloadProblem atomic.Pointer[string]
	certProblem   atomic.Pointer[string]
	userCount     atomic.Int64
	*conf.Options
}

func storeProblem(slot *atomic.Pointer[string], err error) {
	if err == nil {
		slot.Store(nil)
		return
	}
	text := err.Error()
	slot.Store(&text)
}

// health is the node as the panel's status report describes it.
func (c *Controller) health() *panel.NodeHealth {
	// A node whose last reload stopped part-way, such as one whose listener
	// could not bind its port, is registered but does not serve.
	c.opMu.Lock()
	serving := c.nodeUp && !c.needsReload
	c.opMu.Unlock()
	var problems []string
	for _, slot := range []*atomic.Pointer[string]{&c.reloadProblem, &c.certProblem} {
		if p := slot.Load(); p != nil {
			problems = append(problems, *p)
		}
	}
	return &panel.NodeHealth{Serving: serving, Users: int(c.userCount.Load()), Error: strings.Join(problems, "; ")}
}

// NewController return a Node controller with default parameters.
func NewController(server vCore.Core, api *panel.Client, config *conf.Options) *Controller {
	controller := &Controller{
		server:    server,
		Options:   config,
		apiClient: api,
	}
	return controller
}

// state returns the node's tag, current node info and limiter. Safe from any
// goroutine.
func (c *Controller) state() (string, *panel.NodeInfo, *limiter.Limiter) {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.tag, c.info, c.limiter
}

// setInfo publishes the node info. Only the goroutine that owns the node's
// lifecycle (Start, then nodeInfoMonitor) calls it, so that goroutine may keep
// reading c.info directly.
func (c *Controller) setInfo(info *panel.NodeInfo) {
	c.stateMu.Lock()
	c.info = info
	c.stateMu.Unlock()
	if info != nil && info.Common != nil {
		certMode := ""
		if c.Options != nil && c.Options.CertConfig != nil {
			certMode = c.Options.CertConfig.CertMode
		}
		// Keyed by the controller, not the tag: a reload can change the tag.
		shield.SetNode(c.shieldKey(), info.Common.ServerPort, info.Type, certMode, c.apiClient.APIHost, fmt.Sprintf("%s:%d", info.Type, info.Id))
	}
}

func (c *Controller) shieldKey() string { return fmt.Sprintf("%p", c) }

// setIdentity publishes the tag and limiter; same ownership rule as setInfo.
func (c *Controller) setIdentity(tag string, l *limiter.Limiter) {
	c.stateMu.Lock()
	c.tag = tag
	c.limiter = l
	c.stateMu.Unlock()
}

// updateUIDIndex keeps the UID->UUID lookup in step with userList. SpeedChecker
// uses it to resolve a user without racing on userList (which only the
// nodeInfoMonitor goroutine owns). It is a no-op unless dynamic speed limiting
// is enabled, so nodes that don't use the feature pay nothing.
func (c *Controller) updateUIDIndex(deleted, added []panel.UserInfo) {
	if !c.LimitConfig.EnableDynamicSpeedLimit {
		return
	}
	c.trafficMu.Lock()
	defer c.trafficMu.Unlock()
	if c.uidToUUID == nil {
		c.uidToUUID = make(map[int]string, len(added))
	}
	for i := range deleted {
		delete(c.uidToUUID, deleted[i].Id)
	}
	for i := range added {
		c.uidToUUID[added[i].Id] = added[i].Uuid
	}
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() (err error) {
	if err := c.LimitConfig.Validate(); err != nil {
		return err
	}
	// First fetch Node Info
	node, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return fmt.Errorf("get node info error: %w", err)
	}
	if node == nil {
		// A 304 or an unchanged body. Only possible if this client has polled
		// before; the retry loop builds a fresh one for exactly this reason.
		return fmt.Errorf("get node info error: panel sent no node info")
	}
	// Update user
	//
	// A 304 would mean an etag survived into a fresh start, which cannot happen
	// today - but reading it as a failure would make the node refuse to boot
	// over a reply that only says "nothing changed". Start empty instead and let
	// the first monitor pass fill the list in.
	c.userList, err = c.apiClient.GetUserList()
	if err != nil && !errors.Is(err, panel.ErrUserListNotModified) {
		return fmt.Errorf("get user list error: %s", err)
	}
	// An empty user list is a legitimate state, not a startup failure. A node
	// can legitimately have nobody on it: a tier nobody has bought yet, or one
	// whose members are all currently ineligible (expired, out of data, or - for
	// a metered tier - out of balance). Treating that as fatal meant the LAST
	// eligible user leaving took the node down, and because one process serves
	// several nodes it took the unrelated ones with it: a paid tier emptying out
	// cost 340 users on a different node ~28 minutes of downtime.
	//
	// Start with nobody instead; nodeInfoMonitor adds users as soon as the panel
	// returns any. AddUsers over an empty slice is a no-op in every core.
	if len(c.userList) == 0 {
		log.WithField("tag", c.buildNodeTag(node)).
			Info("No eligible users yet; starting the node empty and waiting for the panel")
	}
	c.aliveMap, err = c.apiClient.GetUserAlive()
	if err != nil {
		// Not a reason to keep the node down: with no counts yet every device
		// is admitted, and the next poll fills them in.
		log.WithField("err", err).Warn("Get alive list failed; starting without device counts")
		c.aliveMap, err = make(map[int]int), nil
	}
	tag := c.Options.Name
	if len(tag) == 0 {
		tag = c.buildNodeTag(node)
	}

	// add limiter
	l, err := limiter.AddLimiterExclusive(tag, &c.LimitConfig, c.userList, c.aliveMap)
	if err != nil {
		return err
	}
	c.setIdentity(tag, l)
	// A start that fails part-way must leave nothing behind: the node is
	// retried, and a leftover limiter or a node still registered in the core
	// would make the next attempt fail with "already exists" forever.
	nodeAdded := false
	defer func() {
		if err == nil {
			return
		}
		if nodeAdded {
			if derr := c.server.DelNode(tag); derr != nil {
				log.WithField("tag", tag).Error("Undo AddNode after failed start: ", derr)
			}
		}
		limiter.DeleteLimiterIf(tag, l)
	}()
	// add rule limiter
	if err = l.UpdateRule(&node.Rules); err != nil {
		return fmt.Errorf("update rule error: %s", err)
	}
	if c.needsCertificate(node) {
		err = c.requestCert()
		if err != nil {
			return fmt.Errorf("request cert error: %s", err)
		}
	}
	logFilteringAdvice(tag, node, c.Options)
	// Add new tag
	err = c.server.AddNode(tag, node, c.Options)
	if err != nil {
		return fmt.Errorf("add new node error: %s", err)
	}
	nodeAdded = true
	added, err := c.server.AddUsers(&vCore.AddUsersParams{
		Tag:      tag,
		Users:    c.userList,
		NodeInfo: node,
	})
	if err != nil {
		return fmt.Errorf("add users error: %s", err)
	}
	log.WithField("tag", tag).Infof("Added %d new users", added)
	c.setInfo(node)
	c.opMu.Lock()
	c.nodeUp = true
	c.opMu.Unlock()
	c.setUserList(c.userList, nil, c.userList)
	c.startTasks(node)
	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	// First wait out a reload that is already running and make sure no later
	// one starts: the node must not come back into the core after this. It has
	// to come before the tasks are stopped, so a late poll cannot mutate state
	// during teardown.
	c.opMu.Lock()
	c.closed = true
	up := c.nodeUp
	c.nodeUp = false
	c.opMu.Unlock()
	tasks := []*task.Task{
		c.nodeInfoMonitorPeriodic,
		c.userReportPeriodic,
		c.renewCertPeriodic,
		c.dynamicSpeedLimitPeriodic,
		c.onlineIpReportPeriodic,
		// This one was left out, so every config reload and every retried start
		// left a goroutine behind that reported server status for the rest of
		// the process's life.
		c.statusReportPeriodic,
	}
	for _, t := range tasks {
		if t != nil {
			t.Close()
		}
	}
	// Join every in-flight Execute before deleting the node/core state it uses.
	for _, t := range tasks {
		if t != nil {
			t.Wait()
		}
	}
	tag, _, _ := c.state()
	var err error
	if up {
		if derr := c.retireCoreNode(tag); derr != nil {
			err = fmt.Errorf("del node error: %s", derr)
		}
	}
	// The report task has stopped. A retiring core has now joined its final
	// I/O, so include those bytes as well as saved sub-threshold traffic.
	if c.forgetTraffic.Swap(false) || (c.removed.Load() && !c.unmanaged.Load()) {
		c.dropReportsOfDeletedNode()
	} else if c.apiClient != nil {
		c.queueRetiredTraffic()
		if len(c.reportAccum) > 0 {
			c.queueTrafficReport(c.applyReportMinTraffic(nil, 0, nil))
		}
		if len(c.pendingReports) > 0 {
			c.flushTrafficReports()
		}
		if err := c.reportOnlineSnapshot(nil); err != nil {
			log.WithField("tag", tag).WithError(err).Warn("Clear retired node's online devices failed")
		}
	}
	// The limiter goes after the node, not before: a connection arriving in
	// between would find no limiter - hysteria2 treated that as fatal, sing
	// let the connection through unlimited and uncounted.
	limiter.DeleteLimiterIf(tag, c.limiter)
	shield.RemoveNode(c.shieldKey())
	return err
}

func (c *Controller) retireCoreNode(tag string) error {
	var traffic []panel.UserTraffic
	var err error
	if retiring, ok := c.server.(vCore.NodeRetirer); ok {
		traffic, err = retiring.RetireNode(tag)
	} else {
		var readErr error
		traffic, readErr = c.server.GetUserTrafficSlice(tag, true)
		if readErr != nil {
			log.WithField("tag", tag).WithError(readErr).Warn("Read final user traffic failed")
		}
		err = c.server.DelNode(tag)
	}
	c.retiredTrafficMu.Lock()
	if len(traffic) > 0 && c.retiredTraffic == nil {
		c.retiredTraffic = make(map[int][2]int64)
	}
	for _, sample := range traffic {
		value := c.retiredTraffic[sample.UID]
		value[0] += sample.Upload
		value[1] += sample.Download
		c.retiredTraffic[sample.UID] = value
	}
	c.retiredTrafficMu.Unlock()
	return err
}

func (c *Controller) buildNodeTag(node *panel.NodeInfo) string {
	return fmt.Sprintf("[%s]-%s:%d", c.apiClient.APIHost, node.Type, node.Id)
}
