package node

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/PoriyaVali/V2bX/api/panel"
	vCore "github.com/PoriyaVali/V2bX/core"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) reportUserTrafficTask() (err error) {
	// Dropped even when the panel has the node again by now: the bytes were
	// served before the deletion.
	if c.forgetTraffic.Swap(false) {
		c.dropReportsOfDeletedNode()
	}
	if c.removed.Load() {
		if c.unmanaged.Load() {
			// A handed-off ID can still settle traffic the listener already served.
			c.queueRetiredTraffic()
			if len(c.reportAccum) > 0 {
				c.queueTrafficReport(c.applyReportMinTraffic(nil, 0, nil))
			}
			c.flushTrafficReports()
			if err := c.reportOnlineSnapshot(nil); err != nil {
				log.WithError(err).Warn("Clear online users of retired node failed; will resend")
			}
		}
		return nil
	}
	// One consistent view of the node: the node-info goroutine may be replacing
	// these while this runs.
	tag, info, lim := c.state()
	c.queueRetiredTraffic()
	// A removal recorded after this sample is handled on the next report.
	c.retiredTrafficMu.Lock()
	userTraffic, trafficErr := c.server.GetUserTrafficSlice(tag, true)
	removedUsers := c.removedTrafficUIDs
	if trafficErr == nil {
		c.removedTrafficUIDs = nil
	}
	c.retiredTrafficMu.Unlock()
	if trafficErr != nil {
		log.WithFields(log.Fields{"tag": tag, "err": trafficErr}).Warn("Read user traffic failed")
		// The batches earlier cycles could not send do not need the core. Send
		// them anyway: a node that stays down (a reload that failed after
		// DelNode) held its users' billed traffic in memory until it came back,
		// and lost it if the process restarted first.
		c.flushTrafficReports()
		return nil
	}

	// Feed the dynamic speed-limit accumulator with this cycle's raw per-user
	// traffic (keyed by UID). SpeedChecker consumes and resets it on its own
	// interval; the map is shared across goroutines, so guard it.
	if c.LimitConfig.EnableDynamicSpeedLimit && len(userTraffic) > 0 {
		c.trafficMu.Lock()
		if c.traffic == nil {
			c.traffic = make(map[int]int64)
		}
		for i := range userTraffic {
			c.traffic[userTraffic[i].UID] += userTraffic[i].Upload + userTraffic[i].Download
		}
		c.trafficMu.Unlock()
	}

	// node_report_min_traffic (panel): only report users whose accumulated
	// traffic passes the threshold; the rest is carried over. Device counting
	// below still uses the raw per-cycle userTraffic, so keep it separate.
	toReport := userTraffic
	var reportMin int64
	if info != nil {
		reportMin = info.NodeReportMinTraffic
	}
	if reportMin > 0 || len(c.reportAccum) > 0 || len(removedUsers) > 0 {
		// A zero threshold flushes what earlier cycles accumulated below it.
		toReport = c.applyReportMinTraffic(userTraffic, reportMin, removedUsers)
	}
	if len(toReport) > 0 {
		c.queueTrafficReport(toReport)
	}
	if len(c.pendingReports) == 0 {
		c.reportIdle(tag)
	} else {
		c.flushTrafficReports()
	}
	if lim == nil {
		return nil
	}

	// Merge addresses seen at admission with the core's active connections.
	// Established connections must remain visible without a fresh handshake.
	var onlineDevice []panel.OnlineUser
	completeSnapshot := false
	onlineReadFailed := false
	if fromLimiter, err := lim.GetOnlineDevice(); err != nil {
		onlineReadFailed = true
		log.Print(err)
	} else if fromLimiter != nil {
		onlineDevice = *fromLimiter
	}
	if op, ok := c.server.(interface {
		OnlineDevices(tag string) ([]panel.OnlineUser, error)
	}); ok {
		if fromCore, err := op.OnlineDevices(tag); err != nil {
			if !errors.Is(err, vCore.ErrOnlineDevicesUnsupported) {
				onlineReadFailed = true
				log.WithFields(log.Fields{"tag": tag, "err": err}).Info("Read online devices from core failed")
			}
		} else {
			completeSnapshot = true
			onlineDevice = append(onlineDevice, fromCore...)
		}
	}
	// Drain every cycle, including when filtering is disabled or no fresh
	// handshake was seen. Otherwise per-IP counters keep growing indefinitely.
	var perDevice map[int]map[string]int64
	if dp, ok := c.server.(interface {
		GetDeviceTrafficSlice(tag string, reset bool) (map[int]map[string]int64, error)
	}); ok {
		raw, err := dp.GetDeviceTrafficSlice(tag, true)
		if err != nil {
			log.WithFields(log.Fields{"tag": tag, "err": err}).Warn("Read device traffic failed")
		} else if raw != nil {
			perDevice = make(map[int]map[string]int64, len(raw))
			for uid, ips := range raw {
				perDevice[uid] = make(map[string]int64, len(ips))
				for ip, n := range ips {
					ip = strings.TrimPrefix(ip, "::ffff:")
					perDevice[uid][ip] += n
					if n > 0 {
						onlineDevice = append(onlineDevice, panel.OnlineUser{UID: uid, IP: ip})
					}
				}
			}
		}
	}
	// The limiter, active connections and byte samples can describe the same
	// address. Send each user/address pair once.
	seen := make(map[panel.OnlineUser]struct{}, len(onlineDevice))
	unique := onlineDevice[:0]
	for _, online := range onlineDevice {
		online.IP = strings.TrimPrefix(online.IP, "::ffff:")
		if _, exists := seen[online]; !exists {
			seen[online] = struct{}{}
			unique = append(unique, online)
		}
	}
	onlineDevice = unique
	if !onlineReadFailed {
		lim.SetOnlineDeviceGrace(onlineDevice)
	}
	if len(onlineDevice) > 0 {
		deviceMin := c.Options.DeviceOnlineMinTraffic
		if info != nil && info.DeviceOnlineMinTraffic > 0 {
			deviceMin = info.DeviceOnlineMinTraffic
		}
		result := onlineDevice
		if deviceMin > 0 && perDevice != nil {
			var kept []panel.OnlineUser
			for _, online := range onlineDevice {
				if perDevice[online.UID][online.IP] >= deviceMin*1000 {
					kept = append(kept, online)
				}
			}
			result = kept
			deviceMin = 0
		}

		if deviceMin > 0 {
			// Report a user's devices only when we hold a traffic sample for them
			// that reaches the threshold. This used to be phrased as a deny-set
			// ("skip users whose traffic is below it"), which inverted the gate at
			// the zero-byte edge: a user with no sample at all — the core omits
			// users with 0 bytes from the slice — was never added to the deny-set
			// and so WAS reported, while a genuinely active user just under the
			// threshold was not. A dead connection consumed a device slot; a live,
			// lightly-used device did not.
			countUID := make(map[int]struct{}, len(userTraffic))
			for _, traffic := range userTraffic {
				if traffic.Upload+traffic.Download >= deviceMin*1000 {
					countUID[traffic.UID] = struct{}{}
				}
			}
			result = nil
			for _, online := range onlineDevice {
				if _, ok := countUID[online.UID]; ok {
					result = append(result, online)
				}
			}
		}
		data := make(map[int][]string)
		for _, onlineuser := range result {
			// json structure: { UID1:["ip1","ip2"],UID2:["ip3","ip4"] }
			data[onlineuser.UID] = append(data[onlineuser.UID], onlineuser.IP)
		}
		if completeSnapshot {
			err = c.reportOnlineSnapshot(data)
		} else {
			// Admission-only cores cannot tell an idle established connection
			// from a disconnected one. Preserve the panel's expiry for them.
			err = c.apiClient.ReportNodeOnlineUsers(&data)
		}
		if err != nil {
			log.WithFields(log.Fields{
				"tag": tag,
				"err": err,
			}).Info("Report online users failed")
		} else {
			log.WithField("tag", tag).Infof("Total %d online users, %d Reported", len(onlineDevice), len(result))
			log.WithField("tag", tag).Debugf("Online users: %+v", data)
		}
	} else if completeSnapshot {
		if err = c.reportOnlineSnapshot(nil); err != nil {
			log.WithField("tag", tag).WithError(err).Info("Clear online users failed; will resend")
		}
	}

	userTraffic = nil
	return nil
}

// Irboard updates only the UIDs present in /alive. Omitting a user leaves the
// previous addresses counted until expiry, so explicitly clear departed users.
// Keep attempted UIDs even after a timeout: the panel may have applied it.
func (c *Controller) reportOnlineSnapshot(current map[int][]string) error {
	if len(current) == 0 && len(c.reportedOnline) == 0 {
		return nil
	}
	if current == nil {
		current = make(map[int][]string, len(c.reportedOnline))
	}
	next := make(map[int]struct{}, len(current))
	if c.reportedOnline == nil {
		c.reportedOnline = make(map[int]struct{}, len(current))
	}
	for uid, ips := range current {
		if len(ips) > 0 {
			next[uid] = struct{}{}
			c.reportedOnline[uid] = struct{}{}
		}
	}
	for uid := range c.reportedOnline {
		if _, present := next[uid]; !present {
			current[uid] = []string{} // [] rather than null: Irboard checks is_array.
		}
	}
	if err := c.apiClient.ReportNodeOnlineUsers(&current); err != nil {
		return err
	}
	c.reportedOnline = next
	return nil
}

// reportIdle sends an empty traffic report. The panel takes a report as the
// sign that a node works: one that only reported traffic showed every idle
// node as degraded, and kept the last online count of each for an hour.
func (c *Controller) reportIdle(tag string) {
	if err := c.apiClient.ReportUserTraffic(nil); err != nil {
		log.WithFields(log.Fields{"tag": tag, "err": err}).Info("Report idle node failed")
	}
}

// dropReportsOfDeletedNode forgets the traffic of a node the panel deleted:
// the panel refuses it, and a node that comes back under the same ID starts
// its accounting afresh, not with bytes served before the deletion.
func (c *Controller) dropReportsOfDeletedNode() {
	c.retiredTrafficMu.Lock()
	c.retiredTraffic = nil
	c.removedTrafficUIDs = nil
	c.retiredTrafficMu.Unlock()
	if len(c.pendingReports) > 0 || len(c.reportAccum) > 0 {
		tag, _, _ := c.state()
		log.WithFields(log.Fields{"tag": tag, "batches": len(c.pendingReports)}).Warn("Dropping the unsent traffic of the deleted node")
	}
	c.pendingReports, c.reportAccum, c.reportedOnline = nil, nil, nil
}

// Only the report task (or joined shutdown) owns reportAccum/pendingReports.
// Reload hands its final samples through a separate accumulator instead of
// racing that queue, including when the replacement node cannot start.
func (c *Controller) queueRetiredTraffic() {
	c.retiredTrafficMu.Lock()
	retired := c.retiredTraffic
	c.retiredTraffic = nil
	c.retiredTrafficMu.Unlock()
	if len(retired) == 0 {
		return
	}
	traffic := make([]panel.UserTraffic, 0, len(retired))
	for uid, value := range retired {
		traffic = append(traffic, panel.UserTraffic{UID: uid, Upload: value[0], Download: value[1]})
	}
	// A removed UID may never send another byte; flush its saved threshold too.
	c.queueTrafficReport(c.applyReportMinTraffic(traffic, 0, nil))
}

func (c *Controller) markRemovedTrafficUsers(users []panel.UserInfo) {
	if len(users) == 0 {
		return
	}
	c.retiredTrafficMu.Lock()
	defer c.retiredTrafficMu.Unlock()
	if c.removedTrafficUIDs == nil {
		c.removedTrafficUIDs = make(map[int]struct{}, len(users))
	}
	for _, u := range users {
		c.removedTrafficUIDs[u.Id] = struct{}{}
	}
}

// membershipChange says what a new list means for the users the node serves:
// who left, who joined, and whose limits may be others now. The panel often
// says so itself, which spares comparing two long lists for a few users - but
// only for the list it sent before, and a failed reload may have left the node
// with an older one.
func (c *Controller) membershipChange(update *panel.UserUpdate) (deleted, added, limits []panel.UserInfo) {
	if update.From != nil && len(update.From) == len(c.userList) &&
		(len(c.userList) == 0 || &update.From[0] == &c.userList[0]) {
		return update.Removed, update.Added, update.Limits
	}
	deleted, added = compareUserList(c.userList, update.Users)
	return deleted, added, update.Users
}

// setUserList remembers the list the node serves from now on.
func (c *Controller) setUserList(users, deleted, added []panel.UserInfo) {
	c.userList = users
	c.userCount.Store(int64(len(users)))
	c.updateUIDIndex(deleted, added)
}

// compareUserList reports pure *membership* changes: who joined this node's
// group and who left. It keys on the UUID, and on the account it belongs to:
// one that moved to another account leaves and joins, or its traffic would
// still be billed to the account it had.
//
// It deliberately ignores the users' limits. The added/deleted sets it returns
// drive DelUsers/AddUsers on the core, which tears the user out of the inbound
// and drops their live connections — so folding a limit change in here would
// disconnect a user every time an admin adjusted their plan. Limits are carried
// separately by limiter.UpdateUserLimits, which updates them in place; no core
// involvement is needed because the cores never read them.
func compareUserList(old, new []panel.UserInfo) (deleted, added []panel.UserInfo) {
	oldMap := make(map[string]int, len(old))
	for i, user := range old {
		oldMap[user.Uuid] = i
	}

	for _, user := range new {
		if i, exists := oldMap[user.Uuid]; !exists || old[i].Id != user.Id {
			added = append(added, user)
		} else {
			delete(oldMap, user.Uuid)
		}
	}

	for _, index := range oldMap {
		deleted = append(deleted, old[index])
	}

	return deleted, added
}

// applyReportMinTraffic accumulates each user's per-cycle traffic and only
// returns users whose total reached NodeReportMinTraffic (kilobytes → ×1000
// bytes). Removed users' final bytes are due even below that minimum.
func (c *Controller) applyReportMinTraffic(in []panel.UserTraffic, minKB int64, removed map[int]struct{}) []panel.UserTraffic {
	threshold := minKB * 1000
	if c.reportAccum == nil {
		c.reportAccum = make(map[int][2]int64)
	}
	for _, t := range in {
		a := c.reportAccum[t.UID]
		a[0] += t.Upload
		a[1] += t.Download
		c.reportAccum[t.UID] = a
	}
	out := make([]panel.UserTraffic, 0, len(c.reportAccum))
	for uid, a := range c.reportAccum {
		_, final := removed[uid]
		if final || a[0]+a[1] >= threshold {
			out = append(out, panel.UserTraffic{UID: uid, Upload: a[0], Download: a[1]})
			delete(c.reportAccum, uid)
		}
	}
	return out
}

// maxPendingReports bounds how many unsent traffic batches a node holds while
// the panel is unreachable: at a 41 s push interval, about four hours.
const maxPendingReports = 360

// pendingReport is one traffic batch and the id it is sent under. The id stays
// the same across every attempt, which is what lets the panel count it once.
type pendingReport struct {
	id      string
	traffic []panel.UserTraffic
}

func newReportID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// queueTrafficReport adds this cycle's batch behind any that have not gone out.
//
// The core's counters were already reset when the batch was read, so a batch
// that failed to send used to be simply gone - traffic nobody was billed for.
func (c *Controller) queueTrafficReport(traffic []panel.UserTraffic) {
	c.pendingReports = append(c.pendingReports, pendingReport{id: newReportID(), traffic: traffic})
	if over := len(c.pendingReports) - maxPendingReports; over > 0 {
		var lost int64
		for _, r := range c.pendingReports[:over] {
			for _, t := range r.traffic {
				lost += t.Upload + t.Download
			}
		}
		tag, _, _ := c.state()
		log.WithField("tag", tag).Errorf(
			"Panel unreachable for too long: dropping %d unsent traffic report(s), %d bytes", over, lost)
		c.pendingReports = append([]pendingReport(nil), c.pendingReports[over:]...)
	}
}

// flushTrafficReports sends the queued batches oldest first and stops at the
// first failure, keeping the rest for the next cycle. Only the report task
// touches the queue, so it needs no lock.
func (c *Controller) flushTrafficReports() {
	tag, _, _ := c.state()
	for len(c.pendingReports) > 0 {
		r := c.pendingReports[0]
		if err := c.apiClient.ReportUserTrafficWithID(r.id, r.traffic); err != nil {
			log.WithFields(log.Fields{
				"tag":     tag,
				"err":     err,
				"pending": len(c.pendingReports),
			}).Info("Report user traffic failed; will resend")
			return
		}
		log.WithField("tag", tag).Infof("Report %d users traffic", len(r.traffic))
		log.WithField("tag", tag).Debugf("User traffic: %+v", r.traffic)
		c.pendingReports = c.pendingReports[1:]
	}
	c.pendingReports = nil
}
