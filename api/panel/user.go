package panel

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"encoding/json/v2"

	log "github.com/sirupsen/logrus"
	"github.com/vmihailenco/msgpack/v5"
)

// ErrUserListNotModified reports a 304 from the panel: the list has not changed
// since the last poll, so the caller must keep the one it already holds.
//
// This has to be tellable apart from a successful reply carrying an EMPTY list,
// which means the opposite - nobody is authorised on this node any more and
// every user must be torn down. Both used to arrive as a nil slice and a nil
// error, and the caller could only test len() == 0, so it read "everyone was
// removed" as "nothing changed" and kept serving users the panel had already
// cut off. They stayed connected until the process restarted.
var ErrUserListNotModified = errors.New("user list not modified")

type OnlineUser struct {
	UID int
	IP  string
}

type UserInfo struct {
	Id          int    `json:"id" msgpack:"id"`
	Uuid        string `json:"uuid" msgpack:"uuid"`
	SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`
	DeviceLimit int    `json:"device_limit" msgpack:"device_limit"`
}

type UserListBody struct {
	Users []UserInfo `json:"users" msgpack:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

// ResetUserCache makes the next poll fetch a full list after an application
// failure. A parsed response is not necessarily a successfully applied list.
func (c *Client) ResetUserCache() {
	c.userEtag, c.users = "", nil
}

// GetUserList returns everybody who may use the node.
func (c *Client) GetUserList() ([]UserInfo, error) {
	update, err := c.GetUserUpdate()
	if err != nil {
		return nil, err
	}
	return update.Users, nil
}

// GetUserUpdate asks the panel who may use the node. An Irboard that knows
// which list this client has sends what changed since; every other answer is
// the whole list.
func (c *Client) GetUserUpdate() (*UserUpdate, error) {
	update, err := c.requestUsers()
	if errors.Is(err, errUserChanges) {
		// Our list is not the one the panel took the changes for. They are of
		// no use then, and a wrong list must not outlive this poll.
		log.WithError(err).Warn("The panel's user changes do not fit; fetching the whole list")
		c.ResetUserCache()
		update, err = c.requestUsers()
	}
	return update, err
}

func (c *Client) requestUsers() (*UserUpdate, error) {
	const path = "/api/v1/server/UniProxy/user"
	req := c.client.R().
		SetHeader("If-None-Match", c.userEtag).
		SetHeader("X-Response-Format", "msgpack").
		SetDoNotParseResponse(true)
	if c.userEtag != "" {
		req.SetHeader(userDeltaHeader, "1")
	}
	r, err := req.Get(path)
	if r != nil && r.RawResponse != nil && r.RawResponse.Body != nil {
		defer r.RawResponse.Body.Close()
	}
	if err != nil {
		return nil, c.checkResponse(r, path, err)
	}
	if r == nil || r.RawResponse == nil || r.RawResponse.Body == nil {
		return nil, fmt.Errorf("received nil response or raw response")
	}

	if r.StatusCode() == 304 {
		return nil, ErrUserListNotModified
	}

	if err = c.checkResponse(r, path, nil); err != nil {
		return nil, err
	}
	limit := c.client.ResponseBodyLimit
	if limit <= 0 {
		limit = maxPanelResponseBytes
	}
	reader := &io.LimitedReader{R: r.RawResponse.Body, N: int64(limit) + 1}
	if c.userEtag != "" && r.Header().Get(userDeltaHeader) == "1" {
		update, err := c.applyUserChanges(reader)
		if err != nil {
			return nil, err
		}
		c.userEtag, c.users = r.Header().Get("ETag"), update.Users
		return update, nil
	}
	userlist := &UserListBody{}
	if strings.Contains(r.Header().Get("Content-Type"), "application/x-msgpack") {
		decoder := msgpack.NewDecoder(reader)
		if err := decodeMsgpackUserList(decoder, userlist); err != nil {
			return nil, fmt.Errorf("decode user list error: %w", err)
		}
	} else {
		// Decode the entire top-level envelope before remembering its ETag.
		// Scanning tokens for the first "users" also matched nested metadata or
		// a string value, and accepted truncated/trailing-invalid responses as
		// an empty list that would revoke every user's access.
		if err := json.UnmarshalRead(reader, userlist); err != nil {
			return nil, fmt.Errorf("decode user list error: %w", err)
		}
	}
	if reader.N == 0 {
		return nil, fmt.Errorf("user list exceeds %d bytes", limit)
	}
	if userlist.Users == nil {
		return nil, fmt.Errorf(`decode user list error: expected "users" array`)
	}
	for i, user := range userlist.Users {
		if user.Id <= 0 || strings.TrimSpace(user.Uuid) == "" {
			return nil, fmt.Errorf("decode user list error: invalid identity at index %d", i)
		}
	}
	users := c.withoutSharedUUIDs(userlist.Users)
	c.userEtag, c.users = r.Header().Get("ETag"), users
	return &UserUpdate{Users: users}, nil
}

// withoutSharedUUIDs leaves out whoever has the UUID of a user listed
// before them. A panel's database can hold two such accounts, after an import
// for one, and nothing on a node can tell them apart; but the Xray and Mihomo
// cores refuse a list that names one twice, so two accounts kept the whole
// node down.
func (c *Client) withoutSharedUUIDs(users []UserInfo) []UserInfo {
	owner := make(map[string]int, len(users))
	var shared []string
	kept := users[:0]
	for _, user := range users {
		if first, taken := owner[user.Uuid]; taken {
			shared = append(shared, fmt.Sprintf("%d (as %d)", user.Id, first))
			continue
		}
		owner[user.Uuid] = user.Id
		kept = append(kept, user)
	}
	// Every change of the list brings the same accounts again.
	if report := strings.Join(shared, ", "); report != c.sharedUUIDs {
		c.sharedUUIDs = report
		if report != "" {
			log.Warnf("Users with the UUID of another account are served and billed as that account; reset the UUID of one of the two in the panel: %s", report)
		}
	}
	return kept
}

func decodeMsgpackUserList(decoder *msgpack.Decoder, userlist *UserListBody) error {
	fields, err := decoder.DecodeMapLen()
	if err != nil {
		return err
	}
	if fields < 0 {
		return fmt.Errorf("expected user-list object")
	}
	seen := make(map[string]struct{})
	for i := 0; i < fields; i++ {
		name, err := decoder.DecodeString()
		if err != nil {
			return err
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate member %q", name)
		}
		seen[name] = struct{}{}
		if name == "users" {
			if userlist.Users, err = decodeMsgpackUsers(decoder); err != nil {
				return err
			}
		} else if err := decoder.Skip(); err != nil {
			return err
		}
	}
	if _, err := decoder.PeekCode(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected data after user-list object")
	}
	return nil
}

func decodeMsgpackUsers(decoder *msgpack.Decoder) ([]UserInfo, error) {
	n, err := decoder.DecodeArrayLen()
	if err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, fmt.Errorf("expected users array")
	}
	// A MessagePack array header alone can claim billions of users.
	// Grow as records arrive, rather than allocating from that claim.
	users := make([]UserInfo, 0, min(n, 1024))
	for i := 0; i < n; i++ {
		users = append(users, UserInfo{})
		if err := decoder.Decode(&users[i]); err != nil {
			return nil, err
		}
	}
	return users, nil
}

// GetUserAlive fetches the fleet-wide alive_ip count per user.
//
// A failure is returned as an error. It used to come back as an empty map with
// no error, which the caller installed - so a single failed poll reset every
// user's device count to zero until the next one.
func (c *Client) GetUserAlive() (map[int]int, error) {
	const path = "/api/v1/server/UniProxy/alivelist"
	r, err := c.client.R().
		ForceContentType("application/json").
		Get(path)
	if err = c.checkResponse(r, path, err); err != nil {
		return nil, err
	}
	alive := &AliveMap{}
	if err := json.Unmarshal(r.Body(), alive); err != nil {
		return nil, fmt.Errorf("decode alive list: %w", err)
	}
	if alive.Alive == nil {
		return nil, fmt.Errorf(`decode alive list: expected "alive" object`)
	}
	for uid, count := range alive.Alive {
		if uid <= 0 || count < 0 {
			return nil, fmt.Errorf("decode alive list: invalid user or device count")
		}
	}
	c.AliveMap = alive
	return alive.Alive, nil
}

type UserTraffic struct {
	UID      int
	Upload   int64
	Download int64
}

// ReportUserTraffic reports the user traffic without a report id.
func (c *Client) ReportUserTraffic(userTraffic []UserTraffic) error {
	return c.ReportUserTrafficWithID("", userTraffic)
}

// ReportIDHeader carries a report's id, so the panel can count a batch once
// however many times it arrives. A resend is otherwise indistinguishable from
// new traffic: the HTTP client retries on any error, including a timeout
// after the panel had already recorded the batch, and a failed batch is
// resent on the next cycle.
const ReportIDHeader = "X-Report-Id"

// ReportUserTrafficWithID reports one batch of user traffic. Send the same id
// for every attempt at the same batch.
func (c *Client) ReportUserTrafficWithID(reportID string, userTraffic []UserTraffic) error {
	data := trafficReportData(userTraffic)
	const path = "/api/v1/server/UniProxy/push"
	req := c.client.R().
		SetBody(data).
		ForceContentType("application/json")
	if reportID != "" {
		req.SetHeader(ReportIDHeader, reportID)
	}
	r, err := req.Post(path)
	return c.checkAcknowledgement(r, path, err)
}

func trafficReportData(userTraffic []UserTraffic) map[int][2]int64 {
	data := make(map[int][2]int64, len(userTraffic))
	for i := range userTraffic {
		v := data[userTraffic[i].UID]
		v[0] += userTraffic[i].Upload
		v[1] += userTraffic[i].Download
		data[userTraffic[i].UID] = v
	}
	return data
}

func (c *Client) ReportNodeOnlineUsers(data *map[int][]string) error {
	const path = "/api/v1/server/UniProxy/alive"
	r, err := c.client.R().
		SetBody(data).
		ForceContentType("application/json").
		Post(path)
	// Return the error. It was swallowed, so a failed report was logged as
	// "Reported" and nobody could tell the panel was not hearing from us.
	return c.checkAcknowledgement(r, path, err)
}
