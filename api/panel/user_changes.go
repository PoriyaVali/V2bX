package panel

import (
	"cmp"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/vmihailenco/msgpack/v5"
)

// userDeltaHeader set to 1 on a request tells the panel that this client can
// apply changes to the list its If-None-Match names, and on an answer that the
// body holds such changes. Irboard sends them; other panels do not know the
// header and answer with the whole list.
const userDeltaHeader = "X-User-Delta"

// errUserChanges reports changes that do not lead from the list we have to the
// list the panel has.
var errUserChanges = errors.New("unusable user changes")

// UserUpdate is a new list of the users of a node.
type UserUpdate struct {
	// Users is everybody who may use the node. Read it only: the next changes
	// are applied to it.
	Users []UserInfo
	// From is the list the changes below lead away from: the Users of the
	// update before. It is nil when the panel sent the whole list, which does
	// not say what changed.
	From    []UserInfo
	Added   []UserInfo // credentials the node did not have
	Removed []UserInfo // credentials it no longer has
	Limits  []UserInfo // the same credential with other limits
}

// userChanges is the panel's answer to a client that has the list Base.
type userChanges struct {
	Base string     // the ETag of that list, without quotes
	Set  []UserInfo // new users, and those with a new credential or new limits
	Del  []int      // users who left; may name some this list never had
	Hash string     // userListHash of the list the changes lead to
}

// applyUserChanges reads changes and applies them to the list we have.
func (c *Client) applyUserChanges(body io.Reader) (*UserUpdate, error) {
	changes, err := decodeUserChanges(msgpack.NewDecoder(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUserChanges, err)
	}
	if known := strings.Trim(strings.TrimPrefix(c.userEtag, "W/"), `"`); changes.Base != known {
		return nil, fmt.Errorf("%w: they start from %q, this node has %q", errUserChanges, changes.Base, known)
	}
	update, err := mergeUserChanges(c.users, changes.Set, changes.Del)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUserChanges, err)
	}
	if hash := userListHash(update.Users); hash != changes.Hash {
		return nil, fmt.Errorf("%w: they lead to %d users with hash %q, the panel has %q", errUserChanges, len(update.Users), hash, changes.Hash)
	}
	return update, nil
}

func decodeUserChanges(decoder *msgpack.Decoder) (*userChanges, error) {
	fields, err := decoder.DecodeMapLen()
	if err != nil {
		return nil, err
	}
	changes := &userChanges{}
	for i := 0; i < fields; i++ {
		name, err := decoder.DecodeString()
		if err != nil {
			return nil, err
		}
		switch name {
		case "base":
			changes.Base, err = decoder.DecodeString()
		case "set":
			changes.Set, err = decodeMsgpackUsers(decoder)
		case "del":
			changes.Del, err = decodeMsgpackIDs(decoder)
		case "hash":
			changes.Hash, err = decoder.DecodeString()
		default:
			err = decoder.Skip()
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return changes, nil
}

func decodeMsgpackIDs(decoder *msgpack.Decoder) ([]int, error) {
	n, err := decoder.DecodeArrayLen()
	if err != nil {
		return nil, err
	}
	ids := make([]int, 0, min(max(n, 0), 1024))
	for i := 0; i < n; i++ {
		id, err := decoder.DecodeInt()
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// mergeUserChanges makes a new list, ascending by id, and says what it means
// for a node that serves the old one.
func mergeUserChanges(from, set []UserInfo, del []int) (*UserUpdate, error) {
	byID := func(a, b UserInfo) int { return cmp.Compare(a.Id, b.Id) }
	old := from
	if !slices.IsSortedFunc(old, byID) {
		old = slices.Clone(old)
		slices.SortFunc(old, byID)
	}
	slices.SortFunc(set, byID)
	for i := range set {
		if set[i].Id <= 0 || strings.TrimSpace(set[i].Uuid) == "" || i > 0 && set[i].Id == set[i-1].Id {
			return nil, fmt.Errorf("invalid identity of user %d", set[i].Id)
		}
	}
	gone := make(map[int]struct{}, len(del))
	for _, id := range del {
		gone[id] = struct{}{}
	}

	update := &UserUpdate{From: from, Users: make([]UserInfo, 0, len(old)+len(set))}
	if from == nil {
		update.From = []UserInfo{}
	}
	for _, user := range old {
		for len(set) > 0 && set[0].Id < user.Id {
			update.Users, update.Added = append(update.Users, set[0]), append(update.Added, set[0])
			set = set[1:]
		}
		if len(set) > 0 && set[0].Id == user.Id {
			if set[0].Uuid != user.Uuid {
				update.Removed, update.Added = append(update.Removed, user), append(update.Added, set[0])
			} else if set[0] != user {
				update.Limits = append(update.Limits, set[0])
			}
			update.Users = append(update.Users, set[0])
			set = set[1:]
		} else if _, left := gone[user.Id]; left {
			update.Removed = append(update.Removed, user)
		} else {
			update.Users = append(update.Users, user)
		}
	}
	update.Users, update.Added = append(update.Users, set...), append(update.Added, set...)
	return update, nil
}

// userListHash is what Irboard computes over the same list (App\Node\UserList):
// SHA-1 over a line "id,speed_limit,device_limit,uuid" per user, ascending by
// id, joined by newlines. It finds mistakes, it does not prove anything: the
// list comes from the panel either way.
func userListHash(users []UserInfo) string {
	hash := sha1.New()
	buf := make([]byte, 0, 4096+128)
	for i := range users {
		if i > 0 {
			buf = append(buf, '\n')
		}
		buf = append(strconv.AppendInt(buf, int64(users[i].Id), 10), ',')
		buf = append(strconv.AppendInt(buf, int64(users[i].SpeedLimit), 10), ',')
		buf = append(strconv.AppendInt(buf, int64(users[i].DeviceLimit), 10), ',')
		buf = append(buf, users[i].Uuid...)
		if len(buf) >= 4096 {
			hash.Write(buf)
			buf = buf[:0]
		}
	}
	hash.Write(buf)
	return hex.EncodeToString(hash.Sum(nil))
}
