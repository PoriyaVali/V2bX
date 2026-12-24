package vmess

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"hash/crc32"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
)

// userKey is what the server makes of the ID of a user. That takes many hashes,
// so users who stay keep theirs when others come and go.
type userKey struct {
	id       string
	command  [16]byte
	authID   cipher.Block
	seen     atomic.Int64 // when the key last fitted, 0 for never
	inUpdate uint64       // the last one that had the user
}

func newUserKey(id string) (*userKey, error) {
	key := &userKey{id: id, command: Key(userUUID(id))}
	authID, err := aes.NewCipher(KDF(key.command[:], KDFSaltConstAuthIDEncryptionKey)[:16])
	if err != nil {
		return nil, err
	}
	key.authID = authID
	return key, nil
}

// userUUID is the ID itself, or stands for one that is not a UUID.
func userUUID(id string) uuid.UUID {
	parsed, err := uuid.FromString(id)
	if err != nil {
		return uuid.NewV5(uuid.Nil, id)
	}
	return parsed
}

type account[U comparable] struct {
	*userKey
	user    U
	removed bool
}

// accountList finds the user who made an AuthID, which is how a connection
// begins. A key can only tell whether it was its own, so there is nothing but to
// try one after another. Those of users who were here in the last minutes are
// first, the latest in front, and that is nearly always all there is to do.
//
// Removed users are remembered for as long as there are not too many of them:
// their devices go on trying, and every time it would take all the keys to find
// that it is nobody's.
type accountList[U comparable] struct {
	accounts  []account[U]
	recent    atomic.Pointer[[]*account[U]]
	recentDue atomic.Int64 // when to look again who that is
}

const (
	recentFor   = 10 * 60 // seconds, as of clock
	recentEvery = 10
)

var started = time.Now()

// clock counts seconds and never goes back. It starts late enough for a user
// who was never seen, at 0, not to be a recent one.
func clock() int64 {
	return 2*recentFor + int64(time.Since(started)/time.Second)
}

// find returns the account whose key authID was made with, or nil. What is in
// it goes to data.
func (l *accountList[U]) find(authID, data []byte) *account[U] {
	now := clock()
	due := l.recentDue.Load()
	if now >= due && l.recentDue.CompareAndSwap(due, now+recentEvery) {
		recent := l.since(now - recentFor)
		l.recent.Store(&recent)
	}
	if recent := l.recent.Load(); recent != nil {
		for _, account := range *recent {
			if account.fits(authID, data) {
				account.saw(now)
				return account
			}
		}
	}
	for i := range l.accounts {
		if account := &l.accounts[i]; account.fits(authID, data) {
			account.saw(now)
			l.addRecent(account)
			return account
		}
	}
	return nil
}

// addRecent puts someone in front who was not here lately. A device that comes
// back opens many connections at once.
func (l *accountList[U]) addRecent(newest *account[U]) {
	for {
		old := l.recent.Load()
		var others []*account[U]
		if old != nil {
			others = *old
		}
		if slices.Contains(others, newest) {
			return
		}
		recent := append(append(make([]*account[U], 0, len(others)+1), newest), others...)
		if l.recent.CompareAndSwap(old, &recent) {
			return
		}
	}
}

func (k *userKey) fits(authID, data []byte) bool {
	k.authID.Decrypt(data, authID)
	// It begins with the time in 64 bits, and half of them are 0 until 2106. The
	// checksum is for one in four billion of the others.
	return binary.BigEndian.Uint32(data) == 0 && binary.BigEndian.Uint32(data[12:]) == crc32.ChecksumIEEE(data[:12])
}

func (k *userKey) saw(now int64) {
	if k.seen.Load() != now {
		k.seen.Store(now)
	}
}

// since returns the accounts that were seen since then, the latest first.
func (l *accountList[U]) since(then int64) []*account[U] {
	type seenAccount struct {
		at      int64
		account *account[U]
	}
	var found []seenAccount
	for i := range l.accounts {
		if at := l.accounts[i].seen.Load(); at >= then {
			found = append(found, seenAccount{at, &l.accounts[i]})
		}
	}
	slices.SortFunc(found, func(a, b seenAccount) int { return cmp.Compare(b.at, a.at) })
	accounts := make([]*account[U], len(found))
	for i, f := range found {
		accounts[i] = f.account
	}
	return accounts
}

// newAccountList returns the list for users with these IDs. The keys, by ID, are
// those of the list before it, and become those of this one.
func newAccountList[U comparable](keys map[string]*userKey, update uint64, users []U, ids []string) (*accountList[U], error) {
	accounts := make([]account[U], len(users), len(users)+len(users)/8+256)
	for i, user := range users {
		key := keys[ids[i]]
		if key == nil {
			var err error
			if key, err = newUserKey(ids[i]); err != nil {
				return nil, err
			}
			keys[ids[i]] = key
		}
		key.inUpdate = update
		accounts[i] = account[U]{userKey: key, user: user}
	}
	var removed []*userKey
	for _, key := range keys {
		if key.inUpdate != update {
			removed = append(removed, key)
		}
	}
	if room := cap(accounts) - len(accounts); len(removed) > room {
		// Forget those who have stopped trying, or everyone if that is not enough.
		since := clock() - recentFor
		for _, limit := range []int64{since, math.MaxInt64} {
			removed = slices.DeleteFunc(removed, func(key *userKey) bool {
				forget := key.seen.Load() < limit
				if forget {
					delete(keys, key.id)
				}
				return forget
			})
			if len(removed) <= room/2 {
				break
			}
		}
	}
	for _, key := range removed {
		accounts = append(accounts, account[U]{userKey: key, removed: true})
	}
	return &accountList[U]{accounts: accounts}, nil
}
