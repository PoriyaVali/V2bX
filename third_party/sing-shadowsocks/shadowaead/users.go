package shadowaead

import (
	"bytes"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

var (
	ErrUnknownUser = E.New("no user has this key")
	ErrRemovedUser = E.New("the user of this key was removed")
)

// Account is one user of a server: a key, and what the server knows them by.
type Account struct {
	*Method
	User any

	seen     atomic.Int64               // when the key last opened something, 0 for never
	removed  atomic.Int64               // when it was taken off the list, 0 while it is on it
	replaced atomic.Pointer[[]*Account] // the list that was found to have no other account with the key
}

func NewAccount(method *Method, user any) *Account {
	return &Account{Method: method, User: user}
}

// Users finds the user a connection or a packet comes from. Neither says who
// that is: a server has to try one key after another until one fits. With
// thousands of users this is by far the most it does for a connection, so it
// tries them in an order that soon comes to the right one:
//
//   - whoever came from the same address before
//   - those who were active in the last minutes, then those of the last hour
//   - everyone else
//
// Removed users stay among them for a while: their devices go on trying, and
// each time the server would have to try the keys of everybody.
type Users struct {
	access   sync.Mutex // of updates
	accounts atomic.Pointer[[]*Account]
	removed  []*Account // the removed ones among accounts, in order of removal

	addresses memory
	sessions  memory // of packets: an address with its port
}

const (
	minute = 60 // seconds, as of clock
	hour   = 60 * minute
)

// activeSince is how long ago the users of the first rounds were last seen.
var activeSince = [...]int64{2 * minute, hour}

var started = time.Now()

// clock counts seconds and never goes back. It starts late enough for a user
// who was never seen, at 0, to be in the last round.
func clock() int64 {
	return 2*hour + int64(time.Since(started)/time.Second)
}

func (u *Users) list() []*Account {
	if list := u.accounts.Load(); list != nil {
		return *list
	}
	return nil
}

// Empty is whether there is nobody to find.
func (u *Users) Empty() bool {
	return len(u.list()) == 0
}

// Update takes accounts off the list and adds others.
func (u *Users) Update(remove, add []*Account) {
	u.access.Lock()
	defer u.access.Unlock()
	list, now := u.list(), clock()
	for _, account := range remove {
		if account.removed.CompareAndSwap(0, now) {
			u.removed = append(u.removed, account)
		}
	}
	// Forget removed users after a day, or once they make the list much longer.
	// Half of them then: every time, the whole list is copied.
	forget := 0
	if len(u.removed) > 256+len(list)/8 {
		forget = len(u.removed) / 2
	}
	for forget < len(u.removed) && u.removed[forget].removed.Load() < now-24*hour {
		forget++
	}
	if forget > 0 {
		forgotten := make(map[*Account]bool, forget)
		for _, account := range u.removed[:forget] {
			forgotten[account] = true
		}
		u.removed = append([]*Account(nil), u.removed[forget:]...)
		kept := make([]*Account, 0, len(list)-forget+len(add))
		for _, account := range list {
			if !forgotten[account] {
				kept = append(kept, account)
			}
		}
		list = kept
	}
	if forget > 0 || len(add) > 0 {
		// Those who read the list as it was do not look behind its end.
		list = append(list, add...)
		u.accounts.Store(&list)
	}
}

// FindConnection returns the user of a connection that begins with start: a
// salt, and the sealed length of the first chunk.
func (u *Users) FindConnection(source netip.Addr, start []byte) (*Account, error) {
	address := origin(source, 0)
	try := attempt{sealed: start}
	for _, account := range u.addresses.get(address) {
		if try.key(account.Method) {
			return u.found(account, &u.addresses, address)
		}
	}
	if account := u.search(&try); account != nil {
		return u.found(account, &u.addresses, address)
	}
	return nil, ErrUnknownUser
}

// FindPacket returns the user of a packet and what is in the packet. That is
// written to plain, which is as long as the packet and does not overlap it.
func (u *Users) FindPacket(source netip.AddrPort, packet, plain []byte) (*Account, []byte, error) {
	session, address := origin(source.Addr(), source.Port()), origin(source.Addr(), 0)
	try := attempt{sealed: packet, plain: plain, packet: true}
	for _, account := range u.sessions.get(session) {
		if try.key(account.Method) {
			account, err := u.found(account, &u.sessions, session)
			return account, try.plain, err
		}
	}
	for _, account := range u.addresses.get(address) {
		if try.key(account.Method) {
			account, err := u.found(account, &u.sessions, session)
			return account, try.plain, err
		}
	}
	if account := u.search(&try); account != nil {
		u.addresses.put(address, account)
		account, err := u.found(account, &u.sessions, session)
		return account, try.plain, err
	}
	return nil, nil, ErrUnknownUser
}

// found notes when a user was seen, and where.
func (u *Users) found(account *Account, in *memory, key netip.AddrPort) (*Account, error) {
	if account.removed.Load() != 0 {
		// They may be back, with the same key.
		again := u.replacement(account)
		if again == nil {
			account.saw()
			in.put(key, account)
			return nil, ErrRemovedUser
		}
		account = again
	}
	account.saw()
	in.put(key, account)
	return account, nil
}

func (a *Account) saw() {
	if now := clock(); a.seen.Load() != now {
		a.seen.Store(now)
	}
}

// replacement returns the account that has the key of a removed one now.
func (u *Users) replacement(removed *Account) *Account {
	list := u.accounts.Load()
	if removed.replaced.Load() == list {
		return nil // nothing has changed since there was none
	}
	for _, account := range *list {
		if account.removed.Load() == 0 && account.name == removed.name && bytes.Equal(account.Method.key, removed.Method.key) {
			return account
		}
	}
	removed.replaced.Store(list)
	return nil
}

// search tries the keys of the whole list, those of active users first.
func (u *Users) search(try *attempt) *Account {
	list, now := u.list(), clock()
	before := now
	for round := 0; round <= len(activeSince); round++ {
		var since int64
		if round < len(activeSince) {
			since = now - activeSince[round]
		}
		for _, account := range list {
			seen := account.seen.Load()
			// Each is for one round, except for those seen while this goes on:
			// they may have been passed over before that.
			if seen < since || seen >= before && seen < now {
				continue
			}
			if try.key(account.Method) {
				return account
			}
		}
		before = since
	}
	return nil
}

// origin is what tells clients apart by where they come from. With IPv6, a
// device changes its address within the same /64.
func origin(addr netip.Addr, port uint16) netip.AddrPort {
	addr = addr.Unmap()
	if addr.Is6() {
		network, _ := addr.Prefix(64)
		addr = network.Addr()
	}
	return netip.AddrPortFrom(addr, port)
}

// memory is who was found where, the latest first. It has room for a number of
// origins, and drops those that were not looked up for the longest time.
type memory struct {
	access sync.Mutex
	newer  map[netip.AddrPort][]*Account
	older  map[netip.AddrPort][]*Account
}

const (
	memoryOrigins  = 1 << 14 // in newer, and as many in older
	memoryAccounts = 64      // of one origin: a carrier has many clients behind an address
)

func (m *memory) get(key netip.AddrPort) []*Account {
	m.access.Lock()
	defer m.access.Unlock()
	accounts := m.newer[key]
	if accounts == nil {
		if accounts = m.older[key]; accounts != nil {
			m.set(key, accounts)
		}
	}
	return accounts
}

func (m *memory) put(key netip.AddrPort, account *Account) {
	if !key.Addr().IsValid() {
		return
	}
	m.access.Lock()
	defer m.access.Unlock()
	known := m.newer[key]
	if len(known) > 0 && known[0] == account {
		return
	}
	accounts := make([]*Account, 1, len(known)+1)
	accounts[0] = account
	for _, other := range known {
		if other != account && len(accounts) < memoryAccounts {
			accounts = append(accounts, other)
		}
	}
	m.set(key, accounts)
}

// set replaces the accounts of a key. Nobody changes the ones that were there:
// they may be in use.
func (m *memory) set(key netip.AddrPort, accounts []*Account) {
	if _, known := m.newer[key]; !known && len(m.newer) >= memoryOrigins || m.newer == nil {
		m.older, m.newer = m.newer, make(map[netip.AddrPort][]*Account)
	}
	m.newer[key] = accounts
}
