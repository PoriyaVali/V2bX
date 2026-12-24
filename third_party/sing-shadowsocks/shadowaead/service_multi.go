package shadowaead

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/internal/udpnat"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ shadowsocks.MultiService[int] = (*MultiService[int])(nil)

type MultiService[U comparable] struct {
	name          string
	keySaltLength int
	handler       shadowsocks.Handler
	udpNat        *udpnat.Service[netip.AddrPort]

	access sync.Mutex // of updates
	logins map[U]login
	users  Users
}

// login is what a user was added with, and what became of it.
type login struct {
	key, password string // one of the two
	account       *Account
}

func NewMultiService[U comparable](method string, udpTimeout int64, handler shadowsocks.Handler) (*MultiService[U], error) {
	sample, err := New(method, nil, method)
	if err != nil {
		return nil, err
	}
	return &MultiService[U]{
		name:          method,
		keySaltLength: sample.keySaltLength,
		handler:       handler,
		udpNat:        udpnat.New[netip.AddrPort](handler),
	}, nil
}

func (s *MultiService[U]) Name() string {
	return s.name
}

func (s *MultiService[U]) UpdateUsers(userList []U, keyList [][]byte) error {
	return s.updateUsers(userList, func(i int) login {
		return login{key: string(keyList[i])}
	})
}

func (s *MultiService[U]) UpdateUsersWithPasswords(userList []U, passwordList []string) error {
	return s.updateUsers(userList, func(i int) login {
		return login{password: passwordList[i]}
	})
}

// updateUsers replaces the users. Those who stay as they are keep what is known
// about where they come from, and an error changes nothing.
func (s *MultiService[U]) updateUsers(userList []U, loginOf func(i int) login) error {
	s.access.Lock()
	defer s.access.Unlock()
	logins := make(map[U]login, len(userList))
	for i, user := range userList {
		next, last := loginOf(i), s.logins[user]
		if last.account != nil && last.key == next.key && last.password == next.password {
			logins[user] = last
			continue
		}
		method, err := New(s.name, []byte(next.key), next.password)
		if err != nil {
			return err
		}
		next.account = NewAccount(method, user)
		logins[user] = next
	}
	var remove, add []*Account
	for user, last := range s.logins {
		if logins[user].account != last.account {
			remove = append(remove, last.account)
		}
	}
	for user, next := range logins {
		if s.logins[user].account != next.account {
			add = append(add, next.account)
		}
	}
	s.logins = logins
	s.users.Update(remove, add)
	return nil
}

func (s *MultiService[U]) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	err := s.newConnection(ctx, conn, metadata)
	if err != nil {
		err = &shadowsocks.ServerConnError{Conn: conn, Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *MultiService[U]) newConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	if s.users.Empty() {
		return shadowsocks.ErrNoUsers
	}
	header := buf.NewSize(s.keySaltLength + PacketLengthBufferSize + Overhead)
	defer header.Release()

	_, err := header.ReadFullFrom(conn, header.FreeLen())
	if err != nil {
		return E.Cause(err, "read header")
	} else if !header.IsFull() {
		return ErrBadHeader
	}

	account, err := s.users.FindConnection(metadata.Source.Addr, header.Bytes())
	if err != nil {
		return err
	}
	serverConn, destination, err := account.accept(conn, header.Bytes())
	if err != nil {
		return err
	}

	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination

	return s.handler.NewConnection(auth.ContextWithUser(ctx, account.User.(U)), serverConn, metadata)
}

func (s *MultiService[U]) WriteIsThreadUnsafe() {
}

func (s *MultiService[U]) NewPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	err := s.newPacket(ctx, conn, buffer, metadata)
	if err != nil {
		err = &shadowsocks.ServerPacketError{Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *MultiService[U]) newPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	if s.users.Empty() {
		return shadowsocks.ErrNoUsers
	}
	if buffer.Len() < s.keySaltLength {
		return io.ErrShortBuffer
	}
	plain := getBuffer(buffer.Len())
	defer putBuffer(plain)
	account, packet, err := s.users.FindPacket(metadata.Source.AddrPort(), buffer.Bytes(), plain)
	if err != nil {
		return err
	}
	buffer.Advance(s.keySaltLength)
	buffer.Truncate(copy(buffer.Bytes(), packet))

	destination, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		return err
	}

	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination
	s.udpNat.NewPacket(metadata.Source.AddrPort(), buffer, metadata, func(natConn *udpnat.Conn) (context.Context, N.PacketWriter) {
		return auth.ContextWithUser(ctx, account.User.(U)), &serverPacketWriter{account.Method, conn, natConn}
	})
	return nil
}

func (s *MultiService[U]) NewError(ctx context.Context, err error) {
	s.handler.NewError(ctx, err)
}
