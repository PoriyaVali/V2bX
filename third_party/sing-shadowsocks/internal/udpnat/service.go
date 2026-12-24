// Package udpnat gives each UDP session of a server a connection of its own,
// as sing's common/udpnat does. All sessions of a node come through one socket
// and the one goroutine that reads it, which is why it was written anew:
//
//   - A session whose datagrams nobody takes loses them. sing's waits until
//     there is room, and with it wait all other users: as long as a user at the
//     speed limit goes on sending, and for good if the session ends meanwhile.
//   - A session that has ended is not mistaken for the one that has taken its
//     place, and does not close it.
//   - Datagrams wait in buffers of their size, and are read and written as many
//     at a time as there are.
//   - Answers go to where the session's last datagram came from. A session of
//     Shadowsocks 2022 goes on when the client's address changes.
package udpnat

import (
	"context"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Handler is given the connection of each new session. The session lasts until
// the handler returns or closes the connection.
type Handler interface {
	//nolint:staticcheck
	N.UDPConnectionHandler
	E.Handler
}

type Service[K comparable] struct {
	handler  Handler
	access   sync.Mutex
	sessions map[K]*Conn
}

func New[K comparable](handler Handler) *Service[K] {
	return &Service[K]{handler: handler, sessions: make(map[K]*Conn)}
}

// NewPacket hands a datagram, and its buffer, to the session that key stands
// for. If there is none it starts one, whose context and way back to the client
// init returns. It never waits.
func (s *Service[K]) NewPacket(key K, buffer *buf.Buffer, metadata M.Metadata, init func(conn *Conn) (context.Context, N.PacketWriter)) {
	s.access.Lock()
	conn := s.sessions[key]
	if conn != nil && conn.push(buffer, metadata) {
		s.access.Unlock()
		return
	}
	conn = newConn(metadata)
	ctx, writer := init(conn)
	conn.writer = writer
	conn.push(buffer, metadata)
	s.sessions[key] = conn
	s.access.Unlock()
	go func() {
		//nolint:staticcheck
		if err := s.handler.NewPacketConnection(ctx, conn, metadata); err != nil {
			s.handler.NewError(ctx, err)
		}
		conn.Close()
		s.access.Lock()
		if s.sessions[key] == conn {
			delete(s.sessions, key)
		}
		s.access.Unlock()
	}()
}
