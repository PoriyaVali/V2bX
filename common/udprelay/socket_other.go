//go:build !linux

package udprelay

import (
	"net"

	M "github.com/sagernet/sing/common/metadata"
)

// Socket is what Linux has.
type Socket struct{ plainSocket }

// NewSocket returns nil: there is nothing better than one datagram at a time.
func NewSocket(*net.UDPConn) *Socket { return nil }

func (s *Socket) ReadDatagrams() ([][]byte, []M.Socksaddr, error) { return nil, nil, net.ErrClosed }

// NewSharedSocket returns nil.
func NewSharedSocket(*net.UDPConn) *Socket { return nil }
