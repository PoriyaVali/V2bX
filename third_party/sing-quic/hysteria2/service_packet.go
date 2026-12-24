package hysteria2

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func (s *serverSession[U]) loopMessages() {
	for {
		message, err := s.quicConn.ReceiveDatagram(s.ctx)
		if err != nil {
			s.closeWithError(E.Cause(err, "receive message"))
			return
		}
		hErr := s.handleMessage(message)
		if hErr != nil {
			s.closeWithError(E.Cause(hErr, "handle message"))
			return
		}
	}
}

func (s *serverSession[U]) handleMessage(data []byte) error {
	message := allocMessage()
	err := decodeUDPMessage(message, data)
	if err != nil {
		message.releaseMessage()
		return E.Cause(err, "decode UDP message")
	}
	s.handleUDPMessage(message)
	return nil
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage) {
	message = s.pieces.join(message)
	if message == nil {
		return
	}
	sessionID := message.sessionID
	s.udpAccess.Lock()
	select {
	case <-s.connDone:
		s.udpAccess.Unlock()
		message.releaseMessage()
		return
	default:
	}
	udpConn, loaded := s.udpConnMap[sessionID]
	if loaded && common.Done(udpConn.ctx) {
		loaded = false
	}
	if !loaded {
		udpConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, s.authUser), s.quicConn, s.path, nil)
		udpConn.sessionID = sessionID
		udpConn.onDestroy = func() { s.forgetUDP(udpConn) }
		s.udpConnMap[sessionID] = udpConn
	}
	s.udpAccess.Unlock()
	if !loaded {
		newCtx, newConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, newConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), M.ParseSocksaddr(message.destination).Unwrap(), nil)
	}
	udpConn.inputPacket(message)
}

// forgetUDP takes a session out of the table, unless another one has its place.
func (s *serverSession[U]) forgetUDP(udpConn *udpPacketConn) {
	s.udpAccess.Lock()
	if s.udpConnMap[udpConn.sessionID] == udpConn {
		delete(s.udpConnMap, udpConn.sessionID)
	}
	s.udpAccess.Unlock()
}
