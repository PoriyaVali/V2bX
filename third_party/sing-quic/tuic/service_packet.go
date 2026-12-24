package tuic

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func (s *serverSession[U]) loopMessages() {
	select {
	case <-s.connDone:
		return
	case <-s.authDone:
	}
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
	if len(data) < 2 {
		return E.New("invalid message")
	}
	if data[0] != Version {
		return E.New("unknown version ", data[0])
	}
	switch data[1] {
	case CommandPacket:
		message := allocMessage()
		err := decodeUDPMessage(message, data[2:])
		if err != nil {
			message.releaseMessage()
			return E.Cause(err, "decode UDP message")
		}
		s.handleUDPMessage(message, false)
		return nil
	case CommandHeartbeat:
		return nil
	default:
		return E.New("unknown command ", data[0])
	}
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage, udpStream bool) {
	message = s.pieces.join(message)
	if message == nil {
		return
	}
	// Datagrams that come as streams are handled side by side, and only one
	// of them opens the session.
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
		udpConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, s.authUser), s.quicConn, s.path, udpStream, true, nil)
		udpConn.sessionID = sessionID
		udpConn.onDestroy = func() { s.forgetUDP(udpConn) }
		s.udpConnMap[sessionID] = udpConn
	}
	s.udpAccess.Unlock()
	if !loaded {
		newCtx, newConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, newConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), message.destination, nil)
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
