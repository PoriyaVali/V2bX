package tuic

const (
	Version = 5
)

const (
	CommandAuthenticate = iota
	CommandConnect
	CommandPacket
	CommandDissociate
	CommandHeartbeat
)

const AuthenticateLen = 2 + 16 + 32

// maxIncomingStreams is how many connections a client has at a time, and how
// many datagrams under way that it sends as streams. The server has memory for
// each, so it cannot be left to the client.
const maxIncomingStreams = 4096
