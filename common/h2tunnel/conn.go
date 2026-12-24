// Package h2tunnel serves HTTP/2 connections whose requests are tunnels.
//
// net/http answers requests. A tunnel is a request that stays open and carries
// a connection, and there net/http hands every 16 KB from one goroutine to a
// second and a third and writes them with two system calls, ends the whole
// tunnel when a read of it times out, and stops all uploads of a connection
// when a few of them are stuck. Here a tunnel is a net.Conn: whoever writes to
// it frames, encrypts and sends on its own goroutine, and a tunnel with nothing
// to say holds no buffer.
//
// The frames are parsed and checked by golang.org/x/net/http2. TestH2Spec in
// this package says how to run h2spec against it.
package h2tunnel

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	headerLen    = 9
	maxFrameSize = 16 << 10 // what a peer accepts without being asked
	// MaxData is the largest piece in which a stream is sent. It leaves room
	// for a frame's header in the TLS record: a frame of 16 KB needs a second
	// record for its last nine bytes, with a system call and often a packet of
	// its own.
	MaxData = maxFrameSize - headerLen
	// readAhead of a connection without TLS holds the small frames that arrive
	// together. What is larger is read past it.
	readAhead = 1 << 10

	// A client that is trusted may send startWindow on a stream before it hears
	// more, and up to maxWindow once whoever reads the stream keeps up with it.
	startWindow = 1 << 20
	maxWindow   = 4 << 20
	// Over all streams it may send connWindow, which is renewed as soon as
	// data arrives: were it renewed when data is read, a few uploads to slow
	// servers would hold up all the others of the connection. That goes on until
	// Server.MaxBuffered are waiting to be read.
	connWindow      = 8 << 20
	defaultBuffered = 8 << 20
	// While crowded bytes wait to be read, a stream begins with narrowWindow,
	// and keeps no more until it is read.
	crowded      = 2 << 20
	narrowWindow = 256 << 10

	// maxControl is how much a client may have us answer (pings, settings,
	// resets) without reading any of it. It holds the answers to all that the
	// tolerance lets through at once, so whoever goes beyond that is told so.
	maxControl = 128 << 10
	// tolerance frames that are cheap to send and carry nothing are accepted at
	// once, and tolerancePerSecond after that.
	tolerance          = 4000
	tolerancePerSecond = 400
	// Every stream that was answered adds some, for the frames it ends with:
	// another node, and a CDN, have all their users on one connection.
	tolerancePerStream = 4

	maxInt32 = 1<<31 - 1
)

// Server is how connections are served. It may be used for any number of them.
type Server struct {
	// Handle answers one request, on a goroutine of its own. The stream is
	// closed when it returns.
	Handle func(*Stream)
	// Greeting is by default the one of Go's own web server. It holds until
	// Stream.Trust says that the client is known, from when on the connection
	// gets what the fields below say.
	Greeting Greeting
	// MaxStreams is how many a connection may have open at a time, by default
	// 1000.
	MaxStreams int
	// MaxHeaderBytes bounds the headers of a request as in net/http, by default
	// at 16 KB.
	MaxHeaderBytes int
	// MaxBuffered is how much of what a connection sends may wait to be read
	// before all of its streams are held up by that, by default 8 MB.
	MaxBuffered int64
	// IdleTimeout ends a connection that has had no request open for as long,
	// or that has not taken anything we send for as long. By default it is a
	// minute; Stream.Trust changes it for one connection.
	IdleTimeout time.Duration
	// PingAfter is how long a client may be silent before it is asked whether
	// it is still there, and PingTimeout how long it then has to say something,
	// by default 20 seconds. Without PingAfter nobody is asked.
	PingAfter, PingTimeout time.Duration
	// Fallback serves a connection that does not begin the way HTTP/2 does, and
	// reads all of it. Without a Fallback such a connection ends.
	Fallback func(net.Conn)
}

// Greeting is the first that a server says, to anybody who connects. A node had
// better say what many others do.
type Greeting struct {
	Settings []http2.Setting
	Window   uint32 // is added to the 65,535 bytes that a connection begins with
}

const (
	settingNoRFC7540Priorities http2.SettingID = 9 // RFC 9218

	initialWindow = 65535 // until a greeting says something else

	// What net/http adds to its MaxHeaderBytes, because HTTP/2 counts more.
	fieldsOverhead = 10 * 32
)

// NetHTTP is the greeting of Go's web server with this http.Server.MaxHeaderBytes.
func NetHTTP(maxHeaderBytes int) Greeting {
	return Greeting{Window: 1<<20 - initialWindow, Settings: []http2.Setting{
		{ID: http2.SettingMaxFrameSize, Val: 1 << 20},
		{ID: http2.SettingMaxConcurrentStreams, Val: 250},
		{ID: http2.SettingMaxHeaderListSize, Val: uint32(maxHeaderBytes + fieldsOverhead)},
		{ID: http2.SettingHeaderTableSize, Val: 4096},
		{ID: http2.SettingInitialWindowSize, Val: 1 << 20},
		{ID: settingNoRFC7540Priorities, Val: 1},
	}}
}

// Conn is one HTTP/2 connection.
type Conn struct {
	server *Server
	net    net.Conn
	in     io.Reader     // reads from net
	framer *http2.Framer // for reading

	mu         sync.Mutex
	err        error // once the connection is over
	trusted    bool
	streams    map[uint32]*Stream
	lastID     uint32    // the highest the client has opened
	running    int       // handlers that have not returned
	sendWindow int64     // what the client takes yet, over all streams
	peerWindow int64     // what it takes on a new stream
	blocked    []*Stream // waiting for sendWindow, first come first served
	recvWindow int64     // what the client may send yet
	buffered   int64     // received and not read yet
	limits     limits
	newWindow  int64 // what the client may send on a new stream yet
	lowerTo    int64 // is newWindow once the client has acknowledged all we told it, or 0
	unheard    int   // how often it has not yet
	idle       *time.Timer
	idleFor    time.Duration
	leaving    bool // the client will not open any more
	closing    bool // nor may it

	batch     *Batch
	plain     bool         // without TLS, whose records frames should fit
	writers   atomic.Int32 // streams that wait for wmu
	wmu       sync.Mutex   // held while writing to net
	extendAt  time.Time    // when the deadline for writes is moved
	encoder   *hpack.Encoder
	block     bytes.Buffer
	spare     []byte
	tableSize atomic.Uint32 // of the client's header table

	cmu     sync.Mutex
	control []byte   // small frames for the next write
	endings []ending // of streams, to follow them
	queued  atomic.Bool

	allowance float64 // left of tolerance; reader only
	allowedAt time.Time
	earned    atomic.Int64 // streams answered that have not added to it
	spoken    atomic.Bool  // data was sent since the client's last ping
	scolded   uint32       // the closed stream last answered for its data; reader only

	heardAt  atomic.Int64 // when the client last said something, if that matters
	pinger   *time.Timer
	pingedAt time.Time // when it was last asked; pinger only

	handlers sync.WaitGroup
}

// limits are what a client may do.
type limits struct {
	streams   int
	frame     uint32
	newWindow int64 // unless too much waits to be read
	window    int64 // over all streams
	total     int64 // of window, and of what waits to be read
}

// limits are those of a client that is trusted.
func (s *Server) limits() limits {
	l := limits{streams: s.MaxStreams, frame: maxFrameSize, newWindow: startWindow, window: connWindow, total: s.MaxBuffered}
	if l.streams <= 0 {
		l.streams = 1000
	}
	if l.total <= 0 {
		l.total = defaultBuffered
	}
	l.total += l.window
	return l
}

// strangers are allowed what they are told, and l where that leaves it open.
func (g Greeting) strangers(l limits) limits {
	l.frame, l.newWindow, l.window = maxFrameSize, initialWindow, initialWindow+int64(g.Window)
	l.total = l.window
	for _, setting := range g.Settings {
		switch setting.ID {
		case http2.SettingMaxFrameSize:
			l.frame = setting.Val
		case http2.SettingInitialWindowSize:
			l.newWindow = int64(setting.Val)
		case http2.SettingMaxConcurrentStreams:
			l.streams = int(setting.Val)
		}
	}
	return l
}

var usual = NetHTTP(http.DefaultMaxHeaderBytes)

// Serve serves c until it ends, and returns when every handler has. A deadline
// on c bounds the client's first words, and is lifted by them.
func (s *Server) Serve(c net.Conn) {
	greeting := s.Greeting
	if greeting.Settings == nil {
		greeting = usual
	}
	conn := &Conn{
		server: s, net: c, in: c, batch: batchBelow(c), limits: greeting.strangers(s.limits()),
		streams: map[uint32]*Stream{}, sendWindow: initialWindow, peerWindow: initialWindow,
		idleFor: s.IdleTimeout, allowance: tolerance, allowedAt: time.Now(),
	}
	if conn.idleFor <= 0 {
		conn.idleFor = time.Minute
	}
	conn.recvWindow, conn.newWindow = conn.limits.window, conn.limits.newWindow
	if conn.batch == nil {
		// TLS reads a record at a time. Without it, a frame's header would be a
		// system call of its own, and so would its content: two for every
		// WINDOW_UPDATE, of which a download gets thousands.
		conn.batch, conn.plain = NewBatch(c), true
		conn.net, conn.in = conn.batch, bufio.NewReaderSize(c, readAhead)
	}
	if s.Fallback != nil {
		// Whoever does not speak HTTP/2 would not know what to make of our own
		// first words, so they wait for the client's.
		begun, err := conn.readPreface()
		if errors.Is(err, errNotHTTP2) {
			s.Fallback(&resumed{Conn: conn.net, begun: begun, in: conn.in})
		}
		if err != nil {
			return
		}
	}
	conn.framer = http2.NewFramer(nil, conn.in)
	conn.framer.SetReuseFrames()
	conn.framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	conn.framer.MaxHeaderListSize = uint32(s.maxHeaderBytes())
	conn.encoder = hpack.NewEncoder(&conn.block)
	conn.tableSize.Store(4096)
	conn.mu.Lock()
	conn.idle = time.AfterFunc(conn.idleFor, conn.expire)
	if s.PingAfter > 0 {
		conn.heardAt.Store(time.Now().UnixNano())
		conn.pinger = time.AfterFunc(s.PingAfter, conn.ping)
	}
	conn.mu.Unlock()
	err := conn.serve(greeting)
	var broken http2.ConnectionError
	if errors.As(err, &broken) {
		conn.mu.Lock()
		last := conn.lastID
		conn.mu.Unlock()
		conn.goAway(last, http2.ErrCode(broken))
		conn.stop(err)
		// Closed with something unread, the connection would be reset, and the
		// client might not get to see why it ends.
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = io.CopyN(io.Discard, c, 1<<20)
	}
	conn.end(err)
	conn.handlers.Wait()
}

func (s *Server) maxHeaderBytes() int {
	if s.MaxHeaderBytes <= 0 {
		return 16<<10 + fieldsOverhead
	}
	return s.MaxHeaderBytes + fieldsOverhead
}

func (c *Conn) serve(greeting Greeting) error {
	hello := c.tell(nil, greeting.Settings...)
	if greeting.Window > 0 {
		hello = appendUint32Frame(hello, http2.FrameWindowUpdate, 0, greeting.Window)
	}
	if _, err := c.net.Write(hello); err != nil {
		return err
	}
	// What this allows holds for data even after the client was told otherwise:
	// it may have begun with it. Nothing else needs to be that long.
	largest, longest := c.limits.frame, uint32(max(2*c.server.maxHeaderBytes(), maxFrameSize))
	if c.server.Fallback == nil {
		if _, err := c.readPreface(); err != nil {
			return err
		}
	}
	for greeted := false; ; {
		c.framer.SetMaxReadFrameSize(largest)
		header, err := c.framer.ReadFrameHeader()
		if err == nil {
			if c.server.PingAfter > 0 {
				c.heardAt.Store(time.Now().UnixNano())
			}
			if !greeted {
				if header.Type != http2.FrameSettings || header.Flags.Has(http2.FlagSettingsAck) {
					return http2.ConnectionError(http2.ErrCodeProtocol)
				}
				greeted = true
				_ = c.net.SetDeadline(time.Time{})
			}
			if header.Type == http2.FrameData {
				err = c.readData(header)
			} else if header.Length > longest {
				return http2.ConnectionError(http2.ErrCodeEnhanceYourCalm)
			} else {
				c.framer.SetMaxReadFrameSize(longest)
				var frame http2.Frame
				if frame, err = c.framer.ReadFrameForHeader(header); err == nil {
					err = c.handle(frame)
				}
			}
		}
		if err == nil {
			continue
		} else if errors.Is(err, http2.ErrFrameTooLarge) {
			return http2.ConnectionError(http2.ErrCodeFrameSize)
		}
		var refused http2.StreamError
		if !errors.As(err, &refused) {
			return err
		}
		if err = c.refuse(refused.StreamID, refused.Code); err != nil {
			return err
		}
	}
}

// readPreface reads how HTTP/2 begins, or until something is different, which is
// an error along with what was read.
func (c *Conn) readPreface() ([]byte, error) {
	b := make([]byte, len(http2.ClientPreface))
	for n := 0; n < len(b); {
		more, err := c.in.Read(b[n:])
		if n += more; string(b[:n]) != http2.ClientPreface[:n] {
			return b[:n], errNotHTTP2
		} else if err != nil {
			return b[:n], err
		}
	}
	return b, nil
}

const errNotHTTP2 = http2.ConnectionError(http2.ErrCodeProtocol)

// refuse ends a stream because of what the client did on it.
func (c *Conn) refuse(id uint32, code http2.ErrCode) error {
	c.mu.Lock()
	if id > c.lastID && id%2 == 1 {
		c.lastID = id
	}
	s := c.streams[id]
	c.mu.Unlock()
	if s != nil {
		s.kill(http2.StreamError{StreamID: id, Code: code})
	}
	c.queue(appendUint32Frame(nil, http2.FrameRSTStream, id, uint32(code)), false)
	return c.tolerate()
}

// tolerate counts a frame that costs more to handle than to send.
func (c *Conn) tolerate() error {
	now := time.Now()
	c.allowance += now.Sub(c.allowedAt).Seconds()*tolerancePerSecond + float64(c.earned.Swap(0)*tolerancePerStream)
	c.allowance = min(tolerance, c.allowance) - 1
	c.allowedAt = now
	if c.allowance < 0 {
		return http2.ConnectionError(http2.ErrCodeEnhanceYourCalm)
	}
	return nil
}

func (c *Conn) handle(frame http2.Frame) error {
	switch f := frame.(type) {
	case *http2.MetaHeadersFrame:
		return c.readHeaders(f)
	case *http2.WindowUpdateFrame:
		return c.widen(f.StreamID, int64(f.Increment))
	case *http2.RSTStreamFrame:
		c.mu.Lock()
		s, idle := c.streams[f.StreamID], f.StreamID > c.lastID || f.StreamID%2 == 0
		c.mu.Unlock()
		if s != nil {
			s.kill(http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode})
		} else if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		return c.tolerate()
	case *http2.SettingsFrame:
		if !f.IsAck() {
			if err := c.readSettings(f); err != nil {
				return err
			}
			c.queue(appendHeader(nil, 0, http2.FrameSettings, http2.FlagSettingsAck, 0), false)
		} else {
			c.queue(c.acknowledged(), false)
		}
		return c.tolerate()
	case *http2.PingFrame:
		if !f.IsAck() {
			c.queue(append(appendHeader(nil, len(f.Data), http2.FramePing, http2.FlagPingAck, 0), f.Data[:]...), false)
			// gRPC clients measure the link while they download, with a ping
			// for every round trip. Those of a client nearby are thousands.
			if c.spoken.Swap(false) {
				return nil
			}
		}
		return c.tolerate()
	case *http2.GoAwayFrame:
		c.mu.Lock()
		c.leaving = true
		c.rest()
		c.mu.Unlock()
		return nil
	case *http2.PriorityFrame:
		if f.StreamDep == f.StreamID {
			return http2.StreamError{StreamID: f.StreamID, Code: http2.ErrCodeProtocol}
		}
		return c.tolerate()
	case *http2.PushPromiseFrame:
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return c.tolerate() // of a kind unknown to us, which is to be ignored
}

func (c *Conn) readSettings(f *http2.SettingsFrame) error {
	window := int64(-1)
	if err := f.ForeachSetting(func(setting http2.Setting) error {
		if err := setting.Valid(); err != nil {
			return err
		}
		switch setting.ID {
		case http2.SettingInitialWindowSize:
			window = int64(setting.Val) // of several, the last counts
		case http2.SettingHeaderTableSize:
			c.tableSize.Store(min(setting.Val, 4096))
		}
		return nil
	}); err != nil || window < 0 {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	change := window - c.peerWindow
	c.peerWindow = window
	for _, s := range c.streams {
		if s.sendWindow += change; s.sendWindow > maxInt32 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		if change > 0 {
			s.writable.Broadcast()
		}
	}
	return nil
}

// widen lets more be sent on a stream, or with id 0 on all of them.
func (c *Conn) widen(id uint32, size int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == 0 {
		if c.sendWindow += size; c.sendWindow > maxInt32 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		c.wakeNext()
		return nil
	}
	s := c.streams[id]
	if s == nil {
		if id > c.lastID || id%2 == 0 {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		return nil
	}
	if s.sendWindow += size; s.sendWindow > maxInt32 {
		return http2.StreamError{StreamID: id, Code: http2.ErrCodeFlowControl}
	}
	s.writable.Broadcast()
	return nil
}

// wakeNext lets the stream that has waited longest for the connection's window
// have some of it. That one wakes the next. The caller holds mu.
func (c *Conn) wakeNext() {
	for c.sendWindow > 0 && len(c.blocked) > 0 {
		s := c.blocked[0]
		c.blocked[0] = nil
		c.blocked = c.blocked[1:]
		s.waiting = false
		if s.err == nil && s.sendWindow > 0 {
			s.writable.Broadcast()
			return
		}
	}
}

func (c *Conn) readHeaders(f *http2.MetaHeadersFrame) error {
	id := f.StreamID
	if id%2 == 0 {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	if f.HasPriority() && f.Priority.StreamDep == id {
		return http2.StreamError{StreamID: id, Code: http2.ErrCodeProtocol}
	}
	c.mu.Lock()
	if s := c.streams[id]; s != nil {
		// What follows the body of a request, of no use to a tunnel.
		ended := s.gotEnd
		c.mu.Unlock()
		if ended {
			return http2.StreamError{StreamID: id, Code: http2.ErrCodeStreamClosed}
		}
		if !f.StreamEnded() || len(f.PseudoFields()) > 0 {
			return http2.StreamError{StreamID: id, Code: http2.ErrCodeProtocol}
		}
		return s.received(nil, true)
	}
	if id <= c.lastID {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeStreamClosed)
	}
	c.lastID = id
	// A handler may take a moment to notice that its stream is over; the
	// client has no way of knowing that it still runs.
	if limit := c.limits.streams; len(c.streams) >= limit || c.running >= 2*limit || c.closing {
		c.mu.Unlock()
		return http2.StreamError{StreamID: id, Code: http2.ErrCodeRefusedStream}
	}
	s, err := newStream(c, f)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.streams[id] = s
	c.running++
	c.idle.Stop()
	c.handlers.Add(1)
	c.mu.Unlock()
	go c.run(s, f.Truncated)
	return nil
}

func (c *Conn) run(s *Stream, truncated bool) {
	defer func() {
		// One request must not end the program and everyone's connections.
		reason := recover()
		if reason != nil {
			log.WithField("panic", reason).Errorf("HTTP/2 request failed\n%s", debug.Stack())
		}
		c.mu.Lock()
		kept := s.kept && reason == nil
		c.mu.Unlock()
		if reason != nil {
			_ = s.reset(http2.ErrCodeInternal)
		}
		if !kept {
			_ = s.Close()
			s.retire()
		}
	}()
	if truncated {
		_ = s.Respond(http.StatusRequestHeaderFieldsTooLarge, nil, true)
		return
	}
	c.server.Handle(s)
}

// rest starts the idle timer once no request is left. The caller holds mu.
func (c *Conn) rest() {
	if len(c.streams) > 0 || c.running > 0 || c.err != nil {
		return
	}
	patience := c.idleFor
	if c.leaving {
		// The client is about to close the connection. Were we faster, what it
		// sends until then would have the connection reset.
		patience = min(patience, time.Second)
	}
	c.idle.Reset(patience)
}

func (c *Conn) expire() {
	c.mu.Lock()
	busy, last := len(c.streams) > 0 || c.running > 0 || c.err != nil, c.lastID
	c.closing = !busy
	c.mu.Unlock()
	if !busy {
		c.goAway(last, http2.ErrCodeNo)
		c.end(errIdle)
	}
}

var errIdle = errors.New("http2: connection without requests")

// ping is run by pinger.
func (c *Conn) ping() {
	heard := time.Unix(0, c.heardAt.Load())
	if heard.Before(c.pingedAt) {
		c.end(errSilent)
		return
	}
	wait := c.server.PingAfter - time.Since(heard)
	if wait <= 0 {
		c.pingedAt = time.Now()
		c.queue(append(appendHeader(nil, 8, http2.FramePing, 0, 0), make([]byte, 8)...), false)
		if wait = c.server.PingTimeout; wait <= 0 {
			wait = 20 * time.Second
		}
	}
	c.mu.Lock()
	if c.err == nil {
		c.pinger.Reset(wait)
	}
	c.mu.Unlock()
}

var errSilent = errors.New("http2: the client no longer answers")

// goAway says why the connection ends, and which requests were looked at.
func (c *Conn) goAway(last uint32, code http2.ErrCode) {
	frame := appendHeader(nil, 8, http2.FrameGoAway, 0, 0)
	frame = binary.BigEndian.AppendUint32(frame, last)
	frame = binary.BigEndian.AppendUint32(frame, uint32(code))
	// The client may be the kind that does not read, and hold somebody up.
	deadline := time.Now().Add(time.Second)
	_ = c.net.SetWriteDeadline(deadline)
	c.wmu.Lock()
	_ = c.net.SetWriteDeadline(deadline)
	c.extendAt = deadline.Add(time.Hour)
	c.queue(frame, false)
	c.unlockWrite()
}

// end closes the connection.
func (c *Conn) end(err error) {
	c.stop(err)
	_ = c.net.Close()
}

// stop ends all streams and lets no others begin.
func (c *Conn) stop(err error) {
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF // for a tunnel that was open
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	c.idle.Stop()
	if c.pinger != nil {
		c.pinger.Stop()
	}
	streams := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		streams = append(streams, s)
	}
	c.mu.Unlock()
	for _, s := range streams {
		s.kill(err)
	}
}

// readData takes a DATA frame off the connection, straight into the buffer that
// its reader will get.
func (c *Conn) readData(header http2.FrameHeader) error {
	id, size := header.StreamID, int(header.Length)
	if id == 0 {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	padding := 0
	if header.Flags.Has(http2.FlagDataPadded) {
		if size == 0 {
			return http2.ConnectionError(http2.ErrCodeFrameSize)
		}
		var length [1]byte
		if _, err := io.ReadFull(c.in, length[:]); err != nil {
			return err
		}
		size--
		if padding = int(length[0]); padding > size {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		size -= padding
	}
	end := header.Flags.Has(http2.FlagDataEndStream)
	if size == 0 && !end {
		if err := c.tolerate(); err != nil {
			return err
		}
	}

	c.mu.Lock()
	length := int64(header.Length)
	if length > c.recvWindow {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	c.recvWindow -= length
	s := c.streams[id]
	// Go's client may have taken some of a window before it heard that we lower
	// it, and use that later.
	late := c.limits.newWindow - c.newWindow
	code := http2.ErrCodeNo
	switch {
	case s == nil && (id > c.lastID || id%2 == 0):
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeProtocol)
	case s == nil, s.gotEnd:
		code = http2.ErrCodeStreamClosed
	case length > s.recvWindow+late:
		code = http2.ErrCodeFlowControl
	case s.declared >= 0 && (s.total+int64(size) > s.declared || end && s.total+int64(size) < s.declared):
		code = http2.ErrCodeProtocol // not as long as its content-length says
	default:
		s.recvWindow -= length
		s.total += int64(size)
	}
	renewal := c.renew(nil)
	c.mu.Unlock()
	c.queue(renewal, false)

	if code != http2.ErrCodeNo {
		if err := c.discard(size + padding); err != nil {
			return err
		}
		if s == nil && c.scolded == id {
			return nil // the rest of what was under way when the stream ended
		}
		c.scolded = id
		return http2.StreamError{StreamID: id, Code: code}
	}
	for size > 0 {
		n := min(size, maxFrameSize)
		chunk := buf.NewSize(max(n, 1<<10))
		if _, err := chunk.ReadFullFrom(c.in, n); err != nil {
			chunk.Release()
			return err
		}
		size -= n
		c.mu.Lock()
		s.buffered += int64(n)
		c.buffered += int64(n)
		c.mu.Unlock()
		if size == 0 && padding == 0 {
			return s.received(chunk, end)
		}
		_ = s.received(chunk, false)
	}
	if err := c.discard(padding); err != nil || !end {
		return err
	}
	return s.received(nil, true)
}

func (c *Conn) discard(size int) error {
	if size == 0 {
		return nil
	}
	b := buf.Get(min(size, 4<<10))
	defer buf.Put(b)
	for size > 0 {
		n, err := c.in.Read(b[:min(size, len(b))])
		if size -= n; err != nil && size > 0 {
			return err
		}
	}
	return nil
}

// release says that size bytes no longer wait to be read, and returns what the
// client is to be told. The caller holds mu.
func (c *Conn) release(size int) []byte {
	c.buffered -= int64(size)
	if c.err != nil {
		return nil
	}
	return c.renew(nil)
}

// trust gives the client what it may do from now on.
func (c *Conn) trust() {
	c.mu.Lock()
	if c.trusted || c.err != nil {
		c.mu.Unlock()
		return
	}
	before := c.limits
	c.trusted, c.limits = true, c.server.limits()
	var changes []http2.Setting
	if before.frame != c.limits.frame {
		// While a large frame is under way nothing else is: with those of
		// net/http, everything on the connection would wait for one upload.
		changes = append(changes, http2.Setting{ID: http2.SettingMaxFrameSize, Val: c.limits.frame})
	}
	if before.streams != c.limits.streams {
		changes = append(changes, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: uint32(c.limits.streams)})
	}
	var frames []byte
	if len(changes) > 0 {
		frames = c.tell(frames, changes...)
	}
	frames = c.renew(frames)
	c.mu.Unlock()
	c.queue(frames, false)
}

// tell appends settings to b, which the client is going to acknowledge. The
// caller holds mu, or is the first to do anything on the connection.
func (c *Conn) tell(b []byte, settings ...http2.Setting) []byte {
	c.unheard++
	b = appendHeader(b, 6*len(settings), http2.FrameSettings, 0, 0)
	for _, setting := range settings {
		b = binary.BigEndian.AppendUint16(b, uint16(setting.ID))
		b = binary.BigEndian.AppendUint32(b, setting.Val)
	}
	return b
}

// adapt changes how much new streams may bring at once: all that they are
// allowed, unless too much waits to be read. The caller holds mu.
func (c *Conn) adapt(frames []byte) []byte {
	window := c.newWindow
	if c.buffered >= crowded {
		window = min(window, narrowWindow)
	} else if c.buffered <= crowded/4 {
		window = c.limits.newWindow
	}
	if window == c.newWindow || c.lowerTo != 0 {
		return frames
	}
	frames = c.tell(frames, http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(window)})
	if window < c.newWindow {
		c.lowerTo = window
		return frames
	}
	return c.setNewWindow(frames, window) // the client may use it before we hear that it does
}

// acknowledged returns what the client is to be told now that it has followed
// some of our settings.
func (c *Conn) acknowledged() (frames []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unheard = max(0, c.unheard-1); c.unheard > 0 || c.lowerTo == 0 {
		return nil
	}
	frames = c.setNewWindow(frames, c.lowerTo)
	c.lowerTo = 0
	return c.adapt(frames)
}

// setNewWindow changes newWindow, and with it what may come on all streams that
// are open. The caller holds mu.
func (c *Conn) setNewWindow(frames []byte, window int64) []byte {
	change := window - c.newWindow
	c.newWindow = window
	for _, s := range c.streams {
		s.recvWindow += change
		switch {
		case s.gotEnd:
		case change > 0:
			s.limit = max(s.limit, window)
		case s.buffered > 0:
			s.limit = min(s.limit, narrowWindow)
		default:
			// No reading of it is going to renew what was just withdrawn.
			frames = s.renew(frames)
		}
	}
	return frames
}

// renew lets the client go on sending on the connection. The caller holds mu.
func (c *Conn) renew(frames []byte) []byte {
	frames = c.adapt(frames)
	due := min(c.limits.window, c.limits.total-c.buffered) - c.recvWindow
	if due < c.limits.window/4 {
		return frames
	}
	c.recvWindow += due
	return appendUint32Frame(frames, http2.FrameWindowUpdate, 0, uint32(due))
}

// queue sends small frames with the next write, which is at once unless
// somebody is writing. The goroutine that reads from the client never waits for
// it to read: with wait false, somebody else does.
func (c *Conn) queue(frames []byte, wait bool) {
	if len(frames) == 0 {
		return
	}
	c.cmu.Lock()
	c.control = append(c.control, frames...)
	c.sendQueued(wait)
}

// ending is how a stream that was closed ends for its client.
type ending struct {
	stream *Stream
	reset  bool // the client was not finished
}

const endingLen = 64 // about what one takes, of maxControl

// conclude tells the end of a stream as queue does, without waiting.
func (c *Conn) conclude(e ending) {
	c.cmu.Lock()
	c.endings = append(c.endings, e)
	c.sendQueued(false)
}

// sendQueued sees to it that what was queued is sent. The caller holds cmu,
// which it releases.
func (c *Conn) sendQueued(wait bool) {
	full := len(c.control)+endingLen*len(c.endings) > maxControl
	if full {
		c.control, c.endings = nil, nil
	}
	c.queued.Store(!full)
	c.cmu.Unlock()
	if full {
		// net.Close would wait for the client as well.
		go c.end(errDeaf)
		return
	}
	if !c.wmu.TryLock() {
		return // whoever holds it sends them, see unlockWrite
	}
	if wait {
		c.unlockWrite()
	} else {
		go c.unlockWrite()
	}
}

var errDeaf = errors.New("http2: the client does not read our answers")

// unlockWrite sends the frames that were queued meanwhile and releases wmu. A
// frame queued after that look finds wmu free, or somebody else holding it.
// What the batch holds is left to a stream that waits for wmu, if there is one:
// it ends up here as well.
func (c *Conn) unlockWrite() {
	for {
		var err error
		if c.queued.Load() {
			c.cmu.Lock()
			control, endings := c.control, c.endings
			c.control, c.endings = c.spare[:0], nil
			c.queued.Store(false)
			c.cmu.Unlock()
			frames := control
			if len(endings) > 0 {
				frames = make([]byte, 0, endingLen*len(endings)+len(control))
				for _, e := range endings {
					frames = e.append(frames)
				}
				frames = append(frames, control...) // among it answers to what came too late
			}
			c.batch.expect(c.writers.Load() > 0)
			err = c.write(frames)
			if c.spare = control; cap(control) > 4<<10 {
				c.spare = nil
			}
		}
		if err == nil && (c.writers.Load() == 0 || !c.batch.room(0)) {
			err = c.batch.flush()
		}
		c.wmu.Unlock()
		if err != nil {
			c.end(err)
			return
		}
		if !c.queued.Load() || !c.wmu.TryLock() {
			return
		}
	}
}

// append adds the frames that tell the end to b. The caller holds wmu.
func (e ending) append(b []byte) []byte {
	s := e.stream
	if s.ended {
		return b
	}
	switch {
	case !s.answered && s.status == 0: // there is nothing to be complete
		return appendUint32Frame(b, http2.FrameRSTStream, s.id, uint32(http2.ErrCodeCancel))
	case !s.answered:
		b = s.conn.headers(b, s.id, s.status, true, s.header, s.trailer)
	case len(s.trailer) > 0:
		b = s.conn.headers(b, s.id, 0, true, s.trailer)
	default:
		b = appendHeader(b, 0, http2.FrameData, http2.FlagDataEndStream, s.id)
	}
	s.answered, s.ended = true, true
	if e.reset {
		// The answer is complete, the rest of the question is not needed.
		b = appendUint32Frame(b, http2.FrameRSTStream, s.id, uint32(http2.ErrCodeNo))
	}
	return b
}

// headers appends to b a HEADERS frame, and what continues it. It begins an
// answer, or with status 0 it ends one. The caller holds wmu and sends it: what
// the client can read afterwards depends on it.
func (c *Conn) headers(b []byte, id uint32, status int, end bool, fields ...[]hpack.HeaderField) []byte {
	c.block.Reset()
	c.encoder.SetMaxDynamicTableSizeLimit(c.tableSize.Load())
	if status != 0 {
		_ = c.encoder.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	}
	for _, some := range fields {
		for _, field := range some {
			_ = c.encoder.WriteField(field)
		}
	}
	block := c.block.Bytes()
	var flags http2.Flags
	if end {
		flags = http2.FlagHeadersEndStream
	}
	b, kind := slices.Grow(b, headerLen+len(block)), http2.FrameHeaders
	for {
		part := block[:min(len(block), maxFrameSize)]
		if block = block[len(part):]; len(block) == 0 {
			flags |= http2.FlagHeadersEndHeaders
		}
		b = append(appendHeader(b, len(part), kind, flags, id), part...)
		if len(block) == 0 {
			return b
		}
		kind, flags = http2.FrameContinuation, 0
	}
}

// write sends b. The caller holds wmu.
func (c *Conn) write(b []byte) error {
	if now := time.Now(); now.After(c.extendAt) {
		c.mu.Lock()
		patience := c.idleFor
		c.mu.Unlock()
		c.extendAt = now.Add(patience / 4)
		_ = c.net.SetWriteDeadline(now.Add(patience))
	}
	_, err := c.net.Write(b)
	return err
}

func appendHeader(b []byte, length int, kind http2.FrameType, flags http2.Flags, id uint32) []byte {
	return append(b, byte(length>>16), byte(length>>8), byte(length), byte(kind), byte(flags),
		byte(id>>24), byte(id>>16), byte(id>>8), byte(id))
}

// appendUint32Frame is a WINDOW_UPDATE or RST_STREAM frame.
func appendUint32Frame(b []byte, kind http2.FrameType, id, value uint32) []byte {
	return binary.BigEndian.AppendUint32(appendHeader(b, 4, kind, 0, id), value)
}

// parseLength is a content-length header's value, or -1.
func parseLength(value string) int64 {
	n, err := strconv.ParseUint(value, 10, 63)
	if err != nil {
		return -1
	}
	return int64(n)
}
