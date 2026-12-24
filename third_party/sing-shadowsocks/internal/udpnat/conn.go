package udpnat

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// What may wait for the reader of a session. A fast client's burst has more
// than a hundred datagrams, all of which are here before the reader is awake.
const (
	mostDatagrams = 512
	mostData      = 512 << 10
)

var (
	_ N.PacketConn       = (*Conn)(nil)
	_ N.PacketReadWaiter = (*Conn)(nil)
)

// Conn is the connection of one session. One goroutine may read while another
// writes. It holds memory only while there is something to read.
type Conn struct {
	destination M.Socksaddr
	writer      N.PacketWriter
	arrived     chan struct{} // tells the reader that waiting is new
	done        chan struct{}
	deadline    pipe.Deadline

	access  sync.Mutex
	client  M.Socksaddr // where the last datagram came from
	closed  bool
	waiting *queue // nil: nothing

	// The reader's.
	taken   *queue // what was waiting, read but for the first next
	next    int
	options N.ReadWaitOptions
}

type queue struct {
	buffers      []*buf.Buffer // nil: is somebody else's by now
	datagrams    [][]byte
	destinations []M.Socksaddr
	size         int
}

var queues = sync.Pool{New: func() any { return new(queue) }}

func (q *queue) release() {
	for i, buffer := range q.buffers {
		buffer.Release()
		q.buffers[i], q.datagrams[i], q.destinations[i] = nil, nil, M.Socksaddr{}
	}
	q.buffers, q.datagrams, q.destinations, q.size = q.buffers[:0], q.datagrams[:0], q.destinations[:0], 0
	queues.Put(q)
}

func newConn(metadata M.Metadata) *Conn {
	return &Conn{
		client:      metadata.Source,
		destination: metadata.Destination,
		arrived:     make(chan struct{}, 1),
		done:        make(chan struct{}),
		deadline:    pipe.MakeDeadline(),
	}
}

// push takes a datagram and its buffer, unless the session has ended. What
// there is no room for is lost, as it is on a link that is too slow.
func (c *Conn) push(buffer *buf.Buffer, metadata M.Metadata) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return false
	}
	c.client = metadata.Source
	q := c.waiting
	if q == nil {
		q = queues.Get().(*queue)
		c.waiting = q
		select {
		case c.arrived <- struct{}{}:
		default:
		}
	} else if len(q.buffers) >= mostDatagrams || q.size+buffer.Len() > mostData {
		buffer.Release()
		return true
	}
	q.buffers = append(q.buffers, buffer)
	q.datagrams = append(q.datagrams, buffer.Bytes())
	q.destinations = append(q.destinations, metadata.Destination)
	q.size += buffer.Len()
	return true
}

// wait returns once there is a datagram at next of taken.
func (c *Conn) wait() error {
	if c.taken != nil {
		if c.next < len(c.taken.buffers) {
			return nil
		}
		c.taken.release()
		c.taken = nil
	}
	for {
		c.access.Lock()
		closed := c.closed
		c.taken, c.waiting = c.waiting, nil
		c.access.Unlock()
		if c.taken != nil {
			c.next = 0
			return nil
		}
		if closed {
			return io.ErrClosedPipe
		}
		select {
		case <-c.arrived:
		case <-c.done:
		case <-c.deadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

// ReadDatagrams waits for datagrams and returns all there are, and where each
// is to go. It is the caller's until it reads again.
func (c *Conn) ReadDatagrams() (datagrams [][]byte, destinations []M.Socksaddr, err error) {
	if err = c.wait(); err != nil {
		return nil, nil, err
	}
	next := c.next
	c.next = len(c.taken.buffers)
	return c.taken.datagrams[next:], c.taken.destinations[next:], nil
}

func (c *Conn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	if err = c.wait(); err != nil {
		return M.Socksaddr{}, err
	}
	datagram, destination := c.taken.datagrams[c.next], c.taken.destinations[c.next]
	c.next++
	_, err = buffer.Write(datagram)
	return destination, err
}

func (c *Conn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.options = options
	return false
}

func (c *Conn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	if c.options.NeedHeadroom() {
		if err = c.wait(); err != nil {
			return nil, M.Socksaddr{}, err
		}
		buffer = c.options.NewPacketBuffer()
		if destination, err = c.ReadPacket(buffer); err != nil {
			buffer.Release()
			return nil, M.Socksaddr{}, err
		}
		c.options.PostReturn(buffer)
		return buffer, destination, nil
	}
	if err = c.wait(); err != nil {
		return nil, M.Socksaddr{}, err
	}
	buffer, destination = c.taken.buffers[c.next], c.taken.destinations[c.next]
	c.taken.buffers[c.next] = nil
	c.next++
	return buffer, destination, nil
}

func (c *Conn) WritePacket(buffer *buf.Buffer, source M.Socksaddr) error {
	if c.isDone() {
		buffer.Release()
		return io.ErrClosedPipe
	}
	return c.writer.WritePacket(buffer, source)
}

// WriteDatagrams sends datagrams to the client, together if there is a way to,
// and keeps nothing of them.
func (c *Conn) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	if c.isDone() {
		return io.ErrClosedPipe
	}
	if writer, several := c.writer.(DatagramWriter); several {
		return writer.WriteDatagrams(datagrams, sources)
	}
	front, rear := N.CalculateFrontHeadroom(c.writer), N.CalculateRearHeadroom(c.writer)
	for i, datagram := range datagrams {
		buffer := buf.NewSize(front + len(datagram) + rear)
		buffer.Resize(front, 0)
		buffer.Write(datagram)
		if err := c.writer.WritePacket(buffer, sources[i]); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) isDone() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *Conn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	close(c.done)
	if c.waiting != nil {
		c.waiting.release()
		c.waiting = nil
	}
	return nil
}

// Client is where the session's last datagram came from.
func (c *Conn) Client() M.Socksaddr {
	c.access.Lock()
	defer c.access.Unlock()
	return c.client
}

func (c *Conn) LocalAddr() net.Addr                { return c.Client() }
func (c *Conn) RemoteAddr() net.Addr               { return c.destination }
func (c *Conn) SetDeadline(t time.Time) error      { return os.ErrInvalid }
func (c *Conn) SetWriteDeadline(t time.Time) error { return os.ErrInvalid }

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadline.Set(t)
	return nil
}

func (c *Conn) Upstream() any { return c.writer }
