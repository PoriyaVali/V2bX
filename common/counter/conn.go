package counter

import (
	"io"
	"net"

	"github.com/PoriyaVali/V2bX/common/udprelay"
	"github.com/sagernet/sing/common/bufio"

	"github.com/sagernet/sing/common/buf"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/network"
)

type ConnCounter struct {
	network.ExtendedConn
	takesBuffers bool // the connection has a way of its own to write one
	storages     []*TrafficStorage
	readFunc     network.CountFunc
}

// NewConnCounter counts this connection into every storage given.
//
// Variadic so one wrapper can feed several ledgers at once - today the user's
// total and, alongside it, that user's per-source-address total. Stacking two
// ConnCounters would look equivalent and is not: each declares its upstream
// replaceable and hands out its own CountFunc through UnwrapReader, so sing may
// take the inner one and skip the outer entirely. That failure is
// silent - data keeps flowing, one of the ledgers just stays at zero - which is
// exactly the shape of bug that cost a release to notice before. Counting both
// from a single wrapper removes the question.
func NewConnCounter(conn net.Conn, s ...*TrafficStorage) net.Conn {
	storages := append([]*TrafficStorage(nil), s...)
	_, takesBuffers := conn.(network.ExtendedWriter)
	return &ConnCounter{
		ExtendedConn: bufio.NewExtendedConn(conn),
		takesBuffers: takesBuffers,
		storages:     storages,
		readFunc: func(n int64) {
			for _, st := range storages {
				st.UpCounter.Add(n)
			}
		},
	}
}

func (c *ConnCounter) addUp(n int64) {
	for _, st := range c.storages {
		st.UpCounter.Add(n)
	}
}

func (c *ConnCounter) addDown(n int64) {
	for _, st := range c.storages {
		st.DownCounter.Add(n)
	}
}

// Add, not Store. These two used Store, which REPLACES the running total with
// the size of the last read or write instead of adding to it - so a connection
// that moved 300 bytes in three calls reported 100. Every other path here
// (ReadBuffer, WriteBuffer, and the CountFunc handed out by UnwrapReader)
// already accumulates correctly, which is why billing has held up: ConnCounter
// is an ExtendedConn, so sing's copy path prefers those. That also
// made this harmless enough to survive - it was inherited with the file rather
// than written here - but it is a mine for any caller that treats the counter as
// a plain net.Conn, whose traffic would silently go almost entirely uncounted.
func (c *ConnCounter) Read(b []byte) (n int, err error) {
	n, err = c.ExtendedConn.Read(b)
	if n > 0 {
		c.addUp(int64(n))
	}
	return
}

func (c *ConnCounter) Write(b []byte) (n int, err error) {
	n, err = c.ExtendedConn.Write(b)
	if n > 0 {
		c.addDown(int64(n))
	}
	return
}

func (c *ConnCounter) ReadBuffer(buffer *buf.Buffer) error {
	err := c.ExtendedConn.ReadBuffer(buffer)
	if err != nil {
		return err
	}
	if buffer.Len() > 0 {
		c.addUp(int64(buffer.Len()))
	}
	return nil
}

// WriteBuffer counts what was written, as Write does, though the write failed.
// The last one of a download over QUIC fails if the client hangs up as soon as
// it has everything: up to 64 KB were delivered and not billed. For the same
// reason there is no UnwrapWriter, which would have sing count only what
// succeeds.
func (c *ConnCounter) WriteBuffer(buffer *buf.Buffer) error {
	if !c.takesBuffers {
		defer buffer.Release()
		_, err := c.Write(buffer.Bytes())
		return err
	}
	dataLen := int64(buffer.Len())
	err := c.ExtendedConn.WriteBuffer(buffer)
	if err != nil {
		return err
	}
	if dataLen > 0 {
		c.addDown(dataLen)
	}
	return nil
}

func (c *ConnCounter) UnwrapReader() (io.Reader, []network.CountFunc) {
	return c.ExtendedConn, []network.CountFunc{
		c.readFunc,
	}
}

func (c *ConnCounter) Upstream() any {
	return c.ExtendedConn
}

type PacketConnCounter struct {
	network.PacketConn
	storages  []*TrafficStorage
	readFunc  network.CountFunc
	writeFunc network.CountFunc
	reader    udprelay.Reader // PacketConn's, for several datagrams at a time
	writer    udprelay.Writer
}

// Variadic for the same reason as NewConnCounter: one wrapper, several ledgers.
// UDP counts here too - the limiter registers a source address for packet
// connections as well, so leaving them out would make a UDP-only device look
// like it moved no traffic at all.
func NewPacketConnCounter(conn network.PacketConn, s ...*TrafficStorage) network.PacketConn {
	storages := append([]*TrafficStorage(nil), s...)
	return &PacketConnCounter{
		PacketConn: conn,
		storages:   storages,
		readFunc: func(n int64) {
			for _, st := range storages {
				st.UpCounter.Add(n)
			}
		},
		writeFunc: func(n int64) {
			for _, st := range storages {
				st.DownCounter.Add(n)
			}
		},
	}
}

func (p *PacketConnCounter) ReadPacket(buff *buf.Buffer) (destination M.Socksaddr, err error) {
	destination, err = p.PacketConn.ReadPacket(buff)
	if err != nil {
		return
	}
	if n := int64(buff.Len()); n > 0 {
		for _, st := range p.storages {
			st.UpCounter.Add(n)
		}
	}
	return
}

func (p *PacketConnCounter) WritePacket(buff *buf.Buffer, destination M.Socksaddr) (err error) {
	n := int64(buff.Len())
	err = p.PacketConn.WritePacket(buff, destination)
	if err != nil {
		return
	}
	if n > 0 {
		for _, st := range p.storages {
			st.DownCounter.Add(n)
		}
	}
	return
}

func (p *PacketConnCounter) ReadDatagrams() (datagrams [][]byte, addresses []M.Socksaddr, err error) {
	if p.reader == nil {
		p.reader = udprelay.NewReader(p.PacketConn)
	}
	datagrams, addresses, err = p.reader.ReadDatagrams()
	if err == nil {
		p.readFunc(udprelay.Size(datagrams))
	}
	return
}

func (p *PacketConnCounter) WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error {
	if p.writer == nil {
		p.writer = udprelay.NewWriter(p.PacketConn)
	}
	err := p.writer.WriteDatagrams(datagrams, addresses)
	if err == nil {
		p.writeFunc(udprelay.Size(datagrams))
	}
	return err
}

func (p *PacketConnCounter) UnwrapPacketReader() (network.PacketReader, []network.CountFunc) {
	return p.PacketConn, []network.CountFunc{
		p.readFunc,
	}
}

func (p *PacketConnCounter) UnwrapPacketWriter() (network.PacketWriter, []network.CountFunc) {
	return p.PacketConn, []network.CountFunc{
		p.writeFunc,
	}
}

func (p *PacketConnCounter) Upstream() any {
	return p.PacketConn
}
