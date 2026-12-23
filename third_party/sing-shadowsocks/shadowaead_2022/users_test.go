package shadowaead_2022

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func testPassword(name string) string {
	key := make([]byte, 16)
	copy(key, name)
	return base64.StdEncoding.EncodeToString(key)
}

type testHandler struct {
	users   chan string
	connect func(conn net.Conn)
	packets func(conn N.PacketConn)
}

func (h *testHandler) NewConnection(ctx context.Context, conn net.Conn, _ M.Metadata) error {
	user, _ := auth.UserFromContext[string](ctx)
	h.users <- user
	if h.connect != nil {
		h.connect(conn)
	}
	return nil
}

func (h *testHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, _ M.Metadata) error {
	user, _ := auth.UserFromContext[string](ctx)
	h.users <- user
	if h.packets != nil {
		h.packets(conn)
	}
	return nil
}

func (h *testHandler) NewError(context.Context, error) {}

func testService(t *testing.T, handler *testHandler) *MultiService[string] {
	t.Helper()
	service, err := NewMultiServiceWithPassword[string]("2022-blake3-aes-128-gcm", testPassword("server"), 500, handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func testClient(t *testing.T, name string) *Method {
	t.Helper()
	client, err := NewWithPassword("2022-blake3-aes-128-gcm", testPassword("server")+":"+testPassword(name), nil)
	if err != nil {
		t.Fatal(err)
	}
	return client.(*Method)
}

// loggedIn is whom a client with the key of name is taken for, by connections
// and by packets. It is nobody for "".
func loggedIn(t *testing.T, service *MultiService[string], name string) string {
	t.Helper()
	handler := service.handler.(*testHandler)
	client := testClient(t, name)

	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	go client.DialEarlyConn(local, M.ParseSocksaddr("example.com:443")).Write([]byte("hello"))
	err := service.NewConnection(context.Background(), remote, M.Metadata{})
	var user string
	if err == nil {
		user = <-handler.users
	}

	var sent bytes.Buffer
	packet := buf.NewPacket()
	packet.Resize(MaxPaddingLength+300, 0)
	packet.WriteString("hello")
	if err := client.DialPacketConn(&writeConn{Writer: &sent}).(*clientPacketConn).WritePacket(packet, M.ParseSocksaddr("example.com:443")); err != nil {
		t.Fatal(err)
	}
	received := buf.NewPacket()
	received.Write(sent.Bytes())
	packetErr := service.NewPacket(context.Background(), new(packetConn), received, M.Metadata{})
	if (packetErr == nil) != (err == nil) {
		t.Fatalf("a connection has %v, a packet %v", err, packetErr)
	}
	if packetErr == nil {
		if packetUser := <-handler.users; packetUser != user {
			t.Fatalf("a connection is of %q, a packet of %q", user, packetUser)
		}
	}
	return user
}

type writeConn struct {
	net.Conn
	io.Writer
}

func (c *writeConn) Write(p []byte) (int, error) { return c.Writer.Write(p) }

type packetConn struct {
	N.PacketConn
	sent chan []byte
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	c.sent <- append([]byte(nil), buffer.Bytes()...)
	buffer.Release()
	return nil
}

func (c *packetConn) Upstream() any { return nil }

func TestUsersComeAndGoOneByOne(t *testing.T) {
	service := testService(t, &testHandler{users: make(chan string, 1)})
	expect := func(name, user string) {
		t.Helper()
		if got := loggedIn(t, service, name); got != user {
			t.Fatalf("the key of %s is taken for %q, want %q", name, got, user)
		}
	}
	add := func(user, name string) {
		t.Helper()
		if err := service.AddUserWithPassword(user, testPassword(name)); err != nil {
			t.Fatal(err)
		}
	}
	expect("one", "")
	add("one", "one")
	add("two", "two")
	expect("one", "one")
	expect("two", "two")
	expect("three", "")

	service.RemoveUser("one")
	service.RemoveUser("nobody")
	expect("one", "")
	expect("two", "two")

	// Another key for the same user.
	add("two", "deux")
	expect("two", "")
	expect("deux", "two")

	// The same key for two users is that of the later one, until they go.
	add("twin", "deux")
	expect("deux", "twin")
	service.RemoveUser("twin")
	expect("deux", "two")
	add("twin", "deux")
	service.RemoveUser("two")
	expect("deux", "twin")
	service.RemoveUser("twin")
	expect("deux", "")
	if len(service.users.byUser) != 0 || len(service.users.byHash) != 0 {
		t.Fatal("something is left of removed users")
	}

	for _, password := range []string{"", "not base64", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if err := service.AddUserWithPassword("bad", password); err == nil {
			t.Fatalf("%q is a key", password)
		}
	}
	add("one", "one")
	if err := service.UpdateUsersWithPasswords([]string{"three", "bad"}, []string{testPassword("three"), ""}); err == nil {
		t.Fatal("a user without a key was added")
	}
	expect("one", "one")
	expect("three", "")
	if err := service.UpdateUsersWithPasswords([]string{"three", "two", "three"}, []string{testPassword("three"), testPassword("two"), testPassword("trois")}); err != nil {
		t.Fatal(err)
	}
	expect("one", "")
	expect("two", "two")
	expect("three", "")
	expect("trois", "three")

	// Whoever stays keeps what was made of the key.
	two, three := service.users.byUser["two"], service.users.byUser["three"]
	if err := service.UpdateUsersWithPasswords([]string{"one", "two", "three"}, []string{testPassword("one"), testPassword("two"), testPassword("three")}); err != nil {
		t.Fatal(err)
	}
	if service.users.byUser["two"] != two || service.users.byUser["three"] == three {
		t.Fatal("not exactly the unchanged users were kept")
	}
	for _, name := range []string{"one", "two", "three"} {
		expect(name, name)
	}
	expect("trois", "")
}

func BenchmarkUpdateUsers(b *testing.B) {
	users, passwords := make([]string, 20000), make([]string, 20000)
	for i := range users {
		users[i] = fmt.Sprint("user", i)
		passwords[i] = testPassword(users[i])
	}
	service, err := NewMultiServiceWithPassword[string]("2022-blake3-aes-128-gcm", testPassword("server"), 500, &testHandler{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		// Everyone, then all but one.
		n := len(users) - i%2
		if err := service.UpdateUsersWithPasswords(users[:n], passwords[:n]); err != nil {
			b.Fatal(err)
		}
	}
}

// A response starts with a chunk that has the length of the first piece of
// data in it. With more than fits, it used to have no room, or a wrong length.
func TestFirstWritesOfAnySize(t *testing.T) {
	for _, size := range []int{0, 1, 32768, 65400, 65463, 65464, 65535, 65536, 70000, 200000} {
		content := make([]byte, size)
		rand.Read(content)
		check := func(from io.Reader) error {
			got := make([]byte, len(content))
			if _, err := io.ReadFull(from, got); err != nil {
				return err
			}
			if !bytes.Equal(got, content) {
				return fmt.Errorf("%d bytes are not what was sent", size)
			}
			return nil
		}
		received := make(chan error, 1)
		service := testService(t, &testHandler{users: make(chan string, 1), connect: func(conn net.Conn) {
			received <- check(conn)
			if size%2 == 0 {
				if n, err := conn.Write(content); err != nil || n != size {
					t.Errorf("wrote %d of %d bytes, %v", n, size, err)
				}
				if _, err := conn.Write([]byte("end")); err != nil {
					t.Error(err)
				}
			} else if err := conn.(N.VectorisedWriter).WriteVectorised([]*buf.Buffer{buf.New(), buf.As(content), buf.As([]byte("end"))}); err != nil {
				t.Error(err)
			}
		}})
		if err := service.AddUserWithPassword("one", testPassword("one")); err != nil {
			t.Fatal(err)
		}
		local, remote := net.Pipe()
		go service.NewConnection(context.Background(), remote, M.Metadata{})
		client := testClient(t, "one").DialEarlyConn(local, M.ParseSocksaddr("example.com:443"))
		if n, err := client.Write(content); err != nil || n != size {
			t.Fatalf("wrote %d of %d bytes, %v", n, size, err)
		}
		if err := <-received; err != nil {
			t.Fatal("upload:", err)
		}
		if err := check(client); err != nil {
			t.Fatal("download:", err)
		}
		end := make([]byte, 3)
		if _, err := io.ReadFull(client, end); err != nil || string(end) != "end" {
			t.Fatalf("%q, %v after %d bytes", end, err, size)
		}
		local.Close()
		remote.Close()
	}
}

// Answers of DNS servers are padded, inside of what is encrypted. The padding
// was whatever the memory held before: what was sent for other users.
func TestPaddingTellsNothing(t *testing.T) {
	secret := bytes.Repeat([]byte("secret"), 100)
	handler := &testHandler{users: make(chan string, 1), packets: func(conn N.PacketConn) {
		for {
			packet := buf.NewPacket()
			destination, err := conn.ReadPacket(packet)
			if err != nil {
				return
			}
			packet.Release()
			answer := buf.NewPacket()
			for answer.FreeLen() > 0 {
				answer.Write(secret)
			}
			answer.Resize(MaxPaddingLength+300, 0)
			answer.WriteString("answer")
			if err := conn.WritePacket(answer, destination); err != nil {
				t.Error(err)
			}
		}
	}}
	service := testService(t, handler)
	if err := service.AddUserWithPassword("one", testPassword("one")); err != nil {
		t.Fatal(err)
	}
	method := testClient(t, "one")
	server := &packetConn{sent: make(chan []byte, 1)}
	var sent bytes.Buffer
	client := method.DialPacketConn(&writeConn{Writer: &sent}).(*clientPacketConn)
	for i := 0; i < 20; i++ {
		sent.Reset()
		packet := buf.NewPacket()
		packet.Resize(MaxPaddingLength+300, 0)
		packet.WriteString("question")
		if err := client.WritePacket(packet, M.ParseSocksaddr("8.8.8.8:53")); err != nil {
			t.Fatal(err)
		}
		received := buf.NewPacket()
		received.Write(sent.Bytes())
		if err := service.NewPacket(context.Background(), server, received, M.Metadata{}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			<-handler.users
		}

		answer := <-server.sent
		header := answer[:16]
		method.udpBlockDecryptCipher.Decrypt(header, header)
		open, err := method.constructor(SessionKey(method.pskList[len(method.pskList)-1], header[:8], method.keySaltLength))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := open.Open(nil, header[4:16], answer[16:], nil)
		if err != nil {
			t.Fatal(err)
		}
		const paddingAt = 1 + 8 + 8 + 2
		padding := plain[paddingAt : paddingAt+int(binary.BigEndian.Uint16(plain[paddingAt-2:]))]
		if len(padding) == 0 {
			t.Fatal("no padding")
		}
		if !bytes.Equal(padding, make([]byte, len(padding))) {
			t.Fatalf("the padding has %q", padding)
		}
	}
}
