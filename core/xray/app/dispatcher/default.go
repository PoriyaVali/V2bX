package dispatcher

//go:generate go run github.com/xtls/xray-core/common/errors/errorgen

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/localip"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/PoriyaVali/V2bX/common/sockopt"
	"github.com/PoriyaVali/V2bX/limiter"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader
	cache  buf.MultiBuffer
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	// A reader may return its final bytes together with EOF. Keep those
	// bytes for the outbound even when sniffing stops on the error.
	return err
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	if p, ok := r.reader.(*pipe.Reader); ok {
		p.Interrupt()
	}
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm          outbound.Manager
	router       routing.Router
	policy       policy.Manager
	stats        stats.Manager
	fdns         dns.FakeDNSEngine
	Counter      sync.Map
	LinkManagers sync.Map // map[string]*LinkManager
	userStateMu  sync.RWMutex
	revokedUsers map[string]struct{}
	// NotSentLowat is each inbound's TCP_NOTSENT_LOWAT in bytes (tag -> int).
	// It is set on every connection dispatched from that inbound whose socket
	// can be reached: a listener's value does not carry over to the
	// connections it accepts, so xray's own sockopt settings cannot do it.
	NotSentLowat sync.Map
	// notSentLowatSet counts connections whose socket got it. Connections
	// whose transport hides the socket (websocket) are not counted.
	notSentLowatSet atomic.Int64
}

// NotSentLowatSet is how many connections have had TCP_NOTSENT_LOWAT set.
func (d *DefaultDispatcher) NotSentLowatSet() int64 { return d.notSentLowatSet.Load() }

// tuneSocket applies the inbound's per-connection socket settings.
func (d *DefaultDispatcher) tuneSocket(in *session.Inbound) {
	v, ok := d.NotSentLowat.Load(in.Tag)
	if !ok || in.Conn == nil {
		return
	}
	var conn any = in.Conn
	if cc, ok := conn.(*stat.CounterConnection); ok {
		conn = cc.Connection
	}
	if sockopt.SetNotSentLowat(conn, v.(int)) {
		d.notSentLowatSet.Add(1)
	}
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DefaultDispatcher)
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, dc dns.Client) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				d.fdns = fdns
			})
			return d.Init(config.(*Config), om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(config *Config, om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	return nil
}

// Type implements common.HasType.
func (*DefaultDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

// AllowUser clears any prior revocation so a newly added or re-added user can
// open connections again.
func (d *DefaultDispatcher) AllowUser(email string) {
	d.userStateMu.Lock()
	delete(d.revokedUsers, email)
	d.userStateMu.Unlock()
}

// RevokeUser marks email revoked, detaches its LinkManager atomically with
// respect to registerLink, and closes all active links outside the lock.
func (d *DefaultDispatcher) RevokeUser(email string) {
	d.userStateMu.Lock()
	if d.revokedUsers == nil {
		d.revokedUsers = make(map[string]struct{})
	}
	d.revokedUsers[email] = struct{}{}
	v, ok := d.LinkManagers.LoadAndDelete(email)
	d.userStateMu.Unlock()
	if ok {
		v.(*LinkManager).CloseAll()
	}
}

// registerLink registers writer/reader for email unless the user has been
// revoked. Holding userStateMu.RLock across the check and AddLink guarantees a
// concurrent RevokeUser either sees and closes this link or rejects it here.
func (d *DefaultDispatcher) registerLink(email string, writer *ManagedWriter, reader buf.Reader, max int) (*LinkManager, error) {
	d.userStateMu.RLock()
	if _, revoked := d.revokedUsers[email]; revoked {
		d.userStateMu.RUnlock()
		return nil, errUserRemoved
	}
	lm := d.linkManager(email)
	writer.manager = lm
	err := lm.AddLink(writer, reader, max)
	d.userStateMu.RUnlock()
	if err != nil {
		return nil, err
	}
	return lm, nil
}

// linkManager returns the user's connection set, creating it once. Load then
// Store let two first connections each create one; the one overwritten held a
// connection that removing the user never closed.
func (d *DefaultDispatcher) linkManager(email string) *LinkManager {
	if v, ok := d.LinkManagers.Load(email); ok {
		return v.(*LinkManager)
	}
	v, _ := d.LinkManagers.LoadOrStore(email, &LinkManager{links: make(map[*ManagedWriter]buf.Reader)})
	return v.(*LinkManager)
}

// trafficCounter returns the inbound's traffic ledger, creating it once. Load
// then Store let two first connections on a fresh inbound each create one, and
// the traffic counted into the overwritten one was never reported.
func (d *DefaultDispatcher) trafficCounter(tag string) *counter.TrafficCounter {
	if v, ok := d.Counter.Load(tag); ok {
		return v.(*counter.TrafficCounter)
	}
	v, _ := d.Counter.LoadOrStore(tag, counter.NewTrafficCounter())
	return v.(*counter.TrafficCounter)
}

func (d *DefaultDispatcher) getLink(ctx context.Context, network net.Network) (*transport.Link, *transport.Link, *limiter.Limiter, error) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		d.tuneSocket(sessionInbound)
		// Speed Limit and Device Limit
		_, reject := limit.CheckLimit(user.Email,
			sessionInbound.Source.Address.IP().String(),
			network == net.Network_TCP,
			sessionInbound.Source.Network == net.Network_TCP && !localip.IsNodeOwned(sessionInbound.Source.Address.IP().String()))
		if reject {
			errors.LogInfo(ctx, "Limited ", user.Email, " by conn or ip")
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, errors.New("Limited ", user.Email, " by conn or ip")
		}
		inboundConn := sessionInbound.Conn
		managedWriter := &ManagedWriter{
			writer: uplinkWriter,
			// Both ways. With only the upload closed the outbound saw a client
			// that has said all it had to say, and what a removed user was
			// loading went on for as long as the site kept sending.
			end: func() {
				common.Interrupt(uplinkReader)
				common.Interrupt(downlinkReader)
				if inboundConn != nil {
					// The inbound may be waiting for a client that takes
					// nothing. A UDP session has no connection here.
					go inboundConn.Close()
				}
			},
		}
		if _, err := d.registerLink(user.Email, managedWriter, outboundLink.Reader, limit.MaxConns); err != nil {
			errors.LogInfo(ctx, "Refused ", user.Email, ": ", err)
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, errors.New("Refused ", user.Email, ": ", err)
		}
		inboundLink.Writer = managedWriter
		// Keep the live wrapper even while unlimited, so a later plan edit or
		// dynamic throttle reaches this established connection.
		live := limit.RateLimiter(user.Email)
		sessionInbound.CanSpliceCopy = 3
		inboundLink.Writer = rate.NewRateLimitWriter(inboundLink.Writer, live)
		outboundLink.Writer = rate.NewRateLimitWriter(outboundLink.Writer, live)
		ts := d.trafficCounter(sessionInbound.Tag).GetCounter(user.Email)
		upcounter := &counter.XrayTrafficCounter{V: &ts.UpCounter}
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter}
		inboundLink.Writer = &dispatcher.SizeStatWriter{
			Counter: upcounter,
			Writer:  inboundLink.Writer,
		}
		outboundLink.Writer = &dispatcher.SizeStatWriter{
			Counter: downcounter,
			Writer:  outboundLink.Writer,
		}
	}

	return inboundLink, outboundLink, limit, nil
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	// Ported from upstream v26: ExcludeForDomain stopped being a []string that
	// this loop matched by hand (exact, or "regexp:" prefix) and became a
	// geodata.DomainMatcher, with a sibling matcher for IPs that did not exist
	// before. Keeping the old loop was not an option - it no longer compiles -
	// and reimplementing the matching here would drift from whatever upstream's
	// matcher actually does.
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			destination.Address.Family().IsIP() && fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*transport.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	sniffingRequest := content.SniffingRequest
	inbound, outbound, l, err := d.getLink(ctx, destination.Network)
	if err != nil {
		return nil, err
	}
	if !sniffingRequest.Enabled {
		go d.routedDispatch(ctx, outbound, destination, l, "")
	} else {
		go func() {
			cReader := &cachedReader{
				reader: outbound.Reader.(*pipe.Reader),
			}
			outbound.Reader = cReader
			result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
			if err == nil {
				content.Protocol = result.Protocol()
			}
			if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
				domain := result.Domain()
				errors.LogInfo(ctx, "sniffed domain: ", domain)
				destination.Address = net.ParseAddress(domain)
				protocol := result.Protocol()
				if resComp, ok := result.(SnifferResultComposite); ok {
					protocol = resComp.ProtocolForDomainResult()
				}
				isFakeIP := false
				if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && ob.Target.Address.Family().IsIP() && fkr0.IsIPInIPPool(ob.Target.Address) {
					isFakeIP = true
				}
				if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
			d.routedDispatch(ctx, outbound, destination, l, content.Protocol)
		}()
	}
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	// Every link gets the timeout wrapper, as upstream's WrapLink does, not
	// only a user's: sniffing below reads through it as a buf.TimeoutReader,
	// and an inbound with no V2bX users (an operator's own socks, http or
	// dokodemo inbound) hands over a plain reader - the unguarded assertion
	// panicked and took the process down on that inbound's first connection.
	// The wrapper does not pass Interrupt on, so a refused connection below
	// interrupts the inbound's own reader.
	rawReader := outbound.Reader
	timeoutReader := &buf.TimeoutWrapperReader{Reader: rawReader}
	outbound.Reader = timeoutReader

	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outbound.Writer)
			common.Interrupt(rawReader)
			return errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		d.tuneSocket(sessionInbound)
		// Speed Limit and Device Limit
		_, reject := limit.CheckLimit(user.Email,
			sessionInbound.Source.Address.IP().String(),
			destination.Network == net.Network_TCP,
			sessionInbound.Source.Network == net.Network_TCP && !localip.IsNodeOwned(sessionInbound.Source.Address.IP().String()))
		if reject {
			errors.LogInfo(ctx, "Limited ", user.Email, " by conn or ip")
			common.Close(outbound.Writer)
			common.Interrupt(rawReader)
			return errors.New("Limited ", user.Email, " by conn or ip")
		}
		// Closing a pipe ends a Dispatch link. This link is the inbound's own
		// reader and writer, and closing those ends it only where the writer
		// happens to close something: VLESS over TLS or WebSocket writes
		// straight to the connection. Under Vision, VLESS encryption, XHTTP
		// or HTTPUpgrade, and for VLESS's own UDP, the writer is a wrapper
		// with no Close, and a user the panel removed kept every connection
		// they had open, for as long as they went on using it. The link ends
		// with its context, which stops the outbound, and with the inbound's
		// connection.
		linkCtx, endLink := context.WithCancel(ctx)
		defer endLink()
		ctx = linkCtx
		inboundConn := sessionInbound.Conn
		rawWriter := outbound.Writer
		managedWriter := &ManagedWriter{
			writer: rawWriter,
			end: func() {
				endLink()
				if inboundConn != nil {
					// Not on the caller's time: a TLS close waits to write.
					go inboundConn.Close()
				}
			},
		}
		live := limit.RateLimiter(user.Email)
		counterReader := &CounterReader{
			Reader:  timeoutReader,
			Limiter: live,
			Context: linkCtx,
		}
		lm, err := d.registerLink(user.Email, managedWriter, counterReader, limit.MaxConns)
		if err != nil {
			errors.LogInfo(ctx, "Refused ", user.Email, ": ", err)
			common.Close(rawWriter)
			common.Interrupt(rawReader)
			return errors.New("Refused ", user.Email, ": ", err)
		}
		defer lm.RemoveWriter(managedWriter)
		sessionInbound.CanSpliceCopy = 3
		// One bucket for both directions, as Dispatch limits both its pipes.
		// Only the writer was limited here, so a VLESS upload ran at full
		// speed whatever the user's plan allowed.
		ts := d.trafficCounter(sessionInbound.Tag).GetCounter(user.Email)
		counterReader.Counter = &ts.UpCounter
		outbound.Reader = counterReader
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter}
		outbound.Writer = &dispatcher.SizeStatWriter{
			Counter: downcounter,
			Writer:  rate.NewRateLimitWriter(managedWriter, live),
		}
	}

	sniffingRequest := content.SniffingRequest
	if !sniffingRequest.Enabled {
		d.routedDispatch(ctx, outbound, destination, limit, "")
	} else {
		cReader := &cachedReader{
			reader: outbound.Reader.(buf.TimeoutReader),
		}
		outbound.Reader = cReader
		result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		d.routedDispatch(ctx, outbound, destination, limit, content.Protocol)
	}

	return nil
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(ctx)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *transport.Link, destination net.Destination, l *limiter.Limiter, protocol string) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	// xray dispatches with no inbound at all (DNS over TCP/DoH outside a
	// connection, reverse bridges), and an operator's own inbound has a user
	// with no email; neither has a limiter. Upstream handles both, and the
	// panel's rules only apply to a node's users - the same test getLink and
	// DispatchLink make.
	sessionInbound := session.InboundFromContext(ctx)
	if sessionInbound != nil && sessionInbound.User != nil && len(sessionInbound.User.Email) > 0 {
		if l == nil {
			var err error
			l, err = limiter.GetLimiter(sessionInbound.Tag)
			if err != nil {
				errors.LogError(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			}
		}
		if l != nil {
			var destStr string
			if destination.Address.Family().IsDomain() {
				destStr = destination.Address.Domain()
			} else {
				destStr = destination.Address.IP().String()
			}
			if reject, kind := l.CheckDestinationRule(destStr, destination.Port.Value()); reject {
				errors.LogError(ctx, fmt.Sprintf(
					"User %s access %s %s reject by %s rule",
					sessionInbound.User.Email,
					destination.Network, destination.NetAddr(), kind))
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if destination.Network == net.Network_UDP && l.CheckProtocolRule("udp") {
				errors.LogError(ctx, fmt.Sprintf(
					"User %s access protocol udp reject by rule",
					sessionInbound.User.Email))
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if len(protocol) != 0 {
				if l.CheckProtocolRule(protocol) {
					errors.LogError(ctx, fmt.Sprintf(
						"User %s access protocol %s reject by rule",
						sessionInbound.User.Email,
						protocol))
					common.Close(link.Writer)
					common.Interrupt(link.Reader)
					return
				}
			}
			// The rules above judged the session's first destination; each
			// datagram of a full-cone UDP session names its own.
			if destination.Network == net.Network_UDP {
				link.Reader = newUDPRuleReader(ctx, link.Reader, l, sessionInbound.User.Email, ob.OriginalTarget, destination)
			}
		}
	}

	var handler outbound.Handler

	routingLink := routing_session.AsRoutingContext(ctx)
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.GetOutboundTag()
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if route.GetRuleTag() == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.GetRuleTag(), "] so taking detour [", outTag, "] for [", destination, "]")
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	ob.Tag = handler.Tag()
	if accessMessage := log.AccessMessageFromContext(ctx); accessMessage != nil {
		if tag := handler.Tag(); tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		log.Record(accessMessage)
	}

	handler.Dispatch(ctx, link)
}
