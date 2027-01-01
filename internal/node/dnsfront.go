package node

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	dnsFrontMaxInflight = 4096
	dnsFrontTimeout     = 10 * time.Second
	dnsFrontIdle        = 2 * time.Minute
	dnsResolvedAddress  = "127.0.0.53:53"
)

type dnsRoute struct {
	domain, backend string
	tcp, bridge     bool
	allow           func(net.IP) bool
}

type dnsFront struct {
	routes   []dnsRoute
	resolver string
	packets  net.PacketConn
	listener net.Listener
	slots    chan struct{}
	stop     context.CancelFunc
	ctx      context.Context
	wg       sync.WaitGroup
	fallback string
	mu       sync.Mutex
	sessions map[string]net.Conn
}

func startDNSFront(address string, routes []dnsRoute, resolver, fallback string, tcp bool) (*dnsFront, error) {
	routes = slices.Clone(routes)
	slices.SortStableFunc(routes, func(a, b dnsRoute) int { return len(b.domain) - len(a.domain) })
	packets, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	var listener net.Listener
	if tcp {
		if listener, err = net.Listen("tcp", packets.LocalAddr().String()); err != nil {
			_ = packets.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	front := &dnsFront{
		routes: routes, resolver: resolver, packets: packets, listener: listener,
		slots: make(chan struct{}, dnsFrontMaxInflight), ctx: ctx, stop: cancel,
		fallback: fallback, sessions: map[string]net.Conn{},
	}
	front.wg.Add(1)
	go front.serveUDP()
	if listener != nil {
		front.wg.Add(1)
		go front.serveTCP()
	}
	return front, nil
}

func (f *dnsFront) Close() {
	f.stop()
	_ = f.packets.Close()
	if f.listener != nil {
		_ = f.listener.Close()
	}
	f.wg.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, session := range f.sessions {
		_ = session.Close()
	}
}

func (f *dnsFront) route(name string, source net.IP) dnsRoute {
	for _, route := range f.routes {
		if name == route.domain || strings.HasSuffix(name, "."+route.domain) {
			if route.allow != nil && !isLocalSource(source) && !route.allow(source) {
				return dnsRoute{}
			}
			return route
		}
	}
	if isLocalSource(source) {
		return dnsRoute{backend: f.resolver, tcp: true}
	}
	return dnsRoute{}
}

func (f *dnsFront) serveUDP() {
	defer f.wg.Done()
	buffer := make([]byte, 65535)
	for {
		size, client, err := f.packets.ReadFrom(buffer)
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			continue
		}
		name, end, ok := dnsQuestion(buffer[:size])
		source, isUDP := client.(*net.UDPAddr)
		if !isUDP {
			continue
		}
		if !ok {
			f.forwardFallback(buffer[:size], client)
			continue
		}
		backend := f.route(name, source.IP).backend
		if backend == "" {
			_, _ = f.packets.WriteTo(dnsRefused(buffer[:end]), client)
			continue
		}
		select {
		case f.slots <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buffer[:size]...)
		go f.relayUDP(query, client, backend)
	}
}

func (f *dnsFront) forwardFallback(packet []byte, client net.Addr) {
	if f.fallback == "" {
		return
	}
	key := client.String()
	f.mu.Lock()
	defer f.mu.Unlock()
	session := f.sessions[key]
	if session == nil {
		if len(f.sessions) >= dnsFrontMaxInflight {
			return
		}
		var err error
		if session, err = net.Dial("udp", f.fallback); err != nil {
			return
		}
		f.sessions[key] = session
		go f.returnFallback(key, session, client)
	}
	_ = session.SetReadDeadline(time.Now().Add(dnsFrontIdle))
	_, _ = session.Write(packet)
}

func (f *dnsFront) returnFallback(key string, session net.Conn, client net.Addr) {
	defer func() {
		_ = session.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.sessions[key] == session {
			delete(f.sessions, key)
		}
	}()
	reply := make([]byte, 65535)
	for {
		size, err := session.Read(reply)
		if err != nil {
			return
		}
		_, _ = f.packets.WriteTo(reply[:size], client)
	}
}

func (f *dnsFront) relayUDP(query []byte, client net.Addr, backend string) {
	defer func() { <-f.slots }()
	if reply := exchangeUDP(backend, query); reply != nil {
		_, _ = f.packets.WriteTo(reply, client)
	}
}

func exchangeUDP(backend string, query []byte) []byte {
	upstream, err := net.Dial("udp", backend)
	if err != nil {
		return nil
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(dnsFrontTimeout))
	if _, err := upstream.Write(query); err != nil {
		return nil
	}
	reply := make([]byte, 65535)
	size, err := upstream.Read(reply)
	if err != nil {
		return nil
	}
	return reply[:size]
}

func (f *dnsFront) serveTCP() {
	defer f.wg.Done()
	for {
		client, err := f.listener.Accept()
		if err != nil {
			if f.ctx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case f.slots <- struct{}{}:
		default:
			_ = client.Close()
			continue
		}
		go f.relayTCP(client)
	}
}

func (f *dnsFront) relayTCP(client net.Conn) {
	defer func() { <-f.slots }()
	defer client.Close()
	defer context.AfterFunc(f.ctx, func() { _ = client.Close() })()
	source, isTCP := client.RemoteAddr().(*net.TCPAddr)
	if !isTCP {
		return
	}
	for {
		_ = client.SetDeadline(time.Now().Add(dnsFrontTimeout))
		var length [2]byte
		if _, err := io.ReadFull(client, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(client, query); err != nil {
			return
		}
		name, end, ok := dnsQuestion(query)
		if !ok {
			return
		}
		route := f.route(name, source.IP)
		if route.tcp {
			upstream, err := net.DialTimeout("tcp", route.backend, dnsFrontTimeout)
			if err != nil {
				return
			}
			defer upstream.Close()
			if _, err := upstream.Write(append(length[:], query...)); err != nil {
				return
			}
			relayStreams(client, upstream, dnsFrontIdle)
			return
		}
		if route.backend != "" && !route.bridge {
			return
		}
		var reply []byte
		if route.backend == "" {
			reply = dnsRefused(query[:end])
		} else if reply = exchangeUDP(route.backend, query); reply == nil {
			return
		}
		if _, err := client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
			return
		}
	}
}

func relayStreams(left, right net.Conn, idle time.Duration) {
	touch := func() {
		deadline := time.Now().Add(idle)
		_ = left.SetDeadline(deadline)
		_ = right.SetDeadline(deadline)
	}
	touch()
	done := make(chan struct{})
	pipe := func(dst, src net.Conn) {
		buffer := make([]byte, 32<<10)
		for {
			size, err := src.Read(buffer)
			if size > 0 {
				touch()
				if _, writeErr := dst.Write(buffer[:size]); writeErr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}
	go func() {
		pipe(right, left)
		close(done)
	}()
	pipe(left, right)
	<-done
}

func dnsQuestion(message []byte) (string, int, bool) {
	if len(message) < 12 || message[2]&0x80 != 0 || binary.BigEndian.Uint16(message[4:6]) == 0 {
		return "", 0, false
	}
	labels := []string{}
	offset := 12
	for {
		if offset >= len(message) {
			return "", 0, false
		}
		size := int(message[offset])
		offset++
		if size == 0 {
			break
		}
		if size > 63 || offset+size > len(message) {
			return "", 0, false
		}
		labels = append(labels, string(message[offset:offset+size]))
		offset += size
	}
	if offset+4 > len(message) {
		return "", 0, false
	}
	return strings.ToLower(strings.Join(labels, ".")), offset + 4, true
}

func dnsRefused(question []byte) []byte {
	reply := append([]byte(nil), question...)
	reply[2] = 0x80 | reply[2]&0x79
	reply[3] = 5
	binary.BigEndian.PutUint16(reply[4:6], 1)
	clear(reply[6:12])
	return reply
}

func isLocalSource(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || isInterfaceAddress(ip)
}

func isInterfaceAddress(ip net.IP) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && network.IP.Equal(ip) {
			return true
		}
	}
	return false
}
