package node

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

const socksMaxConnections = 4096

type localSocks struct {
	logins   []dnsLogin
	listener net.Listener
	slots    chan struct{}
	ctx      context.Context
	stop     context.CancelFunc
}

func startLocalSocks(logins []dnsLogin) (*localSocks, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &localSocks{logins: logins, listener: listener, slots: make(chan struct{}, socksMaxConnections), ctx: ctx, stop: cancel}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			select {
			case server.slots <- struct{}{}:
				go server.serve(connection)
			default:
				_ = connection.Close()
			}
		}
	}()
	return server, nil
}

func (s *localSocks) Close() {
	s.stop()
	_ = s.listener.Close()
}

func (s *localSocks) serve(client net.Conn) {
	defer func() { <-s.slots }()
	defer client.Close()
	defer context.AfterFunc(s.ctx, func() { _ = client.Close() })()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	target, err := s.handshake(client)
	if err != nil {
		return
	}
	upstream, err := dialPublicTarget(s.ctx, target)
	if err != nil {
		_, _ = client.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayStreams(client, upstream, 10*time.Minute)
}

func (s *localSocks) handshake(client net.Conn) (string, error) {
	read := func(size int) ([]byte, error) {
		buffer := make([]byte, size)
		_, err := io.ReadFull(client, buffer)
		return buffer, err
	}
	readField := func() ([]byte, error) {
		size, err := read(1)
		if err != nil {
			return nil, err
		}
		return read(int(size[0]))
	}
	version, err := read(1)
	if err != nil || version[0] != 5 {
		return "", errors.New("not a SOCKS5 client")
	}
	if _, err := readField(); err != nil {
		return "", err
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return "", err
	}
	if _, err := read(1); err != nil {
		return "", err
	}
	user, err := readField()
	if err != nil {
		return "", err
	}
	password, err := readField()
	if err != nil {
		return "", err
	}
	valid := 0
	for _, login := range s.logins {
		valid |= subtle.ConstantTimeCompare(user, []byte(login.User)) & subtle.ConstantTimeCompare(password, []byte(login.Password))
	}
	if valid != 1 {
		_, _ = client.Write([]byte{1, 1})
		return "", errors.New("wrong credentials")
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return "", err
	}
	request, err := read(4)
	if err != nil {
		return "", err
	}
	if request[1] != 1 {
		_, _ = client.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", errors.New("only CONNECT is supported")
	}
	var host []byte
	switch request[3] {
	case 1:
		host, err = read(net.IPv4len)
		host = []byte(net.IP(host).String())
	case 4:
		host, err = read(net.IPv6len)
		host = []byte(net.IP(host).String())
	case 3:
		host, err = readField()
	default:
		return "", errors.New("unsupported address type")
	}
	if err != nil {
		return "", err
	}
	port, err := read(2)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(string(host), strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}

func dialPublicTarget(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	err = errors.New("target is not a public address")
	for _, ip := range addresses {
		if !isPublicTarget(ip) {
			continue
		}
		var connection net.Conn
		if connection, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			return connection, nil
		}
	}
	return nil, err
}

func isPublicTarget(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || v4[0] == 100 && v4[1]&0xc0 == 64) {
		return false
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !isInterfaceAddress(ip)
}
