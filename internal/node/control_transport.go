package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	randv2 "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/controltransport"
	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type savedControlTransport struct {
	Active  *nodev1.TransportProfile `json:"active,omitempty"`
	Pending *nodev1.TransportProfile `json:"pending,omitempty"`
}

type controlTransportServer struct {
	nodev1.UnimplementedTransportServiceServer
	mu     sync.RWMutex
	dir    string
	state  savedControlTransport
	ctx    context.Context
	tunnel *reverseListener
	jobs   map[uint64]context.CancelFunc
	errors map[uint64]string
}

func openControlTransport(ctx context.Context, dir, bootstrap string) (*controlTransportServer, error) {
	s := &controlTransportServer{
		dir: dir, ctx: ctx, jobs: make(map[uint64]context.CancelFunc), errors: make(map[uint64]string),
		tunnel: &reverseListener{incoming: make(chan net.Conn), closed: make(chan struct{})},
		state:  savedControlTransport{Active: &nodev1.TransportProfile{Direction: controltransport.Direct}},
	}
	if data, err := os.ReadFile(s.stateFile()); err == nil {
		if err := json.Unmarshal(data, &s.state); err != nil {
			return nil, fmt.Errorf("decode control transport state: %w", err)
		}
		if err := validateControlProfile(s.state.Active, true); err != nil {
			return nil, fmt.Errorf("invalid active control transport: %w", err)
		}
		if s.state.Pending != nil {
			if err := validateControlProfile(s.state.Pending, false); err != nil ||
				s.state.Pending.GetGeneration() <= s.state.Active.GetGeneration() {
				return nil, errors.New("invalid prepared control transport on disk")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if bootstrap != "" {
		info, err := os.Stat(bootstrap)
		if err != nil {
			return nil, fmt.Errorf("read control bootstrap: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > 128<<10 || info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("control bootstrap must be a private regular file (0600, max 128 KiB)")
		}
		data, err := os.ReadFile(bootstrap)
		if err != nil {
			return nil, err
		}
		profile := &nodev1.TransportProfile{}
		if err := protojson.Unmarshal(data, profile); err != nil {
			return nil, errors.New("invalid control bootstrap JSON")
		}
		if err := validateControlProfile(profile, false); err != nil {
			return nil, err
		}
		if profile.GetGeneration() > max(s.state.Active.GetGeneration(), s.state.Pending.GetGeneration()) {
			if err := s.save(savedControlTransport{Active: s.state.Active, Pending: profile}); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *controlTransportServer) stateFile() string {
	return filepath.Join(s.dir, "control-transport.json")
}

func (s *controlTransportServer) save(next savedControlTransport) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeControlFile(s.stateFile(), data); err != nil {
		return err
	}
	s.state = next
	return nil
}

func validateControlProfile(p *nodev1.TransportProfile, initial bool) error {
	if p == nil || (!initial && p.GetGeneration() == 0) || p.GetGeneration() > 1<<62 {
		return errors.New("invalid transport generation")
	}
	switch p.GetDirection() {
	case controltransport.Direct:
		return nil
	case controltransport.Reverse:
		if p.GetGeneration() == 0 {
			return errors.New("invalid reverse transport generation")
		}
		if err := controltransport.ValidateEndpoint(p.GetMasterEndpoint()); err != nil {
			return err
		}
		if _, err := controlMasterTLS(p); err != nil {
			return err
		}
		return profileProxy(p).Validate()
	default:
		return errors.New("invalid control direction")
	}
}

func profileProxy(p *nodev1.TransportProfile) controltransport.Proxy {
	proxy := p.GetProxy()
	return controltransport.Proxy{
		Type: proxy.GetType(), Host: proxy.GetHost(), Port: int(proxy.GetPort()),
		Username: proxy.GetUsername(), Password: proxy.GetPassword(),
	}
}

func controlMasterTLS(p *nodev1.TransportProfile) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(p.GetMasterEndpoint())
	if err != nil {
		return nil, errors.New("invalid master endpoint")
	}
	roots := x509.NewCertPool()
	if len(p.GetMasterTrustPem()) > 64<<10 || !roots.AppendCertsFromPEM([]byte(p.GetMasterTrustPem())) {
		return nil, errors.New("invalid master trust certificate")
	}
	return &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{controltransport.ALPN}}, nil
}

var identityLock sync.Mutex

// ControlTransportCertificate returns the public enrollment certificate. The private key stays in the node's data directory.
func ControlTransportCertificate(dir string) ([]byte, error) {
	_, certificate, err := controlIdentity(dir)
	return certificate, err
}

// RotateControlTransportCertificate replaces only the node's reverse identity.
func RotateControlTransportCertificate(dir string) ([]byte, error) {
	_, certificate, err := loadControlIdentity(dir, true)
	return certificate, err
}

func controlIdentity(dir string) (tls.Certificate, []byte, error) {
	return loadControlIdentity(dir, false)
}

func loadControlIdentity(dir string, rotate bool) (tls.Certificate, []byte, error) {
	identityLock.Lock()
	defer identityLock.Unlock()
	path := filepath.Join(dir, "control-tunnel-identity.pem")
	data, err := os.ReadFile(path)
	if rotate || errors.Is(err, os.ErrNotExist) {
		data, err = issueControlIdentity()
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		if err := writeControlFile(path, data); err != nil {
			return tls.Certificate{}, nil, err
		}
	} else if err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return pair, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), nil
}

func issueControlIdentity() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	spec := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Rebecca-node control"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, spec, spec, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(public, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...), nil
}

func (s *controlTransportServer) matchesActive(ctx context.Context) bool {
	route := reverseRoute(ctx)
	active := s.state.Active
	if route == 0 {
		return active.GetDirection() == controltransport.Direct && active.GetGeneration() == directRoute(ctx)
	}
	return active.GetDirection() == controltransport.Reverse && active.GetGeneration() == route
}

func (s *controlTransportServer) status(certificate string) *nodev1.TransportStatus {
	return &nodev1.TransportStatus{
		AppliedGeneration: s.state.Active.GetGeneration(), AppliedDirection: s.state.Active.GetDirection(),
		PreparedGeneration: s.state.Pending.GetGeneration(), CertificatePem: certificate,
		PendingError: s.errors[s.state.Pending.GetGeneration()],
	}
}

func (s *controlTransportServer) Prepare(ctx context.Context, profile *nodev1.TransportProfile) (*nodev1.TransportStatus, error) {
	if err := validateControlProfile(profile, false); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if !s.matchesActive(ctx) {
		return nil, status.Error(codes.FailedPrecondition, "prepare requires the active control connection")
	}
	var certificate []byte
	if profile.GetDirection() == controltransport.Reverse {
		var err error
		certificate, err = ControlTransportCertificate(s.dir)
		if err != nil {
			return nil, status.Error(codes.Internal, "could not load the node transport identity")
		}
	}
	if proto.Equal(s.state.Pending, profile) || proto.Equal(s.state.Active, profile) {
		return s.status(string(certificate)), nil
	}
	if profile.GetGeneration() <= max(s.state.Active.GetGeneration(), s.state.Pending.GetGeneration()) {
		return nil, status.Error(codes.FailedPrecondition, "stale or conflicting control transport generation")
	}
	if err := s.save(savedControlTransport{Active: s.state.Active, Pending: profile}); err != nil {
		return nil, status.Error(codes.Internal, "could not persist the prepared transport")
	}
	s.reconcileJobs()
	return s.status(string(certificate)), nil
}

func (s *controlTransportServer) Inspect(ctx context.Context, req *nodev1.TransportActivation) (*nodev1.TransportStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.matchesCandidate(ctx, req) {
		return nil, status.Error(codes.FailedPrecondition, "requested transport is unavailable on this connection")
	}
	return s.status(""), nil
}

func (s *controlTransportServer) matchesCandidate(ctx context.Context, req *nodev1.TransportActivation) bool {
	route := reverseRoute(ctx)
	switch req.GetDirection() {
	case controltransport.Direct:
		if route != 0 {
			return false
		}
	case controltransport.Reverse:
		if route == 0 || route != req.GetGeneration() {
			return false
		}
	default:
		return false
	}
	for _, profile := range []*nodev1.TransportProfile{s.state.Active, s.state.Pending} {
		if profile != nil && profile.GetDirection() == req.GetDirection() && profile.GetGeneration() == req.GetGeneration() {
			return true
		}
	}
	return false
}

func (s *controlTransportServer) Activate(ctx context.Context, req *nodev1.TransportActivation) (*nodev1.TransportStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if !s.matchesCandidate(ctx, req) {
		return nil, status.Error(codes.FailedPrecondition, "requested transport is unavailable on this connection")
	}
	if s.state.Active.GetGeneration() == req.GetGeneration() {
		return s.status(""), nil
	}
	if err := s.save(savedControlTransport{Active: s.state.Pending}); err != nil {
		return nil, status.Error(codes.Internal, "could not persist activation")
	}
	s.reconcileJobs()
	return s.status(""), nil
}

func (s *controlTransportServer) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	switch info.FullMethod {
	case nodev1.TransportService_Prepare_FullMethodName, nodev1.TransportService_Inspect_FullMethodName, nodev1.TransportService_Activate_FullMethodName:
		return next(ctx, req)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.matchesActive(ctx) {
		return nil, status.Error(codes.Unavailable, "control transport is not active")
	}
	return next(ctx, req)
}

func (s *controlTransportServer) stream(service any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
	s.mu.RLock()
	active := s.matchesActive(stream.Context())
	s.mu.RUnlock()
	if !active {
		return status.Error(codes.Unavailable, "control transport is not active")
	}
	return next(service, stream)
}

func (s *controlTransportServer) reconcileJobs() {
	wanted := make(map[uint64]*nodev1.TransportProfile, 2)
	for _, profile := range []*nodev1.TransportProfile{s.state.Active, s.state.Pending} {
		if profile.GetDirection() == controltransport.Reverse {
			wanted[profile.GetGeneration()] = profile
		}
	}
	for generation, stop := range s.jobs {
		if wanted[generation] == nil {
			stop()
			delete(s.jobs, generation)
			delete(s.errors, generation)
		}
	}
	for generation, profile := range wanted {
		if _, exists := s.jobs[generation]; !exists {
			ctx, stop := context.WithCancel(s.ctx)
			s.jobs[generation] = stop
			go s.connect(ctx, profile)
		}
	}
}

func (s *controlTransportServer) connect(ctx context.Context, profile *nodev1.TransportProfile) {
	masterTLS, err := controlMasterTLS(profile)
	if err != nil {
		s.recordReverseConnectionError(ctx, profile.GetGeneration(), err)
		return
	}
	for delay := time.Second; ctx.Err() == nil; {
		connected, err := s.serveReverseConnection(ctx, profile, masterTLS)
		if connected {
			delay = time.Second
		} else if err != nil {
			s.recordReverseConnectionError(ctx, profile.GetGeneration(), err)
		}
		timer := time.NewTimer(delay/2 + time.Duration(randv2.Int64N(int64(delay/2))))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(30*time.Second, delay*2)
	}
}

func (s *controlTransportServer) recordReverseConnectionError(ctx context.Context, generation uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, running := s.jobs[generation]; running && ctx.Err() == nil {
		s.errors[generation] = err.Error()
	}
}

func (s *controlTransportServer) serveReverseConnection(ctx context.Context, profile *nodev1.TransportProfile, masterTLS *tls.Config) (bool, error) {
	identity, _, err := controlIdentity(s.dir)
	if err != nil {
		return false, err
	}
	conf := masterTLS.Clone()
	conf.Certificates = []tls.Certificate{identity}
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := dialReverseTunnel(deadline, profile, conf)
	cancel()
	if err != nil {
		return false, err
	}
	incoming := &reverseConnection{Conn: conn, generation: profile.GetGeneration(), closed: make(chan struct{})}
	defer incoming.Close()
	select {
	case s.tunnel.incoming <- incoming:
		s.mu.Lock()
		delete(s.errors, profile.GetGeneration())
		s.mu.Unlock()
	case <-s.tunnel.closed:
		return false, net.ErrClosed
	case <-ctx.Done():
		return false, ctx.Err()
	}
	select {
	case <-incoming.closed:
	case <-ctx.Done():
	case <-s.tunnel.closed:
	}
	return true, nil
}

func dialReverseTunnel(ctx context.Context, profile *nodev1.TransportProfile, conf *tls.Config) (*tls.Conn, error) {
	raw, err := profileProxy(profile).Dial(ctx, profile.GetMasterEndpoint())
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, conf)
	// Cancellation must interrupt admission even after the TLS handshake has finished.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	err = negotiateReverseTunnel(ctx, c, profile.GetGeneration())
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

func negotiateReverseTunnel(ctx context.Context, c *tls.Conn, generation uint64) error {
	if err := c.HandshakeContext(ctx); err != nil {
		return err
	}
	if c.ConnectionState().NegotiatedProtocol != controltransport.ALPN {
		return errors.New("master did not negotiate the control tunnel protocol")
	}
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], generation)
	if _, err := c.Write(payload[:]); err != nil {
		return err
	}
	var response [1]byte
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return fmt.Errorf("read master control tunnel reply: %w", err)
	}
	if response[0] != 1 {
		return errors.New("master did not accept the control tunnel")
	}
	return nil
}

type directControlListener struct {
	net.Listener
	control *controlTransportServer
}

func (l *directControlListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.control.mu.RLock()
	generation := l.control.state.Active.GetGeneration()
	l.control.mu.RUnlock()
	return &directControlConnection{Conn: conn, generation: generation}, nil
}

type directControlConnection struct {
	net.Conn
	generation uint64
}

type directControlAddress struct {
	net.Addr
	generation uint64
}

func (c *directControlConnection) RemoteAddr() net.Addr {
	return directControlAddress{Addr: c.Conn.RemoteAddr(), generation: c.generation}
}

func directRoute(ctx context.Context) uint64 {
	if info, ok := peer.FromContext(ctx); ok {
		if addr, ok := info.Addr.(directControlAddress); ok {
			return addr.generation
		}
	}
	return 0
}

type reverseListener struct {
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (l *reverseListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *reverseListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *reverseListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

type reverseConnection struct {
	net.Conn
	generation uint64
	closed     chan struct{}
	once       sync.Once
}

type reverseAddress struct {
	net.Addr
	generation uint64
}

func (c *reverseConnection) RemoteAddr() net.Addr {
	return reverseAddress{Addr: c.Conn.RemoteAddr(), generation: c.generation}
}

func (c *reverseConnection) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func reverseRoute(ctx context.Context) uint64 {
	if info, ok := peer.FromContext(ctx); ok {
		if addr, ok := info.Addr.(reverseAddress); ok {
			return addr.generation
		}
	}
	return 0
}

func writeControlFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".control-transport-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := replaceFile(file.Name(), path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}
