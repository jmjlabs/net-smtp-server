package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmjlabs/net-smtp-server/internal/mailbox"
)

const maxCommandLineBytes = 2048

// Snapshot exports operational SMTP server counters.
type Snapshot struct {
	ActiveSessions   int64  `json:"active_sessions"`
	TotalSessions    uint64 `json:"total_sessions"`
	AcceptedMessages uint64 `json:"accepted_messages"`
	RejectedCommands uint64 `json:"rejected_commands"`
	AuthFailures     uint64 `json:"auth_failures"`
	TLSUpgrades      uint64 `json:"tls_upgrades"`
}

// Config configures the RFC 5321 ESMTP protocol server.
type Config struct {
	Addr           string
	Domain         string
	MaxConns       int
	MaxMessageSize int
	MaxRecipients  int
	RequireAuth    bool
	AuthUser       string
	AuthPass       string
	AllowedDomains []string
	TLSConfig      *tls.Config
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	Store          *mailbox.Store
	Logger         *slog.Logger
}

// Server accepts TCP connections and drives RFC 5321 ESMTP sessions.
type Server struct {
	cfg     Config
	store   *mailbox.Store
	ln      net.Listener
	sem     chan struct{}
	allowed map[string]struct{}

	mu      sync.Mutex
	started bool
	active  map[net.Conn]struct{}
	closing atomic.Bool
	wg      sync.WaitGroup

	activeSessions   atomic.Int64
	totalSessions    atomic.Uint64
	acceptedMessages atomic.Uint64
	rejectedCommands atomic.Uint64
	authFailures     atomic.Uint64
	tlsUpgrades      atomic.Uint64
}

// New validates configuration and constructs an ESMTP Server.
func New(cfg Config) (*Server, error) {
	if cfg.Domain == "" {
		cfg.Domain = "mail.jmjlabs.local"
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = 10 * 1024 * 1024
	}
	if cfg.MaxRecipients <= 0 {
		cfg.MaxRecipients = 64
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 30 * time.Second
	}
	if cfg.RequireAuth && (cfg.AuthUser == "" || cfg.AuthPass == "") {
		return nil, errors.New("AuthUser and AuthPass are required when RequireAuth is true")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	store := cfg.Store
	if store == nil {
		var err error
		store, err = mailbox.NewStore("", 256)
		if err != nil {
			return nil, err
		}
	}

	allowed := make(map[string]struct{}, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean != "" {
			allowed[clean] = struct{}{}
		}
	}

	return &Server{
		cfg:     cfg,
		store:   store,
		sem:     make(chan struct{}, cfg.MaxConns),
		allowed: allowed,
		active:  make(map[net.Conn]struct{}),
	}, nil
}

// Start binds the TCP listener and launches the background accept loop.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("smtp server already started")
	}
	if s.cfg.Addr == "" {
		return errors.New("Addr must not be empty")
	}
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.started = true
	s.wg.Add(1)
	go s.acceptLoop()
	return nil
}

// Addr returns the bound listener address string.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Store returns the backing mailbox Store.
func (s *Server) Store() *mailbox.Store {
	return s.store
}

// Metrics returns an atomic telemetry snapshot.
func (s *Server) Metrics() Snapshot {
	return Snapshot{
		ActiveSessions:   s.activeSessions.Load(),
		TotalSessions:    s.totalSessions.Load(),
		AcceptedMessages: s.acceptedMessages.Load(),
		RejectedCommands: s.rejectedCommands.Load(),
		AuthFailures:     s.authFailures.Load(),
		TLSUpgrades:      s.tlsUpgrades.Load(),
	}
}

// Shutdown closes the listener and drains active SMTP sessions until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	if !s.closing.CompareAndSwap(false, true) {
		return nil
	}
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		conns := make([]net.Conn, 0, len(s.active))
		for c := range s.active {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		<-done
		return ctx.Err()
	}
}

// ServeConn executes a complete RFC 5321 ESMTP dialogue over conn (including net.Pipe).
func (s *Server) ServeConn(conn net.Conn) {
	select {
	case s.sem <- struct{}{}:
	default:
		_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		_, _ = io.WriteString(conn, "421 4.7.0 Too many concurrent connections\r\n")
		_ = conn.Close()
		return
	}

	s.track(conn, true)
	s.totalSessions.Add(1)
	s.activeSessions.Add(1)
	defer func() {
		<-s.sem
		s.activeSessions.Add(-1)
		s.track(conn, false)
		_ = conn.Close()
	}()

	sess := &session{
		srv:  s,
		conn: conn,
		br:   bufio.NewReaderSize(conn, 8192),
		bw:   bufio.NewWriterSize(conn, 4096),
	}
	sess.run()
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.ServeConn(c)
		}(conn)
	}
}

func (s *Server) track(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.active[c] = struct{}{}
	} else {
		delete(s.active, c)
	}
}

type session struct {
	srv           *Server
	conn          net.Conn
	br            *bufio.Reader
	bw            *bufio.Writer
	greeted       bool
	tlsActive     bool
	authenticated bool
	haveMailFrom  bool
	mailFrom      string
	rcpts         []string
}

func (ss *session) resetEnvelope() {
	ss.haveMailFrom = false
	ss.mailFrom = ""
	ss.rcpts = nil
}

func (ss *session) writeLine(format string, args ...any) error {
	_ = ss.conn.SetWriteDeadline(time.Now().Add(ss.srv.cfg.WriteTimeout))
	msg := fmt.Sprintf(format, args...)
	if _, err := ss.bw.WriteString(msg + "\r\n"); err != nil {
		return err
	}
	return ss.bw.Flush()
}

func (ss *session) readLine() (string, error) {
	_ = ss.conn.SetReadDeadline(time.Now().Add(ss.srv.cfg.ReadTimeout))
	var buf []byte
	for {
		frag, isPrefix, err := ss.br.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, frag...)
		if len(buf) > maxCommandLineBytes {
			return "", errors.New("command line exceeds limit")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func (ss *session) run() {
	if err := ss.writeLine("220 %s ESMTP net-smtp-server ready", ss.srv.cfg.Domain); err != nil {
		return
	}

	for {
		line, err := ss.readLine()
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			ss.srv.rejectedCommands.Add(1)
			_ = ss.writeLine("500 5.5.2 Empty command")
			continue
		}

		verb, arg := splitVerbArg(trimmed)
		switch verb {
		case "EHLO":
			ss.handleEHLO(arg)
		case "HELO":
			ss.handleHELO(arg)
		case "STARTTLS":
			if !ss.handleSTARTTLS() {
				return
			}
		case "AUTH":
			ss.handleAUTH(arg)
		case "MAIL":
			ss.handleMAIL(arg)
		case "RCPT":
			ss.handleRCPT(arg)
		case "DATA":
			ss.handleDATA()
		case "RSET":
			ss.resetEnvelope()
			_ = ss.writeLine("250 2.0.0 Reset OK")
		case "NOOP":
			_ = ss.writeLine("250 2.0.0 OK")
		case "VRFY":
			_ = ss.writeLine("252 2.1.5 Cannot VRFY user, but will accept message")
		case "QUIT":
			_ = ss.writeLine("221 2.0.0 %s closing transmission channel", ss.srv.cfg.Domain)
			return
		default:
			ss.srv.rejectedCommands.Add(1)
			_ = ss.writeLine("502 5.5.1 Command not implemented")
		}
	}
}

func (ss *session) handleHELO(arg string) {
	if arg == "" {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.5.4 HELO requires domain address")
		return
	}
	ss.greeted = true
	ss.resetEnvelope()
	_ = ss.writeLine("250 %s Hello %s", ss.srv.cfg.Domain, arg)
}

func (ss *session) handleEHLO(arg string) {
	if arg == "" {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.5.4 EHLO requires domain address")
		return
	}
	ss.greeted = true
	ss.resetEnvelope()

	caps := []string{
		fmt.Sprintf("%s Hello %s", ss.srv.cfg.Domain, arg),
		fmt.Sprintf("SIZE %d", ss.srv.cfg.MaxMessageSize),
		"8BITMIME",
		"PIPELINING",
	}
	if ss.srv.cfg.TLSConfig != nil && !ss.tlsActive {
		caps = append(caps, "STARTTLS")
	}
	if ss.srv.cfg.AuthUser != "" {
		caps = append(caps, "AUTH PLAIN")
	}

	for i, c := range caps {
		sep := "-"
		if i == len(caps)-1 {
			sep = " "
		}
		if err := ss.writeLine("250%s%s", sep, c); err != nil {
			return
		}
	}
}

func (ss *session) handleSTARTTLS() bool {
	if ss.srv.cfg.TLSConfig == nil {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("454 4.7.0 TLS not available")
		return true
	}
	if ss.tlsActive {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 TLS already active")
		return true
	}
	if err := ss.writeLine("220 2.0.0 Ready to start TLS"); err != nil {
		return false
	}
	tlsConn := tls.Server(ss.conn, ss.srv.cfg.TLSConfig)
	_ = tlsConn.SetDeadline(time.Now().Add(ss.srv.cfg.ReadTimeout))
	if err := tlsConn.Handshake(); err != nil {
		return false
	}
	ss.conn = tlsConn
	ss.br = bufio.NewReaderSize(tlsConn, 8192)
	ss.bw = bufio.NewWriterSize(tlsConn, 4096)
	ss.tlsActive = true
	ss.greeted = false
	ss.resetEnvelope()
	ss.srv.tlsUpgrades.Add(1)
	return true
}

func (ss *session) handleAUTH(arg string) {
	if !ss.greeted {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Send EHLO first")
		return
	}
	if ss.authenticated {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Already authenticated")
		return
	}
	if ss.srv.cfg.AuthUser == "" {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("504 5.5.4 AUTH not configured")
		return
	}

	parts := strings.Fields(arg)
	if len(parts) == 0 || strings.ToUpper(parts[0]) != "PLAIN" {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("504 5.5.4 Unrecognized authentication mechanism")
		return
	}

	var tokenB64 string
	if len(parts) >= 2 {
		tokenB64 = parts[1]
	} else {
		if err := ss.writeLine("334 "); err != nil {
			return
		}
		line, err := ss.readLine()
		if err != nil {
			return
		}
		tokenB64 = strings.TrimSpace(line)
	}

	raw, err := base64.StdEncoding.DecodeString(tokenB64)
	if err != nil {
		ss.srv.authFailures.Add(1)
		_ = ss.writeLine("535 5.7.8 Invalid base64 authentication payload")
		return
	}

	segments := bytes.Split(raw, []byte{0})
	if len(segments) != 3 {
		ss.srv.authFailures.Add(1)
		_ = ss.writeLine("535 5.7.8 Authentication credentials invalid")
		return
	}
	userOK := subtle.ConstantTimeCompare(segments[1], []byte(ss.srv.cfg.AuthUser)) == 1
	passOK := subtle.ConstantTimeCompare(segments[2], []byte(ss.srv.cfg.AuthPass)) == 1
	if !userOK || !passOK {
		ss.srv.authFailures.Add(1)
		_ = ss.writeLine("535 5.7.8 Authentication credentials invalid")
		return
	}

	ss.authenticated = true
	_ = ss.writeLine("235 2.7.0 Authentication successful")
}

func (ss *session) handleMAIL(arg string) {
	if !ss.greeted {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Send EHLO/HELO first")
		return
	}
	if ss.srv.cfg.RequireAuth && !ss.authenticated {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("530 5.7.0 Authentication required")
		return
	}
	if ss.haveMailFrom {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Nested MAIL command not permitted")
		return
	}
	if len(arg) < 5 || !strings.EqualFold(arg[:5], "FROM:") {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.5.4 Syntax: MAIL FROM:<address>")
		return
	}

	addr, params, err := parsePathAndParams(strings.TrimSpace(arg[5:]), true)
	if err != nil {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.1.7 Invalid sender address syntax")
		return
	}

	if sizeStr, ok := params["SIZE"]; ok {
		declared, sErr := strconv.Atoi(sizeStr)
		if sErr != nil || declared < 0 {
			ss.srv.rejectedCommands.Add(1)
			_ = ss.writeLine("501 5.5.4 Invalid SIZE parameter")
			return
		}
		if declared > ss.srv.cfg.MaxMessageSize {
			ss.srv.rejectedCommands.Add(1)
			_ = ss.writeLine("552 5.3.4 Message size exceeds fixed maximum message size")
			return
		}
	}

	ss.haveMailFrom = true
	ss.mailFrom = addr
	ss.rcpts = nil
	_ = ss.writeLine("250 2.1.0 Sender OK")
}

func (ss *session) handleRCPT(arg string) {
	if !ss.haveMailFrom {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Need MAIL FROM before RCPT TO")
		return
	}
	if len(arg) < 3 || !strings.EqualFold(arg[:3], "TO:") {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.5.4 Syntax: RCPT TO:<address>")
		return
	}
	if len(ss.rcpts) >= ss.srv.cfg.MaxRecipients {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("452 4.5.3 Too many recipients")
		return
	}

	addr, _, err := parsePathAndParams(strings.TrimSpace(arg[3:]), false)
	if err != nil {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("501 5.1.3 Invalid recipient address syntax")
		return
	}

	if len(ss.srv.allowed) > 0 && !ss.authenticated {
		at := strings.LastIndexByte(addr, '@')
		domain := ""
		if at >= 0 {
			domain = strings.ToLower(addr[at+1:])
		}
		if _, ok := ss.srv.allowed[domain]; !ok {
			ss.srv.rejectedCommands.Add(1)
			_ = ss.writeLine("550 5.7.1 Relaying denied for domain %s", domain)
			return
		}
	}

	ss.rcpts = append(ss.rcpts, addr)
	_ = ss.writeLine("250 2.1.5 Recipient OK")
}

func (ss *session) handleDATA() {
	if !ss.haveMailFrom || len(ss.rcpts) == 0 {
		ss.srv.rejectedCommands.Add(1)
		_ = ss.writeLine("503 5.5.1 Need MAIL FROM and RCPT TO before DATA")
		return
	}
	if err := ss.writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
		return
	}

	var body bytes.Buffer
	oversized := false

	for {
		line, err := ss.readLine()
		if err != nil {
			return
		}
		if line == "." {
			break
		}
		// RFC 5321 Section 4.5.2 transparency: strip leading period on dot-stuffed lines.
		if strings.HasPrefix(line, ".") {
			line = line[1:]
		}
		nextLen := body.Len() + len(line) + 2
		if nextLen > ss.srv.cfg.MaxMessageSize {
			oversized = true
			continue
		}
		body.WriteString(line)
		body.WriteString("\r\n")
	}

	if oversized {
		ss.srv.rejectedCommands.Add(1)
		ss.resetEnvelope()
		_ = ss.writeLine("552 5.3.4 Message size exceeds fixed maximum message size")
		return
	}

	delivered, err := ss.srv.store.Deliver(ss.mailFrom, ss.rcpts, body.Bytes())
	if err != nil {
		_ = ss.writeLine("451 4.3.0 Local storage error")
		return
	}
	ss.srv.acceptedMessages.Add(1)
	ss.resetEnvelope()
	_ = ss.writeLine("250 2.0.0 Queued as %s", delivered.ID)
}

func splitVerbArg(line string) (string, string) {
	idx := strings.IndexByte(line, ' ')
	if idx < 0 {
		return strings.ToUpper(line), ""
	}
	return strings.ToUpper(line[:idx]), strings.TrimSpace(line[idx+1:])
}

func parsePathAndParams(raw string, allowNullSender bool) (string, map[string]string, error) {
	if !strings.HasPrefix(raw, "<") {
		return "", nil, errors.New("missing opening angle bracket")
	}
	closeIdx := strings.IndexByte(raw, '>')
	if closeIdx < 0 {
		return "", nil, errors.New("missing closing angle bracket")
	}
	addr := strings.TrimSpace(raw[1:closeIdx])
	if strings.ContainsAny(addr, " \t\r\n<>") {
		return "", nil, errors.New("invalid characters in address")
	}
	if addr == "" {
		if !allowNullSender {
			return "", nil, errors.New("empty recipient address")
		}
	} else if !strings.Contains(addr, "@") {
		return "", nil, errors.New("address must contain domain")
	}

	params := make(map[string]string)
	tail := strings.TrimSpace(raw[closeIdx+1:])
	if tail != "" {
		for _, tok := range strings.Fields(tail) {
			eq := strings.IndexByte(tok, '=')
			if eq <= 0 {
				return "", nil, errors.New("malformed esmtp parameter")
			}
			k := strings.ToUpper(tok[:eq])
			v := tok[eq+1:]
			params[k] = v
		}
	}
	return addr, params, nil
}
