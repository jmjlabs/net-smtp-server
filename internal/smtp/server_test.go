package smtp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/jmjlabs/net-smtp-server/internal/mailbox"
)

func generateSelfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestStandardLibSMTPAuthStartTLSAndDotUnstuffing(t *testing.T) {
	spool := t.TempDir()
	store, err := mailbox.NewStore(spool, 32)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	srv, err := New(Config{
		Addr:           "127.0.0.1:0",
		Domain:         "localhost",
		MaxMessageSize: 8192,
		RequireAuth:    true,
		AuthUser:       "mailer",
		AuthPass:       "s3cr3t!",
		AllowedDomains: []string{"jmjlabs.local"},
		TLSConfig:      generateSelfSignedTLS(t),
		Store:          store,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	c, err := smtp.Dial(srv.Addr())
	if err != nil {
		t.Fatalf("smtp.Dial: %v", err)
	}
	defer c.Close()

	if err := c.StartTLS(&tls.Config{ServerName: "localhost", InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	host, _, _ := net.SplitHostPort(srv.Addr())
	auth := smtp.PlainAuth("", "mailer", "s3cr3t!", host)
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("ops@jmjlabs.local"); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := c.Rcpt("external@partner.org"); err != nil {
		t.Fatalf("authenticated relay Rcpt failed: %v", err)
	}

	wc, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	payload := "Subject: Dot Transparency\r\n\r\nLine 1\r\n.Leading dot line\r\n..Double dot\r\n"
	if _, err := wc.Write([]byte(payload)); err != nil {
		t.Fatalf("Write data: %v", err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("Close data: %v", err)
	}
	_ = c.Quit()

	msgs := store.List()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 stored message, got %d", len(msgs))
	}
	if !strings.Contains(msgs[0].Data, "\n.Leading dot line\r\n") || !strings.Contains(msgs[0].Data, "\n..Double dot\r\n") {
		t.Fatalf("dot unstuffing corrupted payload: %q", msgs[0].Data)
	}
	if srv.Metrics().TLSUpgrades != 1 {
		t.Fatalf("expected 1 TLS upgrade, got %d", srv.Metrics().TLSUpgrades)
	}
}

func TestStateMachineRelayGuardAndSizeCap(t *testing.T) {
	srv, err := New(Config{
		Domain:         "mx.jmjlabs.local",
		MaxMessageSize: 64,
		AllowedDomains: []string{"jmjlabs.local"},
		AuthUser:       "admin",
		AuthPass:       "correct",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go srv.ServeConn(serverConn)

	br := bufio.NewReader(clientConn)
	expectCode := func(prefix string) string {
		var last string
		for {
			ln, rErr := br.ReadString('\n')
			if rErr != nil {
				t.Fatalf("read reply: %v", rErr)
			}
			last = strings.TrimRight(ln, "\r\n")
			if len(last) >= 4 && last[3] == '-' {
				continue
			}
			break
		}
		if !strings.HasPrefix(last, prefix) {
			t.Fatalf("expected SMTP code %s, got %q", prefix, last)
		}
		return last
	}
	send := func(cmd string) {
		_, wErr := clientConn.Write([]byte(cmd + "\r\n"))
		if wErr != nil {
			t.Fatalf("write cmd %q: %v", cmd, wErr)
		}
	}

	expectCode("220")

	// Out-of-sequence MAIL before EHLO -> 503
	send("MAIL FROM:<a@b.com>")
	expectCode("503")

	send("EHLO probe.local")
	expectCode("250")

	// Bad AUTH PLAIN credentials -> 535
	badTok := base64.StdEncoding.EncodeToString([]byte("\x00admin\x00wrong"))
	send("AUTH PLAIN " + badTok)
	expectCode("535")

	// SIZE declaration over 64-byte cap -> 552
	send("MAIL FROM:<sender@ext.org> SIZE=500")
	expectCode("552")

	// Unauthenticated open-relay attempt to non-local domain -> 550
	send("MAIL FROM:<sender@ext.org>")
	expectCode("250")
	send("RCPT TO:<victim@otherdomain.com>")
	expectCode("550")

	// Allowed local domain succeeds, then oversized DATA body triggers 552
	send("RCPT TO:<inbox@jmjlabs.local>")
	expectCode("250")
	send("DATA")
	expectCode("354")
	send(strings.Repeat("X", 80))
	send(".")
	expectCode("552")

	send("QUIT")
	expectCode("221")
}
