package demo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jmjlabs/net-smtp-server/internal/mailbox"
	"github.com/jmjlabs/net-smtp-server/internal/smtp"
)

// Request describes a multi-line SMTP client transcript to run over net.Pipe.
type Request struct {
	RequireAuth    bool   `json:"require_auth"`
	MaxMessageSize int    `json:"max_message_size"`
	AllowedDomain  string `json:"allowed_domain"`
	Transcript     string `json:"transcript"`
	ClearInbox     bool   `json:"clear_inbox"`
}

// Response captures the full bidirectional wire dialogue, inbox snapshot, and counters.
type Response struct {
	Dialogue string            `json:"dialogue"`
	Inbox    []mailbox.Message `json:"inbox"`
	Metrics  smtp.Snapshot     `json:"metrics"`
}

// Engine holds a persistent mailbox Store for interactive ESMTP session testing.
type Engine struct {
	store *mailbox.Store
}

// NewEngine initializes an in-memory SMTP protocol demonstration engine.
func NewEngine() *Engine {
	st, _ := mailbox.NewStore("", 64)
	return &Engine{store: st}
}

// DispatchJSON parses a JSON Request and returns a JSON Response for WASM execution.
func (e *Engine) DispatchJSON(raw string) string {
	var req Request
	_ = json.Unmarshal([]byte(raw), &req)
	res := e.Execute(req)
	out, _ := json.Marshal(res)
	return string(out)
}

// Execute drives an RFC 5321 session over net.Pipe against smtp.Server.
func (e *Engine) Execute(req Request) Response {
	if req.ClearInbox {
		e.store.Clear()
	}
	maxSize := req.MaxMessageSize
	if maxSize <= 0 {
		maxSize = 4096
	}
	var allowed []string
	if d := strings.TrimSpace(req.AllowedDomain); d != "" {
		allowed = []string{d}
	}

	srv, _ := smtp.New(smtp.Config{
		Domain:         "mx.jmjlabs.local",
		MaxMessageSize: maxSize,
		RequireAuth:    req.RequireAuth,
		AuthUser:       "mailer",
		AuthPass:       "smtp2026",
		AllowedDomains: allowed,
		ReadTimeout:    2 * time.Second,
		WriteTimeout:   2 * time.Second,
		Store:          e.store,
	})

	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeConn(sConn)
	}()

	br := bufio.NewReader(cConn)
	var trace strings.Builder

	readReply := func() (string, error) {
		var code string
		for {
			ln, err := br.ReadString('\n')
			if err != nil {
				return code, err
			}
			clean := strings.TrimRight(ln, "\r\n")
			fmt.Fprintf(&trace, "S: %s\n", clean)
			if len(clean) >= 3 {
				code = clean[:3]
			}
			if len(clean) < 4 || clean[3] != '-' {
				return code, nil
			}
		}
	}

	_, _ = readReply()

	normalized := strings.ReplaceAll(req.Transcript, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	inData := false

	for _, ln := range lines {
		if ln == "" && !inData {
			continue
		}
		fmt.Fprintf(&trace, "C: %s\n", ln)
		_, wErr := cConn.Write([]byte(ln + "\r\n"))
		if wErr != nil {
			break
		}

		if inData {
			if ln == "." {
				inData = false
				_, _ = readReply()
			}
			continue
		}

		code, rErr := readReply()
		if rErr != nil {
			break
		}
		if strings.EqualFold(strings.TrimSpace(ln), "DATA") && code == "354" {
			inData = true
		}
		if code == "221" {
			break
		}
	}

	_ = cConn.Close()
	<-done

	return Response{
		Dialogue: strings.TrimSpace(trace.String()),
		Inbox:    e.store.List(),
		Metrics:  srv.Metrics(),
	}
}

// RunCLI runs a scripted ESMTP state-machine walkthrough and writes results to w.
func RunCLI(w io.Writer) error {
	eng := NewEngine()
	_, _ = fmt.Fprintln(w, "=== net-smtp-server RFC 5321 ESMTP State Machine Demonstration ===")

	s1 := strings.Join([]string{
		"EHLO client.jmjlabs.local",
		"MAIL FROM:<alerts@ops.org>",
		"RCPT TO:<oncall@jmjlabs.local>",
		"DATA",
		"Subject: Production Build Green",
		"From: alerts@ops.org",
		"To: oncall@jmjlabs.local",
		"",
		"All systems nominal.",
		"..dot-stuffed diagnostic line",
		".",
		"QUIT",
	}, "\n")
	r1 := eng.Execute(Request{AllowedDomain: "jmjlabs.local", Transcript: s1})
	_, _ = fmt.Fprintf(w, "\n--- 1. Valid ESMTP Delivery + Dot Unstuffing ---\n%s\n", r1.Dialogue)

	s2 := strings.Join([]string{
		"EHLO untrusted.remote",
		"MAIL FROM:<spam@remote.net>",
		"RCPT TO:<target@external.org>",
		"QUIT",
	}, "\n")
	r2 := eng.Execute(Request{AllowedDomain: "jmjlabs.local", Transcript: s2})
	_, _ = fmt.Fprintf(w, "\n--- 2. Unauthenticated Open-Relay Rejection (550) ---\n%s\n", r2.Dialogue)

	_, _ = fmt.Fprintf(w, "\nRetained Mailbox Messages: %d\n", len(r2.Inbox))
	return nil
}
