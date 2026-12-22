package demo

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSMTPDemoEngine(t *testing.T) {
	eng := NewEngine()
	tx := "EHLO app.local\nMAIL FROM:<a@b.com>\nRCPT TO:<u@jmjlabs.local>\nDATA\nSubject: Hi\n\nBody\n.\nQUIT"
	res := eng.Execute(Request{AllowedDomain: "jmjlabs.local", Transcript: tx})

	if len(res.Inbox) != 1 || !strings.Contains(res.Dialogue, "250 2.0.0 Queued") {
		t.Fatalf("expected queued message, got dialogue:\n%s", res.Dialogue)
	}

	raw := eng.DispatchJSON(`{"require_auth":true,"transcript":"EHLO x.local\nMAIL FROM:<a@b.com>\nQUIT"}`)
	var authRes Response
	if err := json.Unmarshal([]byte(raw), &authRes); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !strings.Contains(authRes.Dialogue, "530") {
		t.Fatalf("expected 530 auth required, got:\n%s", authRes.Dialogue)
	}

	var buf bytes.Buffer
	if err := RunCLI(&buf); err != nil {
		t.Fatalf("RunCLI: %v", err)
	}
	if !strings.Contains(buf.String(), "Retained Mailbox Messages: 1") {
		t.Fatalf("unexpected CLI summary:\n%s", buf.String())
	}
}
