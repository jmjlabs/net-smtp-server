package mailbox

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Message represents an accepted RFC 5321 envelope and raw RFC 5322 message payload.
type Message struct {
	ID         string    `json:"id"`
	From       string    `json:"from"`
	Recipients []string  `json:"recipients"`
	Data       string    `json:"data"`
	SizeBytes  int       `json:"size_bytes"`
	ReceivedAt time.Time `json:"received_at"`
}

// Store persists accepted SMTP messages in memory and optionally writes .eml files to disk.
type Store struct {
	spoolDir string
	maxItems int

	seq      atomic.Uint64
	mu       sync.RWMutex
	messages []Message
}

// NewStore creates a thread-safe mailbox Store with bounded retention and optional spool directory.
func NewStore(spoolDir string, maxItems int) (*Store, error) {
	if maxItems <= 0 {
		maxItems = 512
	}
	if spoolDir != "" {
		if err := os.MkdirAll(spoolDir, 0o755); err != nil {
			return nil, err
		}
	}
	return &Store{
		spoolDir: spoolDir,
		maxItems: maxItems,
		messages: make([]Message, 0, 32),
	}, nil
}

// Deliver records an accepted message and returns its generated delivery identifier.
func (s *Store) Deliver(from string, rcpts []string, body []byte) (Message, error) {
	now := time.Now().UTC()
	idNum := s.seq.Add(1)
	id := fmt.Sprintf("msg-%06d", idNum)

	copiedRcpts := make([]string, len(rcpts))
	copy(copiedRcpts, rcpts)

	msg := Message{
		ID:         id,
		From:       from,
		Recipients: copiedRcpts,
		Data:       string(body),
		SizeBytes:  len(body),
		ReceivedAt: now,
	}

	if s.spoolDir != "" {
		fname := filepath.Join(s.spoolDir, id+".eml")
		if err := os.WriteFile(fname, body, 0o600); err != nil {
			return Message{}, err
		}
	}

	s.mu.Lock()
	if len(s.messages) >= s.maxItems {
		copy(s.messages, s.messages[1:])
		s.messages[len(s.messages)-1] = msg
	} else {
		s.messages = append(s.messages, msg)
	}
	s.mu.Unlock()

	return msg, nil
}

// List returns a snapshot of retained messages in chronological delivery order.
func (s *Store) List() []Message {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Message, len(s.messages))
	copy(out, s.messages)
	return out
}

// Count returns the number of currently retained messages.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.messages)
}

// Clear removes all in-memory retained messages.
func (s *Store) Clear() {
	s.mu.Lock()
	s.messages = s.messages[:0]
	s.mu.Unlock()
}
