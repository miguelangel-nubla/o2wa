package o2wa

import (
	"sync"
	"time"
)

const (
	// loginLifetime is how long a session that has not logged in lives: the time a user has to finish the login
	// at the provider. Anyone can create such a session with one request, so it is short.
	loginLifetime = 10 * time.Minute
	// maxSessions bounds the memory the sessions take, whatever the rate of requests that create them.
	maxSessions = 10000
)

type storedSession struct {
	data   []byte
	expiry time.Time
}

// sessionStore keeps the sessions in memory, at most max of them. When full, a new session takes the place of the
// one that expires first: sessions that have not logged in expire long before the others, so a flood of
// requests evicts its own sessions (and logins in progress), not the users who are logged in.
type sessionStore struct {
	mu    sync.Mutex
	items map[string]storedSession
	max   int
}

func newSessionStore(max int) *sessionStore {
	s := &sessionStore{items: make(map[string]storedSession), max: max}
	go func() {
		for range time.Tick(time.Minute) {
			s.mu.Lock()
			s.deleteExpired(time.Now())
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *sessionStore) deleteExpired(now time.Time) {
	for token, item := range s.items {
		if !now.Before(item.expiry) {
			delete(s.items, token)
		}
	}
}

func (s *sessionStore) Find(token string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[token]
	if !ok || !time.Now().Before(item.expiry) {
		return nil, false, nil
	}
	return item.data, true, nil
}

func (s *sessionStore) Commit(token string, b []byte, expiry time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[token]; !ok && len(s.items) >= s.max {
		s.deleteExpired(time.Now())
		if len(s.items) >= s.max {
			var first string
			var firstExpiry time.Time
			for t, item := range s.items {
				if first == "" || item.expiry.Before(firstExpiry) {
					first, firstExpiry = t, item.expiry
				}
			}
			delete(s.items, first)
		}
	}
	s.items[token] = storedSession{data: b, expiry: expiry}
	return nil
}

func (s *sessionStore) Delete(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, token)
	return nil
}

func (s *sessionStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}
