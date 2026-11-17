package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Each secret is one file: expiry (8 bytes) | sha256(auth) (32 bytes) | ciphertext.
// The server never sees plaintext or the decryption key; both stay in the browser.
// auth is a hash of the key that proves the reader holds the full link.

var (
	errGone = errors.New("secret not found or expired")
	validID = regexp.MustCompile(`^[A-Z2-7]{26}$`) // the shape of rand.Text()
)

const header = 8 + sha256.Size

type Store struct{ dir string }

func Open(dir string) (*Store, error) {
	return &Store{dir}, os.MkdirAll(dir, 0o700)
}

func (s *Store) Create(data, auth []byte, ttl time.Duration) (string, error) {
	id := rand.Text()
	sum := sha256.Sum256(auth)
	file := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(ttl).Unix()))
	file = append(append(file, sum[:]...), data...)

	// Write then rename, so a half-written secret is never visible.
	tmp, err := os.CreateTemp(s.dir, ".tmp-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(file); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return id, os.Rename(tmp.Name(), filepath.Join(s.dir, id))
}

func (s *Store) Exists(id string) bool {
	err := s.checkExpiry(id)
	return err == nil
}

// Take returns the ciphertext and deletes it. A wrong auth leaves it intact.
// os.Remove succeeds only once, so only one reader ever gets it.
func (s *Store) Take(id string, auth []byte) ([]byte, error) {
	file, err := s.read(id)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(auth)
	if subtle.ConstantTimeCompare(sum[:], file[8:header]) != 1 {
		return nil, errGone
	}
	if os.Remove(filepath.Join(s.dir, id)) != nil {
		return nil, errGone
	}
	return file[header:], nil
}

func (s *Store) DeleteExpired() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// Temporary files belong to Create until it has renamed them.
		if entry.IsDir() || !validID.MatchString(entry.Name()) {
			continue
		}
		if err := s.checkExpiry(entry.Name()); errors.Is(err, errGone) {
			if err := os.Remove(filepath.Join(s.dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	return nil
}

// checkExpiry reads only the fixed-size header, never the ciphertext.
func (s *Store) checkExpiry(id string) error {
	if !validID.MatchString(id) {
		return errGone
	}
	f, err := os.Open(filepath.Join(s.dir, id))
	if errors.Is(err, os.ErrNotExist) {
		return errGone
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var buf [header]byte
	_, err = io.ReadFull(f, buf[:])
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errGone
	}
	if err != nil {
		return err
	}
	if time.Now().Unix() >= int64(binary.BigEndian.Uint64(buf[:])) {
		return errGone
	}
	return nil
}

// read returns a live secret's file, or errGone if it is missing, malformed or expired.
func (s *Store) read(id string) ([]byte, error) {
	if !validID.MatchString(id) {
		return nil, errGone
	}
	file, err := os.ReadFile(filepath.Join(s.dir, id))
	if err != nil || len(file) < header {
		return nil, errGone
	}
	if time.Now().Unix() >= int64(binary.BigEndian.Uint64(file)) {
		return nil, errGone
	}
	return file, nil
}
