package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// SealSecret encrypts a tenant secret with the installation key. The purpose
// string is mixed into the key derivation so ciphertexts from different
// features cannot be swapped.
func (s *Store) SealSecret(ctx context.Context, purpose, plaintext string) ([]byte, error) {
	key, err := s.deriveSecretKey(ctx, purpose)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

// OpenSecret decrypts a value produced by SealSecret with the same purpose.
func (s *Store) OpenSecret(ctx context.Context, purpose string, ciphertext []byte) (string, error) {
	if len(ciphertext) == 0 {
		return "", nil
	}
	key, err := s.deriveSecretKey(ctx, purpose)
	if err != nil {
		return "", err
	}
	return openWithKey(key, ciphertext)
}

func openWithKey(key [32]byte, ciphertext []byte) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return "", errors.New("corrupt encrypted secret")
	}
	plain, err := gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

func (s *Store) deriveSecretKey(ctx context.Context, purpose string) ([32]byte, error) {
	serverSecret, err := s.ServerSecret(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	_, _ = h.Write(serverSecret)
	_, _ = h.Write([]byte("orbitscale-secret-v1:"))
	_, _ = h.Write([]byte(purpose))
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key, nil
}
