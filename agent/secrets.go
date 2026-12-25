package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// fingerprint is what a person compares between this machine and the page.
func fingerprint(publicKey, boxKey string) string {
	sum := sha256.Sum256([]byte("libero-fingerprint-v1\n" + publicKey + "\n" + boxKey))
	text := hex.EncodeToString(sum[:16])
	var groups []string
	for g := range slices.Chunk([]byte(text), 4) {
		groups = append(groups, string(g))
	}
	return strings.Join(groups, "-")
}

// openSecret decrypts a secret that the admin's browser sealed to this agent's key:
// sender's one-time X25519 key (32 bytes), nonce (12), AES-256-GCM text. The agent's ID and
// the secret's name are part of the key, so the hub can't pass one secret off as another.
func (id identity) openSecret(name, sealed string) (string, error) {
	bad := errors.New("can't open secret " + name)
	data, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(data) < 32+12+16 {
		return "", bad
	}
	private, err := ecdh.X25519().NewPrivateKey(id.BoxKey)
	if err != nil {
		return "", bad
	}
	sender, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return "", bad
	}
	shared, err := private.ECDH(sender)
	if err != nil {
		return "", bad
	}
	salt := append(slices.Clone(data[:32]), private.PublicKey().Bytes()...)
	key, err := hkdf.Key(sha256.New, shared, salt, "libero-secret-v1\n"+id.AgentID+"\n"+name, 32)
	if err != nil {
		return "", bad
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", bad
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", bad
	}
	text, err := gcm.Open(nil, data[32:44], data[44:], nil)
	if err != nil {
		return "", bad
	}
	return string(text), nil
}
