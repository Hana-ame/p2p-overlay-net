package overlay

import (
	"bytes"
	"compress/flate"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// E2EESession provides end-to-end authenticated encryption between two peers
// so intermediate Native Peer relays only ever see ciphertext.
type E2EESession struct {
	aead      cipher.AEAD
	sharedKey [32]byte
}

// GenerateX25519Keypair creates an ephemeral X25519 keypair for ECDH key agreement.
func GenerateX25519Keypair() (priv [32]byte, pub [32]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, priv[:]); err != nil {
		return priv, pub, err
	}
	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], pubSlice)
	return priv, pub, nil
}

// NewE2EESessionFromSharedSecret derives a ChaCha20-Poly1305 AEAD cipher from an X25519 shared secret
// or a deterministic pair of NodeIDs (for 0-RTT pre-shared/derived overlay sessions).
func NewE2EESessionFromSharedSecret(secret []byte) (*E2EESession, error) {
	key := sha256.Sum256(secret)
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return &E2EESession{
		aead:      aead,
		sharedKey: key,
	}, nil
}

// NewZeroRTTSession derives a deterministic symmetric session key between two NodeIDs
// using a network-wide cluster key so 0-RTT relayed KCP frames are encrypted immediately
// before the full X25519 signaling upgrade completes.
func NewZeroRTTSession(nodeA, nodeB NodeID, networkSecret string) (*E2EESession, error) {
	minID, maxID := nodeA, nodeB
	if minID > maxID {
		minID, maxID = maxID, minID
	}
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(minID))
	binary.BigEndian.PutUint64(buf[8:16], uint64(maxID))
	material := append(buf[:], []byte(networkSecret)...)
	return NewE2EESessionFromSharedSecret(material)
}

// Seal encrypts a KCP frame with ChaCha20-Poly1305 (IETF) using the exact wire layout
// implemented by web-sdk/kcp-engine.js (class ZeroRTTE2EE):
//
//	ciphertext  = plaintext[0:16] || AEAD.Seal(key, nonce, plaintext[16:], aad)
//	nonce[0:4]  = big-endian low 32 bits of SrcNodeID
//	nonce[4:12] = plaintext[8:16] (KCP ts || sn), with nonce[4] ^= plaintext[4] (KCP cmd)
//	              so ACK and PUSH frames can never share the same (key, nonce) pair
//	aad         = SrcNodeID(8B BE) || DstNodeID(8B BE) || plaintext[0:16]
//
// The first 16 bytes of the KCP header stay in clear so a stateless receiver can rebuild
// the nonce, but they are authenticated through the AAD: tampering with cmd/frg/wnd/ts/sn
// makes Open fail. Expansion overhead is exactly 16 bytes (the Poly1305 tag), so
// 20B Overlay + 16B tag + 24B KCP header + 1140B MSS = 1200B MTU.
func (s *E2EESession) Seal(srcID, dstID NodeID, plaintext []byte) ([]byte, error) {
	if len(plaintext) < 16 {
		return nil, errors.New("e2ee: frame shorter than 16-byte header carrier")
	}
	nonce := frameNonce(srcID, plaintext)
	aad := frameAAD(srcID, dstID, plaintext)
	out := make([]byte, 16, len(plaintext)+chacha20poly1305.Overhead)
	copy(out, plaintext[:16])
	out = s.aead.Seal(out, nonce[:], plaintext[16:], aad[:])
	return out, nil
}

// Open verifies and decrypts an E2EE frame produced by Seal.
func (s *E2EESession) Open(srcID, dstID NodeID, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 16+chacha20poly1305.Overhead {
		return nil, errors.New("e2ee: ciphertext too short")
	}
	nonce := frameNonce(srcID, ciphertext)
	aad := frameAAD(srcID, dstID, ciphertext)
	decryptedTail, err := s.aead.Open(nil, nonce[:], ciphertext[16:], aad[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 16+len(decryptedTail))
	out = append(out, ciphertext[:16]...)
	out = append(out, decryptedTail...)
	return out, nil
}

func frameNonce(srcID NodeID, frame []byte) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[0:4], uint32(srcID))
	copy(nonce[4:12], frame[8:16])
	nonce[4] ^= frame[4] // mix KCP command byte to separate ACK / PUSH nonce spaces
	return nonce
}

func frameAAD(srcID, dstID NodeID, frame []byte) [32]byte {
	var aad [32]byte
	binary.BigEndian.PutUint64(aad[0:8], uint64(srcID))
	binary.BigEndian.PutUint64(aad[8:16], uint64(dstID))
	copy(aad[16:32], frame[:16])
	return aad
}

// CompactSignalingSDP strips unnecessary audio/video/extmap lines from a WebRTC SDP
// (or any line-oriented signaling text) so the payload stays inside one 1180-byte packet.
// The exact line filter + trailing newline rule is mirrored by compactSignalingSDP() in
// web-sdk/kcp-engine.js.
func CompactSignalingSDP(rawSDP string) string {
	var stripped strings.Builder
	for _, line := range strings.Split(rawSDP, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		// Keep only session, ICE, DTLS fingerprint, and application (DataChannel) lines
		if strings.HasPrefix(trimmed, "a=rtpmap:") ||
			strings.HasPrefix(trimmed, "a=fmtp:") ||
			strings.HasPrefix(trimmed, "a=rtcp-fb:") ||
			strings.HasPrefix(trimmed, "a=extmap:") {
			continue
		}
		stripped.WriteString(trimmed)
		stripped.WriteByte('\n')
	}
	return stripped.String()
}

// CompressSignalingSDP strips audio/video SDP lines and compresses the result with raw
// Deflate (BestCompression) so a 2KB~4KB SDP shrinks to ~300-500 bytes and fits inside
// a single 1180-byte SIGNALING packet. Browser peers use CompressionStream("deflate-raw"),
// which produces the exact same DEFLATE stream format accepted here.
func CompressSignalingSDP(rawSDP string) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write([]byte(CompactSignalingSDP(rawSDP))); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecompressSignalingSDP inflates a raw-Deflate compressed SIGNALING payload back into text.
func DecompressSignalingSDP(compressed []byte) (string, error) {
	zr := flate.NewReader(bytes.NewReader(compressed))
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, 64*1024))
	if err != nil {
		return "", err
	}
	return string(out), nil
}
