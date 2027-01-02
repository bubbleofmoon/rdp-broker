//go:build nativeudp

package nativeudp

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	HeaderLen         = 16
	TagLen            = 16
	Overhead          = HeaderLen + TagLen
	ProbePayloadLen   = 17
	MinPayload        = ProbePayloadLen
	MaxPayloadDefault = 1200
	MaxPayloadLimit   = 65507 - Overhead
	EKMLabel          = "EXPORTER-rdp-broker-udp-v1"
	ProbeFlowID       = FlowID(0)

	dirClientToServer byte = 1
	dirServerToClient byte = 2
	ekmKeyLen              = 64
	halfKeyLen             = 32
)

var (
	ErrFrameTooShort   = errors.New("nativeudp: frame shorter than header and tag")
	ErrSessionMismatch = errors.New("nativeudp: session ID mismatch")
	ErrZeroSequence    = errors.New("nativeudp: zero sequence number")
	ErrSeqExhausted    = errors.New("nativeudp: sequence space exhausted")
	ErrEpochExhausted  = errors.New("nativeudp: key epoch space exhausted")
	ErrReplay          = errors.New("nativeudp: replayed or stale sequence")
	ErrAuthFailed      = errors.New("nativeudp: authentication failed")
	ErrInvalidKeyLen   = errors.New("nativeudp: unexpected EKM key length")
)

type ExportKeyingMaterialFunc func(label string, context []byte, length int) ([]byte, error)

type SessionKeySource struct {
	export    ExportKeyingMaterialFunc
	sessionID uint32
	isServer  bool
	nextEpoch atomic.Uint32
}

func NewSessionKeySource(export ExportKeyingMaterialFunc, sessionID uint32, isServer bool) (*SessionKeySource, error) {
	if export == nil {
		return nil, errors.New("nativeudp: nil EKM exporter")
	}
	if sessionID == 0 {
		return nil, errors.New("nativeudp: zero session ID")
	}
	return &SessionKeySource{
		export:    export,
		sessionID: sessionID,
		isServer:  isServer,
	}, nil
}

func (s *SessionKeySource) NextCodec() (*Codec, uint32, error) {
	for {
		cur := s.nextEpoch.Load()
		if cur == math.MaxUint32 {
			return nil, 0, ErrEpochExhausted
		}
		next := cur + 1
		if s.nextEpoch.CompareAndSwap(cur, next) {
			c, err := newCodec(s.export, s.sessionID, next, s.isServer)
			if err != nil {
				return nil, 0, err
			}
			return c, next, nil
		}
	}
}

type Codec struct {
	sessionID uint32
	epoch     uint32
	sendDir   byte
	recvDir   byte
	sendAEAD  cipher.AEAD
	recvAEAD  cipher.AEAD
	sendSeq   atomic.Uint64
	replay    replayWindow
}

func newCodec(export ExportKeyingMaterialFunc, sessionID, epoch uint32, isServer bool) (*Codec, error) {
	if export == nil {
		return nil, errors.New("nativeudp: nil EKM exporter")
	}
	if sessionID == 0 {
		return nil, errors.New("nativeudp: zero session ID")
	}
	if epoch == 0 {
		return nil, errors.New("nativeudp: zero key epoch")
	}
	var ctx [8]byte
	binary.BigEndian.PutUint32(ctx[0:4], sessionID)
	binary.BigEndian.PutUint32(ctx[4:8], epoch)
	material, err := export(EKMLabel, ctx[:], ekmKeyLen)
	if err != nil {
		return nil, err
	}
	if len(material) != ekmKeyLen {
		return nil, ErrInvalidKeyLen
	}
	c2s, err := chacha20poly1305.New(material[:halfKeyLen])
	if err != nil {
		return nil, err
	}
	s2c, err := chacha20poly1305.New(material[halfKeyLen:])
	if err != nil {
		return nil, err
	}
	if isServer {
		return &Codec{
			sessionID: sessionID,
			epoch:     epoch,
			sendDir:   dirServerToClient,
			recvDir:   dirClientToServer,
			sendAEAD:  s2c,
			recvAEAD:  c2s,
		}, nil
	}
	return &Codec{
		sessionID: sessionID,
		epoch:     epoch,
		sendDir:   dirClientToServer,
		recvDir:   dirServerToClient,
		sendAEAD:  c2s,
		recvAEAD:  s2c,
	}, nil
}

func makeNonce(dir byte, seq uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	nonce[0] = dir
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func (c *Codec) nextSeq() (uint64, error) {
	for {
		cur := c.sendSeq.Load()
		if cur == math.MaxUint64 {
			return 0, ErrSeqExhausted
		}
		next := cur + 1
		if c.sendSeq.CompareAndSwap(cur, next) {
			return next, nil
		}
	}
}

func (c *Codec) Seal(dst []byte, flow FlowID, payload []byte) ([]byte, uint64, error) {
	if len(payload) > MaxPayloadLimit {
		return nil, 0, ErrOversizedFrame
	}
	seq, err := c.nextSeq()
	if err != nil {
		return nil, 0, err
	}
	needed := Overhead + len(payload)
	if cap(dst) < needed {
		dst = make([]byte, HeaderLen, needed)
	} else {
		dst = dst[:HeaderLen]
	}
	binary.BigEndian.PutUint32(dst[0:4], c.sessionID)
	binary.BigEndian.PutUint64(dst[4:12], seq)
	binary.BigEndian.PutUint32(dst[12:16], uint32(flow))
	nonce := makeNonce(c.sendDir, seq)
	out := c.sendAEAD.Seal(dst[:HeaderLen], nonce[:], payload, dst[:HeaderLen])
	return out, seq, nil
}

func (c *Codec) Open(dst, frame []byte) (FlowID, uint64, []byte, error) {
	if len(frame) < Overhead {
		return 0, 0, nil, ErrFrameTooShort
	}
	if binary.BigEndian.Uint32(frame[0:4]) != c.sessionID {
		return 0, 0, nil, ErrSessionMismatch
	}
	seq := binary.BigEndian.Uint64(frame[4:12])
	if seq == 0 {
		return 0, 0, nil, ErrZeroSequence
	}
	flow := FlowID(binary.BigEndian.Uint32(frame[12:16]))
	nonce := makeNonce(c.recvDir, seq)
	plain, err := c.recvAEAD.Open(dst[:0], nonce[:], frame[HeaderLen:], frame[:HeaderLen])
	if err != nil {
		return 0, 0, nil, ErrAuthFailed
	}
	if !c.replay.Accept(seq) {
		return 0, 0, nil, ErrReplay
	}
	return flow, seq, plain, nil
}

type replayWindow struct {
	mu     sync.Mutex
	top    uint64
	bitmap uint64
	inited bool
}

func (rw *replayWindow) Accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if !rw.inited {
		rw.inited = true
		rw.top = seq
		rw.bitmap = 1
		return true
	}
	if seq > rw.top {
		shift := seq - rw.top
		if shift >= 64 {
			rw.bitmap = 1
		} else {
			rw.bitmap = (rw.bitmap << shift) | 1
		}
		rw.top = seq
		return true
	}
	diff := rw.top - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if rw.bitmap&mask != 0 {
		return false
	}
	rw.bitmap |= mask
	return true
}
