//go:build nativeudp

package nativeudp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	probeKindPing byte = 1
	probeKindPong byte = 2
)

var (
	ErrConcurrentReceive = errors.New("nativeudp: concurrent Receive not permitted")
	ErrOversizedFrame    = errors.New("nativeudp: frame exceeds configured max payload")
	ErrProbePending      = errors.New("nativeudp: probe already pending or controller ineligible")
)

type Path struct {
	conn         net.PacketConn
	remote       net.Addr
	remoteNet    string
	remoteStr    string
	codec        *Codec
	ctrl         *PathController
	maxPayload   int
	writeTimeout time.Duration
	readMu       sync.Mutex
	writeMu      sync.Mutex
	closeOnce    sync.Once
	closeErr     error
}

func NewPath(conn net.PacketConn, remote net.Addr, codec *Codec, cfg Config) (*Path, error) {
	if conn == nil {
		return nil, errors.New("nativeudp: nil PacketConn")
	}
	if remote == nil {
		return nil, errors.New("nativeudp: nil remote address")
	}
	if codec == nil {
		return nil, errors.New("nativeudp: nil codec")
	}
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	ctrl, err := NewPathController(cfg)
	if err != nil {
		return nil, err
	}
	return &Path{
		conn:         conn,
		remote:       remote,
		remoteNet:    remote.Network(),
		remoteStr:    remote.String(),
		codec:        codec,
		ctrl:         ctrl,
		maxPayload:   cfg.MaxPayload,
		writeTimeout: cfg.WriteTimeout,
	}, nil
}

func (p *Path) Controller() *PathController {
	return p.ctrl
}

func (p *Path) MaxPayload() int {
	return p.maxPayload
}

func (p *Path) writeFrameLocked(frame []byte) (bool, error) {
	if err := p.conn.SetWriteDeadline(time.Now().Add(p.writeTimeout)); err != nil {
		return false, err
	}
	n, err := p.conn.WriteTo(frame, p.remote)
	_ = p.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return true, err
	}
	if n != len(frame) {
		return true, errors.New("nativeudp: short write")
	}
	return true, nil
}

func encodeProbe(kind byte, token, gen uint64) [ProbePayloadLen]byte {
	var b [ProbePayloadLen]byte
	b[0] = kind
	binary.BigEndian.PutUint64(b[1:9], token)
	binary.BigEndian.PutUint64(b[9:17], gen)
	return b
}

func (p *Path) SendProbe() error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	gen, token, ok := p.ctrl.BeginProbe()
	if !ok {
		return ErrProbePending
	}
	payload := encodeProbe(probeKindPing, token, gen)
	frame, _, err := p.codec.Seal(nil, ProbeFlowID, payload[:])
	if err != nil {
		if errors.Is(err, ErrSeqExhausted) {
			p.ctrl.Close()
		} else {
			p.ctrl.DegradeIfGeneration(gen)
		}
		return err
	}
	if _, err := p.writeFrameLocked(frame); err != nil {
		p.ctrl.DegradeIfGeneration(gen)
		return err
	}
	return nil
}

func (p *Path) TrySend(flow FlowID, payload []byte) SendOutcome {
	if flow == ProbeFlowID || len(payload) > p.maxPayload {
		return RejectedBeforeSubmit
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	gen, ok := p.ctrl.CanSendNative()
	if !ok {
		return RejectedBeforeSubmit
	}
	frame, _, err := p.codec.Seal(nil, flow, payload)
	if err != nil {
		if errors.Is(err, ErrSeqExhausted) {
			p.ctrl.Close()
		}
		return RejectedBeforeSubmit
	}
	attempted, err := p.writeFrameLocked(frame)
	if err != nil {
		p.ctrl.DegradeIfGeneration(gen)
		if !attempted {
			return RejectedBeforeSubmit
		}
		return Uncertain
	}
	return Submitted
}

func (p *Path) replyProbe(token, gen uint64) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	pongGen, ok := p.ctrl.CanRespondProbe()
	if !ok {
		return
	}
	pong := encodeProbe(probeKindPong, token, gen)
	reply, _, err := p.codec.Seal(nil, ProbeFlowID, pong[:])
	if err != nil {
		if errors.Is(err, ErrSeqExhausted) {
			p.ctrl.Close()
		}
		return
	}
	if _, err := p.writeFrameLocked(reply); err != nil {
		p.ctrl.DegradeIfGeneration(pongGen)
	}
}

func (p *Path) Receive(ctx context.Context) (Datagram, error) {
	if !p.readMu.TryLock() {
		return Datagram{}, ErrConcurrentReceive
	}
	defer p.readMu.Unlock()

	if err := p.conn.SetReadDeadline(time.Time{}); err != nil {
		return Datagram{}, err
	}

	var cancelMu sync.Mutex
	var done bool
	stop := context.AfterFunc(ctx, func() {
		cancelMu.Lock()
		if !done {
			if err := p.conn.SetReadDeadline(time.Unix(1, 0)); err != nil {
				_ = p.conn.Close()
			}
		}
		cancelMu.Unlock()
	})
	defer func() {
		stop()
		cancelMu.Lock()
		done = true
		_ = p.conn.SetReadDeadline(time.Time{})
		cancelMu.Unlock()
	}()

	maxFrame := Overhead + p.maxPayload
	buf := make([]byte, maxFrame+1)
	for {
		if err := ctx.Err(); err != nil {
			return Datagram{}, err
		}
		n, src, err := p.conn.ReadFrom(buf)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Datagram{}, ctxErr
			}
			if isDatagramTruncated(err) {
				continue
			}
			return Datagram{}, err
		}
		if src == nil || src.Network() != p.remoteNet || src.String() != p.remoteStr {
			continue
		}
		if n > maxFrame {
			continue
		}
		flow, _, plain, err := p.codec.Open(nil, buf[:n])
		if err != nil {
			continue
		}
		if flow == ProbeFlowID {
			if len(plain) != ProbePayloadLen {
				continue
			}
			kind := plain[0]
			token := binary.BigEndian.Uint64(plain[1:9])
			gen := binary.BigEndian.Uint64(plain[9:17])
			switch kind {
			case probeKindPing:
				p.replyProbe(token, gen)
			case probeKindPong:
				p.ctrl.OnProbeAck(gen, token)
			}
			continue
		}
		if !p.ctrl.CanReceiveNative() {
			continue
		}
		out := make([]byte, len(plain))
		copy(out, plain)
		return Datagram{Flow: flow, Payload: out}, nil
	}
}

func (p *Path) RunLiveness(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			switch p.ctrl.State() {
			case StateClosed:
				return
			case StateCooldown:
				if p.ctrl.TryEndCooldown() {
					if _, ok := p.ctrl.StartQualifying(); ok {
						_ = p.SendProbe()
					}
				}
			case StateTCP:
				if _, ok := p.ctrl.StartQualifying(); ok {
					_ = p.SendProbe()
				}
			case StateQualifying, StateNative:
				if p.ctrl.CheckBlackhole() {
					continue
				}
				if !p.ctrl.HasActiveProbe() {
					_ = p.SendProbe()
				}
			}
		}
	}
}

func (p *Path) Close() error {
	p.closeOnce.Do(func() {
		p.ctrl.Close()
		p.closeErr = p.conn.Close()
	})
	return p.closeErr
}
