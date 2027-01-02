//go:build nativeudp

package nativeudp

import (
	"errors"
	"sync"
	"time"
)

type FlowID uint32

type Datagram struct {
	Flow    FlowID
	Payload []byte
}

type SendOutcome uint8

const (
	RejectedBeforeSubmit SendOutcome = iota
	Submitted
	Uncertain
)

type State uint8

const (
	StateTCP State = iota
	StateQualifying
	StateNative
	StateCooldown
	StateClosed
)

const (
	defaultCooldown        = 30 * time.Second
	defaultWriteTimeout    = 2 * time.Second
	defaultBlackholeBudget = 1500 * time.Millisecond
	minBlackholeBudget     = 500 * time.Millisecond
	maxBlackholeBudget     = 3 * time.Second
)

var ErrInvalidConfig = errors.New("nativeudp: invalid configuration")

type Config struct {
	MaxPayload   int
	Cooldown     time.Duration
	WriteTimeout time.Duration
	Now          func() time.Time
}

func (c Config) Validate() (Config, error) {
	if c.MaxPayload == 0 {
		c.MaxPayload = MaxPayloadDefault
	} else if c.MaxPayload < MinPayload || c.MaxPayload > MaxPayloadLimit {
		return Config{}, ErrInvalidConfig
	}
	if c.Cooldown < 0 || c.WriteTimeout < 0 {
		return Config{}, ErrInvalidConfig
	}
	if c.Cooldown == 0 {
		c.Cooldown = defaultCooldown
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c, nil
}

type PathController struct {
	mu             sync.Mutex
	state          State
	gen            uint64
	srtt           time.Duration
	cooldown       time.Duration
	cooldownUntil  time.Time
	nextToken      uint64
	probeGen       uint64
	probeToken     uint64
	probeSentAt    time.Time
	probeExpiresAt time.Time
	now            func() time.Time
}

func NewPathController(cfg Config) (*PathController, error) {
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	return &PathController{
		state:    StateTCP,
		gen:      1,
		cooldown: cfg.Cooldown,
		now:      cfg.Now,
	}, nil
}

func (pc *PathController) State() State {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.state
}

func (pc *PathController) Generation() uint64 {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.gen
}

func (pc *PathController) StartQualifying() (uint64, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateTCP {
		return 0, false
	}
	pc.gen++
	pc.state = StateQualifying
	pc.clearProbeLocked()
	return pc.gen, true
}

func (pc *PathController) BeginProbe() (uint64, uint64, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateQualifying && pc.state != StateNative {
		return 0, 0, false
	}
	now := pc.now()
	if !pc.probeSentAt.IsZero() && !now.After(pc.probeExpiresAt) {
		return 0, 0, false
	}
	pc.nextToken++
	if pc.nextToken == 0 {
		pc.nextToken = 1
	}
	pc.probeGen = pc.gen
	pc.probeToken = pc.nextToken
	pc.probeSentAt = now
	pc.probeExpiresAt = now.Add(pc.blackholeBudgetLocked())
	return pc.probeGen, pc.probeToken, true
}

func (pc *PathController) HasActiveProbe() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return !pc.probeSentAt.IsZero() && !pc.now().After(pc.probeExpiresAt)
}

func (pc *PathController) CanRespondProbe() (uint64, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateQualifying && pc.state != StateNative {
		return 0, false
	}
	return pc.gen, true
}

func (pc *PathController) OnProbeAck(gen, token uint64) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateQualifying && pc.state != StateNative {
		return false
	}
	if gen == 0 || token == 0 || gen != pc.gen || gen != pc.probeGen || token != pc.probeToken {
		return false
	}
	now := pc.now()
	if now.After(pc.probeExpiresAt) {
		return false
	}
	rtt := now.Sub(pc.probeSentAt)
	if rtt > 0 {
		if pc.srtt == 0 {
			pc.srtt = rtt
		} else {
			pc.srtt = (7*pc.srtt + rtt) / 8
		}
	}
	pc.state = StateNative
	pc.clearProbeLocked()
	return true
}

func (pc *PathController) CanSendNative() (uint64, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateNative {
		return 0, false
	}
	return pc.gen, true
}

func (pc *PathController) CanReceiveNative() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.state == StateNative
}

func (pc *PathController) BlackholeBudget() time.Duration {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.blackholeBudgetLocked()
}

func (pc *PathController) blackholeBudgetLocked() time.Duration {
	if pc.srtt <= 0 {
		return defaultBlackholeBudget
	}
	budget := 3 * pc.srtt
	if budget < minBlackholeBudget {
		return minBlackholeBudget
	}
	if budget > maxBlackholeBudget {
		return maxBlackholeBudget
	}
	return budget
}

func (pc *PathController) CheckBlackhole() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if (pc.state != StateQualifying && pc.state != StateNative) || pc.probeSentAt.IsZero() {
		return false
	}
	if pc.now().Sub(pc.probeSentAt) < pc.blackholeBudgetLocked() {
		return false
	}
	pc.enterCooldownLocked()
	return true
}

func (pc *PathController) DegradeIfGeneration(gen uint64) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if (pc.state != StateQualifying && pc.state != StateNative) || gen != pc.gen {
		return false
	}
	pc.enterCooldownLocked()
	return true
}

func (pc *PathController) clearProbeLocked() {
	pc.probeGen = 0
	pc.probeToken = 0
	pc.probeSentAt = time.Time{}
	pc.probeExpiresAt = time.Time{}
}

func (pc *PathController) enterCooldownLocked() {
	pc.gen++
	pc.state = StateCooldown
	pc.cooldownUntil = pc.now().Add(pc.cooldown)
	pc.clearProbeLocked()
}

func (pc *PathController) TryEndCooldown() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state != StateCooldown {
		return false
	}
	if pc.now().Before(pc.cooldownUntil) {
		return false
	}
	pc.gen++
	pc.state = StateTCP
	pc.cooldownUntil = time.Time{}
	return true
}

func (pc *PathController) Close() {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.gen++
	pc.state = StateClosed
	pc.clearProbeLocked()
}
