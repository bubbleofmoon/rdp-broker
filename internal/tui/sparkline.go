package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var sparkBlocks = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

type sparkHistory struct {
	cap    int
	values []float64
}

func newSparkHistory(capacity int) sparkHistory {
	if capacity <= 0 {
		capacity = 32
	}
	return sparkHistory{cap: capacity}
}

func (s *sparkHistory) push(v float64) {
	if v < 0 {
		v = 0
	}
	if len(s.values) >= s.cap {
		copy(s.values, s.values[1:])
		s.values[len(s.values)-1] = v
		return
	}
	s.values = append(s.values, v)
}

func (s sparkHistory) latest() float64 {
	if len(s.values) == 0 {
		return 0
	}
	return s.values[len(s.values)-1]
}

func (s sparkHistory) max() float64 {
	var m float64
	for _, v := range s.values {
		if v > m {
			m = v
		}
	}
	return m
}

func (s sparkHistory) render(width int) string {
	if width <= 0 {
		return ""
	}
	vals := s.values
	if len(vals) > width {
		vals = vals[len(vals)-width:]
	}
	if len(vals) == 0 {
		return strings.Repeat(string(sparkBlocks[0]), min(width, 12))
	}
	maxV := 0.0
	for _, v := range vals {
		if v > maxV {
			maxV = v
		}
	}
	var b strings.Builder
	b.Grow(len(vals))
	for _, v := range vals {
		if maxV <= 0 || v <= 0 {
			b.WriteRune(sparkBlocks[0])
			continue
		}
		idx := int((v / maxV) * float64(len(sparkBlocks)-1))
		if idx < 0 {
			idx = 0
		} else if idx >= len(sparkBlocks) {
			idx = len(sparkBlocks) - 1
		}
		b.WriteRune(sparkBlocks[idx])
	}
	return b.String()
}

func formatBytes(n uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatRTT(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d < time.Millisecond {
		return d.Round(time.Microsecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(r[:maxRunes-1]) + "…"
}

// visibleRuneLen counts visible runes in s, ignoring ANSI CSI escape sequences.
func visibleRuneLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if seqLen := ansiCSISequenceLen(s[i:]); seqLen > 0 {
			i += seqLen
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		n++
		i += size
	}
	return n
}

// truncateANSI truncates s to at most maxVisible display runes while preserving
// ANSI CSI escape sequences intact and resetting styling if truncated.
func truncateANSI(s string, maxVisible int) string {
	if maxVisible <= 0 {
		return ""
	}
	if visibleRuneLen(s) <= maxVisible {
		return s
	}
	if maxVisible == 1 {
		return "…"
	}
	var out strings.Builder
	visible := 0
	sawANSI := false
	limit := maxVisible - 1
	for i := 0; i < len(s); {
		if seqLen := ansiCSISequenceLen(s[i:]); seqLen > 0 {
			sawANSI = true
			out.WriteString(s[i : i+seqLen])
			i += seqLen
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if visible >= limit {
			out.WriteRune('…')
			break
		}
		out.WriteRune(r)
		visible++
		i += size
	}
	if sawANSI {
		out.WriteString("\x1b[0m")
	}
	return out.String()
}

func ansiCSISequenceLen(s string) int {
	if len(s) < 2 || s[0] != 0x1b || s[1] != '[' {
		return 0
	}
	for i := 2; i < len(s); i++ {
		if s[i] >= 0x40 && s[i] <= 0x7e {
			return i + 1
		}
	}
	return len(s)
}
