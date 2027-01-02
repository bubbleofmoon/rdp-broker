// Package offline implements a pure-stdlib (plus golang.org/x/crypto/cryptobyte)
// offline Sigstore Bundle v0.3 verifier for GitHub Actions SLSA v1 release
// provenance attestations.
package offline

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const maxJSONDepth = 32

// strictDecoder wraps json.Decoder to enforce zero duplicate keys, exact
// case-sensitive key matching, bounded nesting depth, and no trailing tokens.
type strictDecoder struct {
	dec *json.Decoder
}

func newStrictDecoder(data []byte) *strictDecoder {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &strictDecoder{dec: dec}
}

func (d *strictDecoder) expectEOF() error {
	tok, err := d.dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON token %v", tok)
}

func (d *strictDecoder) readObject(depth int, onField func(key string) error) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("expected JSON object")
	}
	seen := make(map[string]struct{})
	for d.dec.More() {
		ktok, err := d.dec.Token()
		if err != nil {
			return err
		}
		key, ok := ktok.(string)
		if !ok {
			return errors.New("expected JSON object key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON object key %q", key)
		}
		seen[key] = struct{}{}
		if err := onField(key); err != nil {
			return err
		}
	}
	end, err := d.dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return errors.New("expected end of JSON object")
	}
	return nil
}

func (d *strictDecoder) readArray(depth int, maxItems int, onItem func(index int) error) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return errors.New("expected JSON array")
	}
	idx := 0
	for d.dec.More() {
		if maxItems > 0 && idx >= maxItems {
			return fmt.Errorf("JSON array exceeds limit of %d elements", maxItems)
		}
		if err := onItem(idx); err != nil {
			return err
		}
		idx++
	}
	end, err := d.dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := end.(json.Delim); !ok || delim != ']' {
		return errors.New("expected end of JSON array")
	}
	return nil
}

func (d *strictDecoder) readString() (string, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return "", err
	}
	s, ok := tok.(string)
	if !ok {
		return "", errors.New("expected JSON string")
	}
	return s, nil
}

func (d *strictDecoder) readBase64() ([]byte, error) {
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	if s == "" {
		return nil, nil
	}
	// protojson accepts standard base64 (and unpadded standard base64).
	// Reject URL-safe or invalid padding/characters by trying standard first,
	// falling back to RawStdEncoding only when there is no '=' padding.
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if !strings.ContainsRune(s, '=') {
		if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 value")
}

// readExactInt64 parses an exact base-10 int64 from either a JSON string (as
// emitted by protojson for 64-bit integers) or a JSON integer number. Floats,
// scientific notation, leading/trailing whitespace, and overflow are rejected.
func (d *strictDecoder) readExactInt64() (int64, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return 0, err
	}
	var raw string
	switch v := tok.(type) {
	case string:
		raw = v
	case json.Number:
		raw = v.String()
	default:
		return 0, errors.New("expected int64 JSON string or integer")
	}
	if !isStrictBase10Int(raw) {
		return 0, fmt.Errorf("non-exact integer %q", raw)
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("int64 out of range: %w", err)
	}
	return n, nil
}

func isStrictBase10Int(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// skipValue consumes any valid JSON value while enforcing duplicate-key
// rejection on nested objects and bounded depth.
func (d *strictDecoder) skipValue(depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for d.dec.More() {
			ktok, err := d.dec.Token()
			if err != nil {
				return err
			}
			key, ok := ktok.(string)
			if !ok {
				return errors.New("expected JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
		}
		end, err := d.dec.Token()
		if err != nil {
			return err
		}
		if ed, ok := end.(json.Delim); !ok || ed != '}' {
			return errors.New("expected end of JSON object")
		}
	case '[':
		for d.dec.More() {
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
		}
		end, err := d.dec.Token()
		if err != nil {
			return err
		}
		if ed, ok := end.(json.Delim); !ok || ed != ']' {
			return errors.New("expected end of JSON array")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}
