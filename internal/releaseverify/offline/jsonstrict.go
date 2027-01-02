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
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const maxJSONDepth = 32

type strictDecoder struct {
	dec *json.Decoder
	err error
}

func newStrictDecoder(data []byte) *strictDecoder {
	if err := validateStrictJSONBytes(data); err != nil {
		return &strictDecoder{err: err}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &strictDecoder{dec: dec}
}

// validateStrictJSONBytes rejects raw invalid UTF-8 and unpaired UTF-16
// surrogate escapes before encoding/json can silently substitute U+FFFD.
func validateStrictJSONBytes(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8 in JSON input")
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		i++
		closed := false
		for i < len(data) {
			b := data[i]
			if b == '"' {
				closed = true
				break
			}
			if b < 0x20 {
				return errors.New("unescaped control character in JSON string")
			}
			if b == '\\' {
				i++
				if i >= len(data) {
					return errors.New("unterminated escape in JSON string")
				}
				switch data[i] {
				case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				case 'u':
					if i+4 >= len(data) {
						return errors.New("truncated unicode escape in JSON string")
					}
					v, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
					if err != nil {
						return errors.New("invalid unicode escape in JSON string")
					}
					i += 4
					r := rune(v)
					if utf16.IsSurrogate(r) {
						if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
							return errors.New("unpaired UTF-16 surrogate in JSON string")
						}
						v2, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
						if err != nil {
							return errors.New("invalid unicode surrogate pair in JSON string")
						}
						if utf16.DecodeRune(r, rune(v2)) == unicode.ReplacementChar {
							return errors.New("invalid UTF-16 surrogate pair in JSON string")
						}
						i += 6
					}
				default:
					return errors.New("invalid escape sequence in JSON string")
				}
			}
			i++
		}
		if !closed {
			return errors.New("unterminated JSON string")
		}
	}
	return nil
}

func (d *strictDecoder) expectEOF() error {
	if d.err != nil {
		return d.err
	}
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
	if d.err != nil {
		return d.err
	}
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
	if d.err != nil {
		return d.err
	}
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
	if d.err != nil {
		return "", d.err
	}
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
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("newline in base64 value")
	}
	enc := base64.StdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.URLEncoding
	}
	if len(s)%4 != 0 {
		enc = enc.WithPadding(base64.NoPadding)
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid base64 value")
	}
	return b, nil
}

func (d *strictDecoder) readStrictPaddedBase64() ([]byte, error) {
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	return decodeStrictPaddedBase64(s)
}

func decodeStrictPaddedBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("newline in base64 value")
	}
	if len(s)%4 != 0 {
		return nil, errors.New("unpadded base64 value")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid padded base64 value")
	}
	return b, nil
}

// protojson encodes int64 as a base-10 JSON string or integer.
func (d *strictDecoder) readExactInt64() (int64, error) {
	if d.err != nil {
		return 0, d.err
	}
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
	digits := s
	if digits[0] == '-' {
		digits = digits[1:]
		if digits == "" || digits == "0" {
			return false
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func (d *strictDecoder) skipObject(depth int) error {
	return d.readObject(depth, func(string) error {
		return d.skipValue(depth + 1)
	})
}

func (d *strictDecoder) skipValue(depth int) error {
	if d.err != nil {
		return d.err
	}
	if depth > maxJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		if num, isNum := tok.(json.Number); isNum {
			f, err := strconv.ParseFloat(num.String(), 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("JSON number %q out of float64 range", num.String())
			}
		}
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
