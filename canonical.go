package probatio

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal canonical json: %v", ErrInvalidInput, err)
	}
	return b, nil
}

func domainDigest(domain string, v any) (string, error) {
	payload, err := canonicalJSON(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(payload)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// UnmarshalStrict decodes a single JSON value into dst while rejecting
// invalid UTF-8, duplicate or case-variant object keys, unknown fields,
// and trailing data.
func UnmarshalStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: json input is not valid UTF-8", ErrInvalidInput)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: decode json: %v", ErrInvalidInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidInput)
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: parse json: %v", ErrInvalidInput, err)
	}
	if err := walkJSONValue(dec, tok, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidInput)
	}
	return nil
}

const maxJSONNestingDepth = 64

func walkJSONValue(dec *json.Decoder, firstTok json.Token, depth int) error {
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("%w: json nesting depth exceeds %d", ErrInvalidInput, maxJSONNestingDepth)
	}
	delim, ok := firstTok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: parse json key: %v", ErrInvalidInput, err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("%w: expected string object key", ErrInvalidInput)
			}
			folded := strings.ToLower(key)
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("%w: duplicate or case-variant json key %q", ErrInvalidInput, key)
			}
			seen[folded] = struct{}{}
			valTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: parse json value for %q: %v", ErrInvalidInput, key, err)
			}
			if err := walkJSONValue(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return fmt.Errorf("%w: malformed json object", ErrInvalidInput)
		}
	case '[':
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: parse json array element: %v", ErrInvalidInput, err)
			}
			if err := walkJSONValue(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return fmt.Errorf("%w: malformed json array", ErrInvalidInput)
		}
	}
	return nil
}
