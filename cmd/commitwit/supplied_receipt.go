package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/commitwit/commitwit/internal/receipt"
)

// validateSuppliedReceipt checks a user-supplied receipt before it is embedded
// in a card. Errors never include values taken from the receipt.
func (a analysis) validateSuppliedReceipt(raw []byte, keyPath, sha string) error {
	reject := func(why string) error {
		return fmt.Errorf("refusing supplied receipt: %s", why)
	}
	if a.blockUnsafeOutputKind("receipt", string(raw)) {
		return errSuppliedAlreadyReported
	}
	if hits := receipt.ScanSecrets(string(raw)); len(hits) > 0 {
		return reject("it contains a secret value")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return reject("invalid JSON or duplicate fields")
	}
	var env receipt.Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return reject("invalid receipt structure or unknown fields")
	}
	canonRaw, err := receipt.CanonicalJSON(json.RawMessage(raw))
	if err != nil {
		return reject("invalid JSON")
	}
	canonEnv, err := receipt.CanonicalJSON(env)
	if err != nil {
		return reject("invalid receipt structure")
	}
	// The raw bytes are embedded verbatim, so do not allow alternate spellings
	// or encodings to carry content that the typed receipt does not contain.
	if !bytes.Equal(canonRaw, canonEnv) {
		return reject("receipt does not match the fixed receipt format")
	}
	if a.secrets.ContainsCollectedSecret(string(canonEnv)) || len(receipt.ScanSecrets(string(canonEnv))) > 0 {
		return reject("it contains a secret value")
	}
	pub, err := receipt.LoadExistingSigningPublicKey(keyPath)
	if err != nil {
		return reject("could not load the signing key used to verify it: " + err.Error())
	}
	expected := env.Payload.CommitSHA
	if strings.TrimSpace(sha) != "" {
		expected = sha
	}
	if _, err := receipt.Verify(raw, expected, pub); err != nil {
		return reject("signature, signing key or commit verification failed")
	}
	return nil
}

var errSuppliedAlreadyReported = errors.New("supplied receipt blocked")

func rejectDuplicateJSONKeys(raw []byte) error {
	if !json.Valid(raw) {
		return errors.New("invalid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if seen[key] {
					return errors.New("duplicate field")
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		default:
			return errors.New("unexpected delimiter")
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
