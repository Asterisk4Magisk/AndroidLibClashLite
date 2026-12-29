// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package config

import (
	"bytes"
	"io"
	"strings"

	"github.com/metacubex/age"
	"github.com/metacubex/age/armor"
)

// The runtime helper also tries the active session's identities. Imports and
// explicit decryption must only use the identities supplied by the caller.
func DecryptBytes(data []byte, keys string) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(armor.Header)) {
		return data, nil
	}
	identities, err := age.ParseIdentities(strings.NewReader(keys))
	if err != nil {
		return nil, err
	}
	reader, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), identities...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(reader)
}
