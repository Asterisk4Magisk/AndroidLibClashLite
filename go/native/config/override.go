// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package config

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
)

var sessionOverride atomic.Value

func ReadSessionOverride() string {
	if value := sessionOverride.Load(); value != nil {
		return value.(string)
	}
	return "{}"
}

func WriteSessionOverride(content string) error {
	if !strings.HasPrefix(strings.TrimSpace(content), "{") || !json.Valid([]byte(content)) {
		return errors.New("session override must be a JSON object")
	}
	sessionOverride.Store(content)
	return nil
}

func ResetSessionOverride() { sessionOverride.Store("{}") }
