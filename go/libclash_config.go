// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package libclash

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"sync"

	"cfa/native/config"
	_ "cfa/native/config/api"
	"github.com/metacubex/mihomo/component/age"
)

// Completion receives an empty errorText on success, otherwise an error message.
// Kotlin coroutine objects stay in the app; implement this interface to complete them.
type Completion interface{ Complete(errorText string) }

type FetchCallback interface {
	Report(statusJSON string)
	Complete(errorText string)
}

var fetchTasks = struct {
	sync.Mutex
	values map[int64]context.CancelFunc
}{values: make(map[int64]context.CancelFunc)}

// PrepareProfile starts an asynchronous fetch. taskID must be unique until Complete.
func PrepareProfile(callback FetchCallback, taskID int64, path, url, optionsJSON string) error {
	if callback == nil {
		return errors.New("fetch callback is required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	fetchTasks.Lock()
	if _, exists := fetchTasks.values[taskID]; exists {
		fetchTasks.Unlock()
		cancel()
		return errors.New("fetch task ID is already active")
	}
	fetchTasks.values[taskID] = cancel
	fetchTasks.Unlock()
	go func() {
		defer runtime.GC()
		defer cancel()
		var options config.ProfileOptions
		err := json.Unmarshal([]byte(optionsJSON), &options)
		if err == nil {
			err = config.PrepareProfile(ctx, path, url, options, callback.Report)
		}
		fetchTasks.Lock()
		delete(fetchTasks.values, taskID)
		fetchTasks.Unlock()
		callback.Complete(errorText(err))
	}()
	return nil
}

func CancelProfilePreparation(taskID int64) {
	fetchTasks.Lock()
	cancel := fetchTasks.values[taskID]
	fetchTasks.Unlock()
	if cancel != nil {
		cancel()
	}
}

func Load(callback Completion, path string) error {
	if callback == nil {
		return errors.New("completion callback is required")
	}
	go func() { callback.Complete(errorText(config.Load(path))) }()
	return nil
}

func LoadFromBytes(callback Completion, path string, content []byte) error {
	if callback == nil {
		return errors.New("completion callback is required")
	}
	// Do not retain the Java byte-array storage after the binding call returns.
	data := append([]byte(nil), content...)
	go func() { callback.Complete(errorText(config.LoadBytes(path, data))) }()
	return nil
}

func ReadSessionOverride() string { return config.ReadSessionOverride() }

// WriteSessionOverride replaces the override for future loads, without changing the live core.
func WriteSessionOverride(content string) error { return config.WriteSessionOverride(content) }

// SetAgeSecretKey affects runtime loads and providers, never a profile preparation.
func SetAgeSecretKey(key string) {
	if key == "" {
		age.SetGlobalSecretKeys()
	} else {
		age.SetGlobalSecretKeys(key)
	}
}

func DecryptAge(content, keys string) (string, error) {
	result, err := config.DecryptBytes([]byte(content), keys)
	return string(result), err
}

func ValidateAgeKeys(keys string) bool { return keys == "" || age.VeritySecretKeys(keys) == nil }

func errorText(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func marshalJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(data)
}
