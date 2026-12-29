// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package config

import (
	"fmt"
	"os"
	P "path"
	"path/filepath"
	"runtime"

	"cfa/native/app"
	"cfa/native/dnsevents"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
)

func UnmarshalAndPatch(profilePath string) (*config.RawConfig, error) {
	configPath := P.Join(profilePath, "config.yaml")

	configData, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	return unmarshalAndPatchBytes(profilePath, configData, ReadSessionOverride())
}

func unmarshalAndPatchBytes(profilePath string, configData []byte, override string) (*config.RawConfig, error) {
	rawConfig, err := config.UnmarshalRawConfig(configData)
	if err != nil {
		return nil, err
	}

	if err := process(rawConfig, profilePath, override); err != nil {
		return nil, err
	}

	return rawConfig, nil
}

func Load(path string) error {
	rawCfg, err := UnmarshalAndPatch(path)
	return applyProfile(path, rawCfg, err, hub.ApplyConfig)
}

// LoadBytes keeps standby configuration in memory without replacing the service's config.yaml.
// path remains the provider base directory, just as it is for Load.
func LoadBytes(path string, content []byte) error {
	rawCfg, err := unmarshalAndPatchBytes(path, content, ReadSessionOverride())
	return applyProfile(path, rawCfg, err, hub.ApplyConfig)
}

// Reload applies an HTTP configuration update through the same preparation as
// JNI Load, retaining the running controller and the separately owned VPN TUN.
// A nil content reads path; otherwise path supplies the provider base directory.
func Reload(path string, content []byte, force bool) error {
	if content == nil {
		var err error
		content, err = os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(content) == 0 {
			return fmt.Errorf("configuration file %s is empty", path)
		}
	}
	profileDir := filepath.Dir(path)
	rawCfg, err := unmarshalAndPatchBytes(profileDir, content, ReadSessionOverride())
	return applyProfile(profileDir, rawCfg, err, func(cfg *config.Config) {
		executor.ApplyConfig(cfg, force)
	})
}

func applyProfile(path string, rawCfg *config.RawConfig, err error, apply func(*config.Config)) error {
	if err != nil {
		log.Errorln("Load %s: %s", path, err.Error())

		return err
	}

	// The next pool checks the saved cursor while parsing the new profile.
	resolver.StoreFakePoolState()
	cfg, err := config.ParseRawConfig(rawCfg)
	if err != nil {
		log.Errorln("Load %s: %s", path, err.Error())

		return err
	}

	dnsevents.StartCollection()
	apply(cfg)

	app.ApplySubtitlePattern(rawCfg.ClashForAndroid.UiSubtitlePattern)

	runtime.GC()

	return nil
}

func LoadDefault() {
	// JNI reset replaces the resolver without going through executor.Shutdown.
	resolver.StoreFakePoolState()
	cfg, err := config.Parse([]byte{})
	if err != nil {
		panic(err.Error())
	}

	hub.ApplyConfig(cfg)
}
