// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	U "net/url"
	"os"
	P "path"
	"strconv"
	"strings"
	"time"

	"cfa/native/app"
	"cfa/native/subscription"
	A "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	RB "github.com/metacubex/mihomo/rules/bundle"
)

type FetchProxy struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type ProfileOptions struct {
	AgeKey            string            `json:"ageKey"`
	PrefetchProviders bool              `json:"prefetchProviders"`
	UserAgent         string            `json:"userAgent"`
	RequestHeaders    map[string]string `json:"requestHeaders"`
	Proxy             *FetchProxy       `json:"proxy"`
}

type Status struct {
	Action            string   `json:"action"`
	Args              []string `json:"args"`
	Progress          int      `json:"progress"`
	MaxProgress       int      `json:"max"`
	SubUpload         *int64   `json:"subUpload,omitempty"`
	SubDownload       *int64   `json:"subDownload,omitempty"`
	SubTotal          *int64   `json:"subTotal,omitempty"`
	SubExpire         *int64   `json:"subExpire,omitempty"`
	SubUpdateInterval *int64   `json:"subUpdateInterval,omitempty"`

	// SubContentDisposition is the primary subscription's raw header. Clients
	// decode the filename so they can tolerate non-conformant server values.
	SubContentDisposition *string `json:"subContentDisposition,omitempty"`
}

type fetchHeader struct {
	SubscriptionUserInfo  string
	ProfileUpdateInterval string
	ContentDisposition    string
}

func openUrl(ctx context.Context, url string, userAgent string, requestHeaders map[string]string, requestDialer C.Dialer) (io.ReadCloser, fetchHeader, error) {
	response, err := subscription.Get(ctx, url, userAgent, requestHeaders, requestDialer.DialContext)
	if err != nil {
		return nil, fetchHeader{}, err
	}

	return response.Body, fetchHeader{
		SubscriptionUserInfo:  response.Header.Get("subscription-userinfo"),
		ProfileUpdateInterval: response.Header.Get("profile-update-interval"),
		ContentDisposition:    response.Header.Get("content-disposition"),
	}, nil
}

func fetch(ctx context.Context, url *U.URL, file string, userAgent string, requestHeaders map[string]string, requestDialer C.Dialer) (fetchHeader, error) {
	if err := ctx.Err(); err != nil {
		return fetchHeader{}, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var reader io.ReadCloser
	var header fetchHeader
	var err error

	switch url.Scheme {
	case "http", "https":
		reader, header, err = openUrl(requestCtx, url.String(), userAgent, requestHeaders, requestDialer)
	case "content":
		// Descriptor acquisition is synchronous in the Android resolver API.
		// Once acquired, closing the descriptor can interrupt a blocked read.
		reader, err = app.OpenContent(url.String())
	default:
		err = fmt.Errorf("unsupported scheme %s of %s", url.Scheme, url)
	}

	if err != nil {
		return fetchHeader{}, err
	}

	defer reader.Close()

	if err := requestCtx.Err(); err != nil {
		return header, err
	}
	if url.Scheme == "content" {
		stop := context.AfterFunc(requestCtx, func() { _ = reader.Close() })
		defer stop()
	}

	err = writeFile(requestCtx, file, reader)
	if ctxErr := requestCtx.Err(); ctxErr != nil {
		return header, ctxErr
	}
	return header, err
}

func writeFile(ctx context.Context, file string, reader io.Reader) error {
	dir := P.Dir(file)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, reader)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

func parseProfileUpdateInterval(value string) (int64, bool) {
	hours, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0, false
	}

	if hours <= 0 {
		return 0, true
	}

	interval := time.Duration(hours) * time.Hour
	if interval < 15*time.Minute {
		interval = 15 * time.Minute
	}

	return int64(interval / time.Millisecond), true
}

func reportSubscriptionInfo(header fetchHeader, reportStatus func(string)) {
	userinfo := header.SubscriptionUserInfo
	updateIntervalHeader := header.ProfileUpdateInterval
	contentDisposition := strings.TrimSpace(header.ContentDisposition)
	if userinfo == "" && updateIntervalHeader == "" && contentDisposition == "" {
		return
	}

	status := Status{
		Action:      "SubscriptionInfo",
		Args:        []string{},
		Progress:    -1,
		MaxProgress: -1,
	}

	if userinfo != "" {
		info := provider.NewSubscriptionInfo(userinfo)
		expire := info.Expire * 1000
		status.SubUpload = &info.Upload
		status.SubDownload = &info.Download
		status.SubTotal = &info.Total
		status.SubExpire = &expire
	}

	if interval, ok := parseProfileUpdateInterval(updateIntervalHeader); ok {
		status.SubUpdateInterval = &interval
	}

	if contentDisposition != "" {
		status.SubContentDisposition = &contentDisposition
	}

	bytes, _ := json.Marshal(&status)
	reportStatus(string(bytes))
}

func PrepareProfile(
	ctx context.Context,
	path string,
	url string,
	options ProfileOptions,
	reportStatus func(string),
) error {
	requestDialer, err := options.requestDialer()
	if err != nil {
		return err
	}
	defaultUserAgent := "ClashMetaForAndroid/" + app.VersionName()
	mainUserAgent := strings.TrimSpace(options.UserAgent)
	if mainUserAgent == "" {
		mainUserAgent = defaultUserAgent
	}
	configPath := P.Join(path, "config.yaml")

	if url != "" {
		url, err := U.Parse(url)
		if err != nil {
			return err
		}

		bytes, _ := json.Marshal(&Status{
			Action:      "FetchConfiguration",
			Args:        []string{url.Host},
			Progress:    -1,
			MaxProgress: -1,
		})

		reportStatus(string(bytes))

		header, err := fetch(ctx, url, configPath, mainUserAgent, options.RequestHeaders, requestDialer)
		if err != nil {
			return err
		}

		reportSubscriptionInfo(header, reportStatus)
	}

	configData, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(configData, []byte(age.FileHeader)) {
		statusBytes, _ := json.Marshal(&Status{
			Action:      "Decrypting",
			Args:        []string{},
			Progress:    -1,
			MaxProgress: -1,
		})
		reportStatus(string(statusBytes))

		configData, err = DecryptBytes(configData, options.AgeKey)
		if err != nil {
			return err
		}
	}

	statusBytes, _ := json.Marshal(&Status{
		Action:      "Verifying",
		Args:        []string{},
		Progress:    -1,
		MaxProgress: -1,
	})
	reportStatus(string(statusBytes))

	rawCfg, err := unmarshalAndPatchBytes(path, configData, "")
	if err != nil {
		return err
	}

	prefetch := func(index int, total int, name string, provider map[string]any, prefix string) {
		if err := ctx.Err(); err != nil {
			return
		}
		bytes, _ := json.Marshal(&Status{
			Action:      "FetchProviders",
			Args:        []string{name},
			Progress:    index,
			MaxProgress: total,
		})

		reportStatus(string(bytes))

		source, _ := provider["url"].(string)
		path, _ := provider["path"].(string)
		if source == "" || path == "" {
			return
		}
		if _, err := os.Stat(path); err == nil {
			return
		}

		if bundle, _ := provider["path-in-bundle"].(string); prefix == RULES && bundle != "" {
			if file, err := RB.Open(bundle); err == nil {
				defer file.Close()
				if writeFile(ctx, path, file) == nil {
					return
				}
			}
		}

		url, err := U.Parse(source)
		if err != nil {
			return
		}

		// Match CMFA: provider prefetch is best-effort. Keep validating the
		// configuration; Mihomo initializes and updates providers at runtime.
		header, err := fetch(ctx, url, path, defaultUserAgent, nil, requestDialer)
		if err == nil && prefix == PROXIES && header.SubscriptionUserInfo != "" {
			_ = writeFile(ctx, path+".subscription-userinfo", strings.NewReader(header.SubscriptionUserInfo))
		}
	}
	// The import child honors each provider's proxy and headers.
	if options.PrefetchProviders {
		forEachProviders(rawCfg, prefetch)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Validation creates a temporary DNS pool and never applies it. Keep that
	// pool in memory so parsing cannot acquire the active runtime's cache.db.
	rawCfg.Profile.StoreFakeIP = false
	cfg, err := config.ParseRawConfig(rawCfg)
	if err != nil {
		return err
	}
	destroyProviders(cfg)
	return ctx.Err()
}

func (options ProfileOptions) requestDialer() (C.Dialer, error) {
	if options.Proxy == nil {
		return dialer.NewDialer(), nil
	}
	proxy := options.Proxy
	if strings.TrimSpace(proxy.Host) == "" || proxy.Port <= 0 || proxy.Port > 65535 {
		return nil, fmt.Errorf("invalid fetch proxy address")
	}
	adapter, err := A.NewSocks5(A.Socks5Option{
		Name:     "AndroidClash subscription fetch",
		Server:   proxy.Host,
		Port:     proxy.Port,
		UserName: proxy.Username,
		Password: proxy.Password,
	})
	if err != nil {
		return nil, err
	}
	return proxydialer.New(adapter, false), nil
}
