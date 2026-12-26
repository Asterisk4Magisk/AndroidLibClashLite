// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

// Package tailscale manages the tsnet instance owned by a live Mihomo outbound.
package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"cfa/native/controlauth"
	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/tailcfg"
)

const path = "/asterisk/tailscale"

func init() {
	route.Register(func(r chi.Router) {
		r.Get(path+"/events", handle)
		r.Post(path, handle)
	})
}

type request struct {
	Name   string  `json:"name"`
	Action string  `json:"action"`
	PeerID *string `json:"peerId"`
}

func (q request) valid() bool {
	return q.Name != "" && q.PeerID != nil && (q.Action == "exit" || (q.Action == "ping" && *q.PeerID != ""))
}

func handle(w http.ResponseWriter, r *http.Request) {
	if !controlauth.RequireLocalToken(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code string) {
		render.Status(r, status)
		render.JSON(w, r, map[string]string{"code": code})
	}
	var q request
	if r.Method == http.MethodPost {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !q.valid() {
			fail(http.StatusBadRequest, "INVALID_ARGUMENT")
			return
		}
	} else {
		q.Name = r.URL.Query().Get("name")
	}
	proxy, lifetime := tunnel.ProxyIPProbeTarget(q.Name)
	if lifetime == nil {
		fail(http.StatusConflict, "NOT_RUNNING")
		return
	}
	var node *outbound.Tailscale
	if proxy != nil {
		node = outbound.TailscaleTarget(proxy.Adapter())
	}
	if node == nil {
		fail(http.StatusNotFound, "OUTBOUND_NOT_FOUND")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(lifetime, cancel)()
	if r.Method == http.MethodGet {
		observe(ctx, w, node)
		return
	}
	select {
	case <-node.ControlReady():
	default:
		fail(http.StatusConflict, "NOT_STARTED")
		return
	}
	ctx, done := context.WithTimeout(ctx, 15*time.Second)
	defer done()
	client, err := node.ControlClient(ctx)
	if err != nil {
		fail(http.StatusServiceUnavailable, "TAILSCALE_UNAVAILABLE")
		return
	}
	out, err := execute(ctx, client, q)
	if lifetime.Err() != nil {
		fail(http.StatusConflict, "RUNTIME_CHANGED")
	} else if err != nil {
		// LocalAPI errors may include a URL or credentials.
		fail(http.StatusBadGateway, "TAILSCALE_ERROR")
	} else if out == nil {
		fail(http.StatusConflict, "PEER_UNAVAILABLE")
	} else {
		render.JSON(w, r, out)
	}
}

func execute(ctx context.Context, client *local.Client, q request) (any, error) {
	status, err := client.Status(ctx)
	if err != nil || status.BackendState != ipn.Running.String() {
		return nil, err
	}
	if q.Action == "exit" && *q.PeerID == "" {
		return struct{}{}, selectExit(ctx, client, "")
	}
	for _, p := range status.Peer {
		if string(p.ID) != *q.PeerID || !online(p) || len(p.TailscaleIPs) == 0 {
			continue
		}
		if q.Action == "exit" {
			if !p.ExitNodeOption {
				return nil, nil
			}
			return struct{}{}, selectExit(ctx, client, p.ID)
		}
		result, err := client.Ping(ctx, p.TailscaleIPs[0], tailcfg.PingDisco)
		if err != nil || result == nil || result.Err != "" {
			return nil, err
		}
		return map[string]any{
			"latencyMs": result.LatencySeconds * 1000, "endpoint": result.Endpoint,
			"peerRelay": result.PeerRelay, "derpRegionId": result.DERPRegionID,
			"derpRegionCode": result.DERPRegionCode,
		}, nil
	}
	return nil, nil
}

func selectExit(ctx context.Context, client *local.Client, id tailcfg.StableNodeID) error {
	// LocalAPI disables auto selection when the ID or IP is explicitly set.
	// Explicitly clearing AutoExitNode too can erase the new ID when auto is unresolved.
	prefs := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true}
	prefs.ExitNodeID = id
	applied, err := client.EditPrefs(ctx, prefs)
	if err != nil {
		return err
	}
	if applied.ExitNodeID != id || applied.ExitNodeIP.IsValid() || applied.AutoExitNode.IsSet() {
		return errors.New("exit node selection was not applied")
	}
	return nil
}
