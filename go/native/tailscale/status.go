// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package tailscale

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
)

// Only send display fields. Never serialize a full LocalAPI status or IPN notification.
type status struct {
	Name           string  `json:"name"`
	State          string  `json:"state"`
	NetworkName    string  `json:"networkName"`
	MagicDNSSuffix string  `json:"magicDnsSuffix"`
	ExitNodeID     string  `json:"exitNodeId"`
	Self           *peer   `json:"self"`
	Peers          []*peer `json:"peers"`
}

type peer struct {
	ID             string       `json:"id"`
	HostName       string       `json:"hostName"`
	DNSName        string       `json:"dnsName"`
	OS             string       `json:"os"`
	IPs            []netip.Addr `json:"ips"`
	Online         bool         `json:"online"`
	ExitNodeOption bool         `json:"exitNodeOption"`
	LastSeen       int64        `json:"lastSeen"`
	KeyExpiry      int64        `json:"keyExpiry"`
}

func online(p *ipnstate.PeerStatus) bool {
	return p.Online && !p.Expired && (p.KeyExpiry == nil || p.KeyExpiry.IsZero() || p.KeyExpiry.After(time.Now()))
}

func describe(p *ipnstate.PeerStatus) *peer {
	if p == nil {
		return nil
	}
	item := &peer{
		ID: string(p.ID), HostName: p.HostName, DNSName: strings.TrimSuffix(p.DNSName, "."),
		OS: p.OS, IPs: p.TailscaleIPs, Online: online(p), ExitNodeOption: p.ExitNodeOption,
	}
	if item.IPs == nil {
		item.IPs = []netip.Addr{}
	}
	if !p.LastSeen.IsZero() {
		item.LastSeen = p.LastSeen.Unix()
	}
	if p.KeyExpiry != nil && !p.KeyExpiry.IsZero() {
		item.KeyExpiry = p.KeyExpiry.Unix()
	}
	return item
}

// An absent or unresolved exit still affects routing. Keep it selectable for removal.
func preferredExit(prefs ipn.PrefsView) string {
	if !prefs.ExitNodeID().IsZero() {
		return string(prefs.ExitNodeID())
	}
	if prefs.ExitNodeIP().IsValid() || prefs.AutoExitNode().IsSet() {
		return "unresolved"
	}
	return ""
}

func snapshot(name string, st *ipnstate.Status, exitID string) status {
	out := status{Name: name, ExitNodeID: exitID, Peers: []*peer{}}
	out.State, out.Self = st.BackendState, describe(st.Self)
	if n := st.CurrentTailnet; n != nil {
		out.NetworkName, out.MagicDNSSuffix = n.Name, n.MagicDNSSuffix
	}
	if exit := st.ExitNodeStatus; exit != nil && !exit.ID.IsZero() {
		out.ExitNodeID = string(exit.ID)
	}
	for _, key := range st.Peers() {
		out.Peers = append(out.Peers, describe(st.Peer[key]))
	}
	return out
}

func observe(ctx context.Context, w http.ResponseWriter, node *outbound.Tailscale) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	controller := http.NewResponseController(w)
	encoder := json.NewEncoder(w)
	send := func(s status) bool {
		return ctx.Err() == nil && encoder.Encode(s) == nil && controller.Flush() == nil
	}
	unavailable := status{Name: node.Name(), State: "Unavailable", Peers: []*peer{}}
	select {
	case <-node.ControlReady():
	default:
		if !send(status{Name: node.Name(), State: ipn.Stopped.String(), Peers: []*peer{}}) {
			return
		}
	}
	client, err := node.ControlClient(ctx)
	if err != nil {
		// Mihomo initializes each outbound once. Wait for reload or disconnect.
		if send(unavailable) {
			<-ctx.Done()
		}
		return
	}
	bus, err := client.WatchIPNBus(ctx, ipn.NotifyInitialPrefs|ipn.NotifyInitialStatus|ipn.NotifyPeerChanges|ipn.NotifyNoNetMap)
	if err != nil {
		send(unavailable)
		return
	}
	defer bus.Close()
	var exitID string
	for {
		event, err := bus.Next()
		if err != nil {
			send(unavailable)
			return
		}
		if event.Prefs != nil && event.Prefs.Valid() {
			exitID = preferredExit(*event.Prefs)
		}
		st := event.InitialStatus
		if st == nil {
			if event.State == nil && event.Prefs == nil && event.SelfChange == nil &&
				len(event.PeersChanged)+len(event.PeersRemoved)+len(event.PeerChangedPatch) == 0 {
				continue
			}
			st, err = client.Status(ctx)
			if err != nil {
				send(unavailable)
				return
			}
		}
		if !send(snapshot(node.Name(), st, exitID)) {
			return
		}
	}
}
