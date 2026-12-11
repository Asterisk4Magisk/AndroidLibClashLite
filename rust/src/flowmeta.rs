// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

//! Authenticated PROXY v2 input for the application's local traffic bridges.
use anyhow::{bail, Result};
use meow_common::{ConnType, Metadata, Network};
use meow_listener::UdpAssociation;
use meow_tunnel::Tunnel;
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

mod codec;

use codec::{encode_into, parse, Header};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
};

pub(crate) const MAX_HEADER: usize = 92;

pub fn tokens(bytes: &[u8]) -> Result<HashMap<String, String>> {
    let value = crate::profile::decode(bytes)?;
    let mut result = HashMap::new();
    if let Some(entries) = value.get("listeners").and_then(|v| v.as_sequence()) {
        for entry in entries {
            if entry.get("name").and_then(|v| v.as_str()) != Some("asterisk-bridge") {
                continue;
            }
            let token = entry
                .get("users")
                .and_then(|v| v.as_sequence())
                .and_then(|users| {
                    users.iter().find(|u| {
                        u.get("username").and_then(|v| v.as_str()) == Some("__asterisk_flow_v1")
                    })
                })
                .and_then(|u| u.get("password"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("bridge credential missing"))?;
            if token.len() != 32 {
                bail!("invalid bridge credential")
            }
            result.insert("asterisk-bridge".into(), token.into());
        }
    }
    Ok(result)
}

pub async fn start(tunnel: Tunnel, address: SocketAddr, token: String) -> Result<()> {
    let tcp = TcpListener::bind(address).await?;
    let udp = Arc::new(UdpSocket::bind(address).await?);
    let tcp_tunnel = tunnel.clone();
    let tcp_token = token.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let tunnel = tcp_tunnel.clone();
            let token = tcp_token.clone();
            tokio::spawn(async move {
                let read = async {
                    let mut b = [0u8; MAX_HEADER];
                    stream.read_exact(&mut b[..16]).await?;
                    let n = u16::from_be_bytes([b[14], b[15]]) as usize;
                    if n != 52 && n != 76 {
                        bail!("invalid flow length")
                    }
                    stream.read_exact(&mut b[16..16 + n]).await?;
                    parse(&b[..16 + n], &token, false)
                };
                let Ok(Ok((h, _))) = tokio::time::timeout(Duration::from_secs(10), read).await
                else {
                    return;
                };
                let mut metadata = Metadata {
                    network: Network::Tcp,
                    conn_type: ConnType::Socks5,
                    in_name: "asterisk-bridge".into(),
                    in_port: address.port(),
                    src_ip: Some(h.source.ip()),
                    src_port: h.source.port(),
                    dst_ip: Some(h.destination.ip()),
                    dst_port: h.destination.port(),
                    ..Default::default()
                };
                apply_identity(&tunnel, &mut metadata, h).await;
                meow_tunnel::tcp::handle_tcp(tunnel.inner(), Box::new(stream), metadata).await;
            });
        }
    });
    let token = Arc::<str>::from(token);
    tokio::spawn(async move {
        let mut sessions = HashMap::new();
        let mut packet = vec![0; 65535];
        let mut inbound = Metadata {
            in_name: "asterisk-bridge".into(),
            in_port: address.port(),
            ..Default::default()
        };
        let mut sweep = tokio::time::interval(Duration::from_secs(30));
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                received = udp.recv_from(&mut packet) => {
                    let Ok((size, peer)) = received else { break };
                    let Ok((header, offset)) = parse(&packet[..size], &token, true) else { continue };
                    inbound.src_ip = Some(header.source.ip());
                    inbound.src_port = header.source.port();
                    let association = sessions.entry((peer, header.source, header.uid))
                        .or_insert_with(UdpAssociation::default);
                    let _ = association.send(tunnel.inner(), &udp, peer, &inbound, header.destination,
                        &packet[offset..size], move |inner, mut metadata| async move {
                            apply_identity(&Tunnel::from_inner(inner), &mut metadata, header).await;
                            metadata
                        }, || {
                            let token = Arc::clone(&token);
                            move |out, from, _domain, payload_len| {
                                let source = meow_common::canonical_socket_addr(*from);
                                let reply = Header { source, destination: header.source, ..header };
                                let mut prefix = [0; MAX_HEADER];
                                if source.port() == 0 { return false; }
                                let Ok(n) = encode_into(reply, &token, &mut prefix) else { return false };
                                let max_wire = if peer.ip().to_canonical().is_ipv4() { 65507 } else { 65527 };
                                if n + payload_len > max_wire { return false; }
                                out.extend_from_slice(&prefix[MAX_HEADER - n..]);
                                true
                            }
                        });
                }
                _ = sweep.tick() => sessions.retain(|_, flows| flows.retain_active()),
            }
        }
    });
    Ok(())
}

async fn apply_identity(tunnel: &Tunnel, metadata: &mut Metadata, header: Header) {
    metadata.uid = header.uid;
    let protocol = if header.udp {
        crate::platform::IPPROTO_UDP
    } else {
        crate::platform::IPPROTO_TCP
    };
    let owner = crate::platform::lookup_bridge(
        tunnel,
        protocol,
        header.source,
        header.destination,
        header.uid,
    )
    .await;
    crate::tun2socks::apply_owner(metadata, owner);
}
