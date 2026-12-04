// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package flowmeta

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/pool"
)

type udpContextKey struct{}

type udpContext struct {
	pool        *UDPPool
	key         udpKey
	destination netip.AddrPort
}

type udpKey struct {
	source, relay netip.AddrPort
	uid           uint32
	outbound      any
	ipv6          bool
}

// UDPPool belongs to the authenticated loopback listener.
type UDPPool struct {
	id      uint64
	mu      sync.Mutex
	sockets map[udpKey]*udpSocket
}

var nextUDPPoolID atomic.Uint64

func NewUDPPool() *UDPPool { return &UDPPool{id: nextUDPPoolID.Add(1)} }

func (p *UDPPool) ID() uint64 { return p.id }

func ContextWithUDP(ctx context.Context, pool *UDPPool, header Header, relay netip.AddrPort) context.Context {
	return context.WithValue(ctx, udpContextKey{}, udpContext{
		pool: pool, key: udpKey{source: header.Source, relay: relay, uid: header.UID},
		destination: normalizedPeer(header.Destination),
	})
}

func HasUDPContext(ctx context.Context) bool {
	return ctx.Value(udpContextKey{}) != nil
}

func ListenUDP(ctx context.Context, outbound any, peer netip.AddrPort, listen func() (net.PacketConn, error)) (net.PacketConn, error) {
	state, ok := ctx.Value(udpContextKey{}).(udpContext)
	if !ok || !peer.IsValid() || normalizedPeer(peer) != state.destination {
		return listen()
	}
	peer = normalizedPeer(peer)
	key := state.key
	key.outbound, key.ipv6 = outbound, peer.Addr().Is6()
	pool := state.pool
	for {
		pool.mu.Lock()
		shared := pool.sockets[key]
		if shared == nil {
			shared = &udpSocket{pool: pool, key: key, opening: make(chan struct{})}
			if pool.sockets == nil {
				pool.sockets = make(map[udpKey]*udpSocket)
			}
			pool.sockets[key] = shared
			pool.mu.Unlock()

			conn, err := listen()
			pool.mu.Lock()
			close(shared.opening)
			shared.opening = nil
			if err != nil {
				delete(pool.sockets, key)
				pool.mu.Unlock()
				return nil, err
			}
			shared.conn = conn
			shared.leases = make(map[netip.AddrPort]*udpLease)
			shared.writeSlot = make(chan struct{}, 1)
			go shared.read()
		} else if opening := shared.opening; opening != nil {
			pool.mu.Unlock()
			select {
			case <-opening:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if shared.leases[peer] != nil {
			pool.mu.Unlock()
			return listen()
		}
		lease := &udpLease{
			socket: shared, peer: peer, packets: make(chan datagram, 64), done: make(chan struct{}),
			readDeadline: newUDPDeadline(), writeDeadline: newUDPDeadline(),
		}
		shared.leases[peer] = lease
		pool.mu.Unlock()
		return lease, nil
	}
}

type udpSocket struct {
	conn      net.PacketConn
	pool      *UDPPool
	key       udpKey
	leases    map[netip.AddrPort]*udpLease
	opening   chan struct{}
	writeSlot chan struct{}
}

type datagram struct {
	payload []byte
	source  net.Addr
	put     func()
}

func normalizedPeer(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// MaxUDPDatagramSize covers an entire ordinary UDP datagram, including any bridge header.
const MaxUDPDatagramSize = 65535

// ReadUDP retains a full-sized receive buffer only when the payload needs its size class.
func ReadUDP(conn net.PacketConn, scratch *[]byte) ([]byte, func(), net.Addr, error) {
	if *scratch == nil {
		*scratch = pool.Get(MaxUDPDatagramSize)
	}
	n, source, err := conn.ReadFrom(*scratch)
	if err != nil || n == 0 {
		return nil, nil, source, err
	}
	payload := (*scratch)[:n]
	if n > cap(payload)/2 {
		*scratch = nil
	} else {
		payload = pool.Get(n)
		copy(payload, (*scratch)[:n])
	}
	return payload, func() { _ = pool.Put(payload) }, source, nil
}

func (s *udpSocket) read() {
	var scratch []byte
	defer func() { _ = pool.Put(scratch) }()
	for {
		payload, put, source, err := ReadUDP(s.conn, &scratch)
		s.pool.mu.Lock()
		if err != nil {
			for _, lease := range s.leases {
				lease.closeLocked()
			}
			clear(s.leases)
			if s.pool.sockets[s.key] == s {
				delete(s.pool.sockets, s.key)
			}
			s.pool.mu.Unlock()
			if put != nil {
				put()
			}
			_ = s.conn.Close()
			return
		}
		if address, ok := source.(*net.UDPAddr); ok {
			peer := normalizedPeer(address.AddrPort())
			if peer.IsValid() && peer.Addr().Is6() == s.key.ipv6 {
				if lease := s.leases[peer]; lease != nil {
					if lease.offer(datagram{payload, source, put}) {
						put = nil
					}
				} else {
					for _, lease := range s.leases {
						if lease.offer(datagram{payload, source, put}) {
							put = nil
							break
						}
					}
				}
			}
		}
		s.pool.mu.Unlock()
		if put != nil {
			put()
		}
	}
}

type udpLease struct {
	socket                      *udpSocket
	peer                        netip.AddrPort
	packets                     chan datagram
	done                        chan struct{}
	readDeadline, writeDeadline udpDeadline
	// Guarded by writeDeadline.mu. Only the writer holding the socket's
	// writeSlot can install a deadline on the underlying connection.
	writing bool
	writeBy time.Time
}

// offer runs under the socket pool lock, which also serializes closing the queue.
func (l *udpLease) offer(packet datagram) bool {
	select {
	case l.packets <- packet:
		return true
	default:
		return false
	}
}

func (l *udpLease) ReadFrom(b []byte) (int, net.Addr, error) {
	data, put, addr, err := l.WaitReadFrom()
	if put != nil {
		defer put()
	}
	return copy(b, data), addr, err
}

func (l *udpLease) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	deadline := l.readDeadline.wait()
	select {
	case <-l.done:
		return nil, nil, nil, net.ErrClosed
	default:
	}
	select {
	case <-deadline:
		return nil, nil, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-l.done:
		return nil, nil, nil, net.ErrClosed
	case <-deadline:
		return nil, nil, nil, os.ErrDeadlineExceeded
	case p, ok := <-l.packets:
		if !ok {
			return nil, nil, nil, net.ErrClosed
		}
		return p.payload, p.put, p.source, nil
	}
}

func (l *udpLease) BridgeUDPLease() {}

func (l *udpLease) closeLocked() {
	close(l.done)
	l.readDeadline.close()
	l.writeDeadline.mu.Lock()
	l.writeDeadline.closed = true
	l.writeDeadline.stopLocked()
	if l.writing {
		l.writeBy = time.Now()
		_ = l.socket.conn.SetWriteDeadline(l.writeBy)
	}
	l.writeDeadline.mu.Unlock()
	close(l.packets)
	for p := range l.packets {
		if p.put != nil {
			p.put()
		}
	}
}

func (l *udpLease) WriteTo(b []byte, peer net.Addr) (int, error) {
	s := l.socket
	select {
	case s.writeSlot <- struct{}{}:
	default:
		select {
		case s.writeSlot <- struct{}{}:
		case <-l.done:
			return 0, net.ErrClosed
		case <-l.writeDeadline.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	defer func() { <-s.writeSlot }()

	d := &l.writeDeadline
	d.mu.Lock()
	select {
	case <-l.done:
		d.mu.Unlock()
		return 0, net.ErrClosed
	default:
	}
	if !l.writeBy.IsZero() {
		if time.Until(l.writeBy) <= 0 {
			d.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if err := s.conn.SetWriteDeadline(l.writeBy); err != nil {
			d.mu.Unlock()
			return 0, err
		}
	}
	l.writing = true
	d.mu.Unlock()
	n, err := s.conn.WriteTo(b, peer)
	d.mu.Lock()
	l.writing = false
	if !l.writeBy.IsZero() {
		_ = s.conn.SetWriteDeadline(time.Time{})
	}
	if d.closed && err != nil {
		err = net.ErrClosed
	}
	d.mu.Unlock()
	return n, err
}

func (l *udpLease) Close() error {
	s := l.socket
	s.pool.mu.Lock()
	if s.leases[l.peer] != l {
		s.pool.mu.Unlock()
		return nil
	}
	delete(s.leases, l.peer)
	l.closeLocked()
	if len(s.leases) == 0 {
		delete(s.pool.sockets, s.key)
		s.pool.mu.Unlock()
		return s.conn.Close()
	}
	s.pool.mu.Unlock()
	return nil
}

func (l *udpLease) LocalAddr() net.Addr { return l.socket.conn.LocalAddr() }
func (l *udpLease) SetDeadline(t time.Time) error {
	if err := l.readDeadline.set(t); err != nil {
		return err
	}
	return l.SetWriteDeadline(t)
}
func (l *udpLease) SetReadDeadline(t time.Time) error {
	return l.readDeadline.set(t)
}
func (l *udpLease) SetWriteDeadline(t time.Time) error {
	d := &l.writeDeadline
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.setLocked(t); err != nil {
		return err
	}
	l.writeBy = t
	if l.writing {
		return l.socket.conn.SetWriteDeadline(t)
	}
	return nil
}

type udpDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	expiry chan struct{}
	closed bool
}

func newUDPDeadline() udpDeadline {
	return udpDeadline{expiry: make(chan struct{})}
}

func (d *udpDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.expiry
}

func (d *udpDeadline) stopLocked() *time.Timer {
	timer := d.timer
	if timer != nil && !timer.Stop() {
		// The callback reads expiry without locking. Wait until it has closed
		// the channel before replacing the channel or reusing the timer.
		<-d.expiry
	}
	d.timer = nil
	return timer
}

func (d *udpDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.setLocked(t)
}

func (d *udpDeadline) setLocked(t time.Time) error {
	if d.closed {
		return net.ErrClosed
	}
	timer := d.stopLocked()
	var expired bool
	select {
	case <-d.expiry:
		expired = true
	default:
	}
	if t.IsZero() {
		if expired {
			d.expiry = make(chan struct{})
		}
		return nil
	}
	duration := time.Until(t)
	if duration <= 0 {
		if !expired {
			close(d.expiry)
		}
		return nil
	}
	if expired {
		d.expiry = make(chan struct{})
	}
	if timer == nil {
		timer = time.AfterFunc(duration, func() { close(d.expiry) })
	} else {
		timer.Reset(duration)
	}
	d.timer = timer
	return nil
}

func (d *udpDeadline) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.stopLocked()
}
