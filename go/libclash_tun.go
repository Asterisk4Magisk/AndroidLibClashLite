// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package libclash

import (
	"context"
	"errors"
	"io"
	"sync"

	"cfa/native/app"
	"cfa/native/tun"
	"golang.org/x/sync/semaphore"
)

// TunInterface connects Android socket protection and UID lookup to the core.
// Callbacks must finish promptly and must not call StopTun/StopTunContext.
type TunInterface interface {
	MarkSocket(fd int32)
	// OnTunFailure reports unexpected termination of the Meow TUN worker.
	OnTunFailure()
	QuerySocketUid(protocol int32, source, target string) int32
}

var tunLock sync.Mutex
var activeTun *remoteTun

type remoteTun struct {
	closer       io.Closer
	callback     TunInterface
	closed       bool
	protectLimit *semaphore.Weighted
	ownerLimit   *semaphore.Weighted
}

const callbackSlots = 4

func newRemoteTun(callback TunInterface) *remoteTun {
	return &remoteTun{
		callback:     callback,
		protectLimit: semaphore.NewWeighted(callbackSlots),
		ownerLimit:   semaphore.NewWeighted(callbackSlots),
	}
}

func (t *remoteTun) markSocket(fd int) {
	_ = t.protectLimit.Acquire(context.Background(), 1)
	defer t.protectLimit.Release(1)
	if !t.closed {
		t.callback.MarkSocket(int32(fd))
	}
}

func (t *remoteTun) querySocketUid(protocol int, source, target string) int {
	_ = t.ownerLimit.Acquire(context.Background(), 1)
	defer t.ownerLimit.Release(1)
	if t.closed {
		return -1
	}
	return int(t.callback.QuerySocketUid(int32(protocol), source, target))
}

func (t *remoteTun) close() {
	// Quiesce both callback classes before dropping the Java reference.
	_ = t.ownerLimit.Acquire(context.Background(), callbackSlots)
	_ = t.protectLimit.Acquire(context.Background(), callbackSlots)
	t.closed = true
	t.callback = nil
	t.protectLimit.Release(callbackSlots)
	t.ownerLimit.Release(callbackSlots)
	// Closing the stack must not hold the callback semaphore: shutdown can wait
	// for workers that still need to observe closed.
	if t.closer != nil {
		_ = t.closer.Close()
	}
	app.ApplyTunContext(nil, nil)
}

// StartTun borrows the VPN descriptor and uses the interface MTU.
// The caller must close its descriptor after this call, on success or failure.
// congestionController accepts cubic, reno, bbr, bbr3, or an empty string for
// the core default. It only takes effect with the mips stack.
func StartTun(fd int32, stack, gateway, portal, dns, congestionController string, mtu int32, callback TunInterface) error {
	if mtu < 1280 || mtu > 65535 {
		return errors.New("TUN MTU must be between 1280 and 65535")
	}
	if fd <= 0 || callback == nil {
		return errors.New("valid TUN fd and callback are required")
	}
	tunLock.Lock()
	defer tunLock.Unlock()
	if activeTun != nil {
		activeTun.close()
		activeTun = nil
	}
	remote := newRemoteTun(callback)
	app.ApplyTunContext(remote.markSocket, remote.querySocketUid)
	closer, err := tun.Start(int(fd), stack, gateway, portal, dns, congestionController, uint32(mtu))
	if err != nil {
		remote.close()
		return err
	}
	remote.closer = closer
	activeTun = remote
	return nil
}

// StartTunContext installs protection/UID callbacks without creating a TUN stack.
func StartTunContext(callback TunInterface) error {
	if callback == nil {
		return errors.New("TUN callback is required")
	}
	tunLock.Lock()
	defer tunLock.Unlock()
	if activeTun != nil {
		activeTun.close()
	}
	activeTun = newRemoteTun(callback)
	app.ApplyTunContext(activeTun.markSocket, activeTun.querySocketUid)
	return nil
}

func StopTunContext() {
	tunLock.Lock()
	defer tunLock.Unlock()
	if activeTun != nil && activeTun.closer == nil {
		activeTun.close()
		activeTun = nil
	}
}

// StopTun waits for in-flight callbacks before releasing their Java references.
func StopTun() {
	tunLock.Lock()
	defer tunLock.Unlock()
	if activeTun != nil {
		activeTun.close()
		activeTun = nil
	}
}
