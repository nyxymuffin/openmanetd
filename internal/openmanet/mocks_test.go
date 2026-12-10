package openmanet

import (
	"context"
	"net"
	"sync"

	"github.com/vishvananda/netlink"
)

// callLog records the order calls arrive in across several fakes.
type callLog struct {
	mu    sync.Mutex // protects calls
	calls []string
}

func (l *callLog) add(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.calls = append(l.calls, name)
}

func (l *callLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]string(nil), l.calls...)
}

// fakeDeviceSettingsApplier records Apply calls in a shared callLog.
type fakeDeviceSettingsApplier struct {
	log *callLog
}

func (f *fakeDeviceSettingsApplier) Apply(_ context.Context) {
	f.log.add("settings")
}

// fakeLinkHandle is a mind.LinkHandle over one link.
type fakeLinkHandle struct {
	mu      sync.Mutex // protects the fields below
	link    netlink.Link
	sets    int
	findErr error
}

func (f *fakeLinkHandle) LinkByName(string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.findErr != nil {
		return nil, f.findErr
	}

	return f.link, nil
}

func (f *fakeLinkHandle) LinkSetHardwareAddr(link netlink.Link, hwaddr net.HardwareAddr) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.sets++
	link.Attrs().HardwareAddr = hwaddr

	return nil
}

func (f *fakeLinkHandle) Sets() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.sets
}
