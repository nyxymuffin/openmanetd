package mind_test

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

var errTransportClosed = errors.New("fake transport closed")

// fakeClock is a manual monotonic clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

// fakeTransport feeds queued frames to ReadFrame and records written ones.
type fakeTransport struct {
	in     chan []byte
	closed chan struct{}

	mu         sync.Mutex
	written    [][]byte
	closeCalls int
	writeErr   error
	wrote      chan struct{}
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{
		in:     make(chan []byte, 16), // tests queue a handful of frames up front
		closed: make(chan struct{}),
		wrote:  make(chan struct{}, 16), // one signal per written frame
	}
}

func (f *fakeTransport) ReadFrame(buf []byte) (int, error) {
	select {
	case b := <-f.in:
		return copy(buf, b), nil
	case <-f.closed:
		return 0, errTransportClosed
	}
}

func (f *fakeTransport) WriteFrame(frame []byte) error {
	f.mu.Lock()

	err := f.writeErr
	if err == nil {
		f.written = append(f.written, append([]byte(nil), frame...))
	}
	f.mu.Unlock()

	if err != nil {
		return err
	}

	f.wrote <- struct{}{}

	return nil
}

func (f *fakeTransport) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closeCalls++
	if f.closeCalls == 1 {
		close(f.closed)
	}

	return nil
}

func (f *fakeTransport) Written() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]byte(nil), f.written...)
}

func (f *fakeTransport) CloseCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.closeCalls
}

// fakeLinkHandle is a netlink link table.
type fakeLinkHandle struct {
	mu        sync.Mutex
	links     map[string]*netlink.Device
	byNameErr error
	setErr    error
	setCalls  int
}

func newFakeLinkHandle(name string, mac net.HardwareAddr) *fakeLinkHandle {
	return &fakeLinkHandle{links: map[string]*netlink.Device{
		name: {LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac}},
	}}
}

func (f *fakeLinkHandle) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.byNameErr != nil {
		return nil, f.byNameErr
	}

	l, ok := f.links[name]
	if !ok {
		return nil, netlink.LinkNotFoundError{}
	}

	return l, nil
}

func (f *fakeLinkHandle) LinkSetHardwareAddr(link netlink.Link, hw net.HardwareAddr) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}

	f.links[link.Attrs().Name].HardwareAddr = append(net.HardwareAddr(nil), hw...)

	return nil
}

func (f *fakeLinkHandle) SetCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.setCalls
}

func (f *fakeLinkHandle) MAC(name string) net.HardwareAddr {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.links[name].HardwareAddr
}
