package openmanet

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	batmanadv "github.com/openmanet/openmanetd/internal/batman-adv"
	"github.com/openmanet/openmanetd/internal/meshgroup"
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

// fakeMindBatman serves canned batctl tables.
type fakeMindBatman struct {
	origs     []batmanadv.Originator
	neighbors *batmanadv.Neighbors
	meshCfg   *batmanadv.MeshConfig
	neighErr  error
	origErr   error
}

func (f *fakeMindBatman) GetOriginators() ([]batmanadv.Originator, error) { return f.origs, f.origErr }

func (f *fakeMindBatman) GetMeshNeighbors() (*batmanadv.Neighbors, error) {
	return f.neighbors, f.neighErr
}

func (f *fakeMindBatman) GetMeshConfig(string) (*batmanadv.MeshConfig, error) {
	if f.meshCfg == nil {
		return nil, errors.New("no mesh config")
	}

	return f.meshCfg, nil
}

// fakeGroupLoader returns a fixed group record or error, and a fixed
// previous record: ErrNotFound when prev has no name, prevErr when set.
type fakeGroupLoader struct {
	retiredAt time.Time
	err       error
	prevErr   error
	rec       meshgroup.Record
	prev      meshgroup.Record
}

func (f fakeGroupLoader) Load() (meshgroup.Record, error) { return f.rec, f.err }

func (f fakeGroupLoader) LoadPrevious(time.Time, time.Duration) (meshgroup.Record, time.Time, error) {
	switch {
	case f.prevErr != nil:
		return meshgroup.Record{}, time.Time{}, f.prevErr
	case f.prev.Name == "":
		return meshgroup.Record{}, time.Time{}, meshgroup.ErrNotFound
	default:
		return f.prev, f.retiredAt, nil
	}
}
