package mgmt

import (
	"context"
	"sync"
	"testing"

	"github.com/openmanet/openmanetd/internal/network"
)

// fakeMTUSetter stands in for network.GetInterfaceByName and
// network.SetMTU in the batman MTU pass.
type fakeMTUSetter struct {
	ifaces map[string]network.NetworkInterface
	setErr error

	mu    sync.Mutex // protects the fields below
	calls []string
	mtus  []int
}

func (f *fakeMTUSetter) getIface(name string) network.NetworkInterface {
	return f.ifaces[name]
}

func (f *fakeMTUSetter) setMTU(name string, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, name)
	f.mtus = append(f.mtus, mtu)

	return f.setErr
}

func (f *fakeMTUSetter) recorded() ([]string, []int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.calls...), append([]int(nil), f.mtus...)
}

type fakeWirelessStatusProvider struct {
	mu sync.RWMutex // protects the fields below

	Status map[string]*network.WirelessRadioStatus
	Err    error
}

type sectionErrorReader struct {
	network.ConfigReader

	sectionType string
	err         error
}

func (r *sectionErrorReader) GetSections(config, sectionType string) ([]string, error) {
	if sectionType == r.sectionType {
		return nil, r.err
	}

	return r.ConfigReader.GetSections(config, sectionType)
}

func (f *fakeWirelessStatusProvider) GetWirelessStatus(_ context.Context) (map[string]*network.WirelessRadioStatus, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	return f.Status, f.Err
}

func wirelessStatusForRadio(t *testing.T, radio, ifname string) *fakeWirelessStatusProvider {
	t.Helper()

	return &fakeWirelessStatusProvider{Status: map[string]*network.WirelessRadioStatus{
		radio: {Interfaces: []network.WirelessRadioInterface{{Ifname: ifname}}},
	}}
}
