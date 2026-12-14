package macsecgroup_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/digineo/go-uci/v2"
	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
)

// fakeSystem records side effects and serves canned supplicant status.
type fakeSystem struct {
	mu        sync.Mutex
	links     map[string]macsecgroup.Cipher
	configs   map[string][]byte
	iface     string
	status    map[string]string
	macsec    map[string]string
	mtus      map[string]int
	statusErr error
	setMTUErr error
	createErr error
	calls     []string
}

func newFakeSystem() *fakeSystem {
	return &fakeSystem{
		links:   map[string]macsecgroup.Cipher{},
		configs: map[string][]byte{},
		status:  map[string]string{},
		macsec:  map[string]string{},
		mtus:    map[string]int{"bat0": 1500},
	}
}

func (f *fakeSystem) CreateVLAN(_ context.Context, parent, name string, vid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, fmt.Sprintf("vlan %s on %s id %d", name, parent, vid))

	if _, ok := f.links[name]; !ok {
		f.links[name] = -1 // not a MACsec link; no cipher
		f.mtus[name] = f.mtus[parent]
	}

	return nil
}

func (f *fakeSystem) CreateLink(_ context.Context, parent, name string, port int, c macsecgroup.Cipher) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, fmt.Sprintf("create %s on %s port %d", name, parent, port))

	if f.createErr != nil {
		return f.createErr
	}

	if _, ok := f.links[name]; !ok {
		f.links[name] = c
		f.mtus[name] = f.mtus[parent] - 32
	}

	return nil
}

func (f *fakeSystem) DeleteLink(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, "delete "+name)
	delete(f.links, name)

	return nil
}

func (f *fakeSystem) WriteSupplicantConfig(name, iface string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, "write conf "+name)
	f.configs[name] = data
	f.iface = iface

	return nil
}

func (f *fakeSystem) RemoveSupplicantConfig(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, "remove conf "+name)
	delete(f.configs, name)

	return nil
}

func (f *fakeSystem) SupplicantStatus(_ context.Context, name, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.statusErr != nil {
		return "", f.statusErr
	}

	out, ok := f.status[name]
	if !ok {
		return "", errors.New("no supplicant")
	}

	return out, nil
}

func (f *fakeSystem) hasLink(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.links[name]

	return ok
}

func (f *fakeSystem) config(name string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.configs[name]
}

// addLink pretends a net device exists, as a leftover from earlier runs.
func (f *fakeSystem) addLink(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.links[name] = -1
}

// callsWith returns the logged calls that start with prefix.
func (f *fakeSystem) callsWith(prefix string) []string {
	var out []string

	for _, c := range f.callLog() {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}

	return out
}

func (f *fakeSystem) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.calls)
}

// fakeReloader counts reloads per service.
type fakeReloader struct {
	mu      sync.Mutex
	reloads []string
	err     error
}

func (f *fakeReloader) Reload(_ context.Context, service string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reloads = append(f.reloads, service)

	return f.err
}

func (f *fakeReloader) Restart(_ context.Context, service string) error {
	return f.Reload(context.Background(), service)
}

func (f *fakeReloader) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.reloads)
}

// fakeUCI is an in-memory network.ConfigReader.
type fakeUCI struct {
	mu       sync.Mutex
	order    map[string][]string          // config -> sections in order
	types    map[string]map[string]string // config -> section -> type
	opts     map[string]map[string]map[string][]string
	commits  int
	addError error
}

func newFakeUCI() *fakeUCI {
	return &fakeUCI{
		order: map[string][]string{},
		types: map[string]map[string]string{},
		opts:  map[string]map[string]map[string][]string{},
	}
}

func (f *fakeUCI) Get(config, section, option string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.opts[config][section][option]

	return slices.Clone(v), ok
}

func (f *fakeUCI) GetSections(config, secType string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string

	for _, s := range f.order[config] {
		if f.types[config][s] == secType {
			out = append(out, s)
		}
	}

	return out, nil
}

func (f *fakeUCI) SetType(config, section, option string, typ uci.OptionType, values ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.types[config][section]; !ok {
		return fmt.Errorf("no section %s.%s", config, section)
	}

	if typ == uci.TypeList {
		f.opts[config][section][option] = append(f.opts[config][section][option], values...)
	} else {
		f.opts[config][section][option] = slices.Clone(values)
	}

	return nil
}

func (f *fakeUCI) Del(config, section, option string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.opts[config][section], option)

	return nil
}

func (f *fakeUCI) AddSection(config, section, typ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.addError != nil {
		return f.addError
	}

	if f.types[config] == nil {
		f.types[config] = map[string]string{}
		f.opts[config] = map[string]map[string][]string{}
	}

	if _, ok := f.types[config][section]; ok {
		return fmt.Errorf("section %s.%s exists", config, section)
	}

	f.types[config][section] = typ
	f.opts[config][section] = map[string][]string{}
	f.order[config] = append(f.order[config], section)

	return nil
}

func (f *fakeUCI) DelSection(config, section string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.types[config], section)
	delete(f.opts[config], section)
	f.order[config] = slices.DeleteFunc(f.order[config], func(s string) bool { return s == section })

	return nil
}

func (f *fakeUCI) Commit() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.commits++

	return nil
}

func (f *fakeUCI) ReloadConfig() error { return nil }

func (f *fakeUCI) has(config, section string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.types[config][section]

	return ok
}

// addMeshBridge writes the br-ahwlan device section the setup wizard
// creates: ethernet ports, then bat0.
func (f *fakeUCI) addMeshBridge() {
	_ = f.AddSection("network", "ahwlan_dev", "device") // a fresh fake has no such section
	_ = f.SetType("network", "ahwlan_dev", "type", uci.TypeOption, "bridge")
	_ = f.SetType("network", "ahwlan_dev", "name", uci.TypeOption, "br-ahwlan")
	_ = f.SetType("network", "ahwlan_dev", "ports", uci.TypeList, "eth0", "eth1", "bat0")
}

// meshPorts returns br-ahwlan's ports.
func (f *fakeUCI) meshPorts() []string {
	ports, _ := f.Get("network", "ahwlan_dev", "ports")

	return ports
}

func (f *fakeUCI) sectionCount(config, secType string) int {
	s, _ := f.GetSections(config, secType)

	return len(s)
}

func (f *fakeSystem) LinkExists(name string) bool {
	return f.hasLink(name)
}

func (f *fakeSystem) LinkMTU(name string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	mtu, ok := f.mtus[name]
	if !ok {
		return 0, errors.New("no such link")
	}

	return mtu, nil
}

func (f *fakeSystem) SetMTU(_ context.Context, name string, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, fmt.Sprintf("mtu %s %d", name, mtu))

	if f.setMTUErr != nil {
		return f.setMTUErr
	}

	f.mtus[name] = mtu

	return nil
}

func (f *fakeSystem) mtu(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.mtus[name]
}

func (f *fakeSystem) MACsecShow(_ context.Context, link string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	out, ok := f.macsec[link]
	if !ok {
		return "", errors.New("no such link")
	}

	return out, nil
}

func (f *fakeSystem) setMACsec(link, out string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.macsec[link] = out
}

func (f *fakeSystem) setStatus(out string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.status[macsecgroup.NetworkName] = out
}

// fakeESP stands in for espgroup.Daemon.
type fakeESP struct {
	mu       sync.Mutex
	cfg      espgroup.Config
	stats    espgroup.Stats
	startErr error
	rekeyErr error
	starts   int
	stops    int
	rekeys   int
}

func (f *fakeESP) Rekey(cfg espgroup.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.rekeyErr != nil {
		return f.rekeyErr
	}

	f.rekeys++

	f.cfg.CAK = append([]byte(nil), cfg.CAK...)

	return nil
}

func (f *fakeESP) rekeyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.rekeys
}

func (f *fakeESP) Start(_ context.Context, cfg espgroup.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.starts++
	if f.startErr != nil {
		return f.startErr
	}

	f.cfg = cfg
	f.cfg.CAK = append([]byte(nil), cfg.CAK...)
	f.stats.Running = true

	return nil
}

func (f *fakeESP) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.stops++
	f.stats = espgroup.Stats{}

	return nil
}

func (f *fakeESP) Stats() espgroup.Stats {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.stats
}

func (f *fakeESP) setStats(s espgroup.Stats) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.stats = s
}

func (f *fakeESP) config() espgroup.Config {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.cfg
}

func (f *fakeESP) counts() (starts, stops int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.starts, f.stops
}
