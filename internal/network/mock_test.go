package network

import (
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestMockConfigReader_AnonymousSections(t *testing.T) {
	reader := &mockConfigReader{
		data: map[string]map[string]map[string][]string{
			"network": {},
		},
		sectionTypes: map[string]map[string]string{
			"network": {},
		},
	}

	// Add three anonymous vxlan_peer sections
	for i := 0; i < 3; i++ {
		if err := reader.AddSection("network", "", "vxlan_peer"); err != nil {
			t.Fatalf("AddSection failed: %v", err)
		}
	}

	// Get the sections
	sections, err := reader.GetSections("network", "vxlan_peer")
	if err != nil {
		t.Fatalf("GetSections failed: %v", err)
	}

	// Should return 3 sections with proper @ notation
	if len(sections) != 3 {
		t.Errorf("Expected 3 sections, got %d: %v", len(sections), sections)
	}

	expectedSections := []string{"@vxlan_peer[0]", "@vxlan_peer[1]", "@vxlan_peer[2]"}
	for i, expected := range expectedSections {
		if i >= len(sections) {
			t.Errorf("Missing section %s", expected)

			continue
		}

		if sections[i] != expected {
			t.Errorf("Expected section[%d] to be %q, got %q", i, expected, sections[i])
		}
	}

	// Test SetType with @ notation
	err = reader.SetType("network", "@vxlan_peer[0]", "dst", 0, "10.0.0.1")
	if err != nil {
		t.Fatalf("SetType failed: %v", err)
	}

	// Verify the value was set on the internal key
	actualKey := reader.resolveSectionRef("network", "@vxlan_peer[0]")
	if actualKey == "" || actualKey == "@vxlan_peer[0]" {
		t.Errorf("resolveSectionRef didn't resolve the reference, got %q", actualKey)
	}

	// Verify data was set
	if val, ok := reader.data["network"][actualKey]["dst"]; !ok || len(val) == 0 || val[0] != "10.0.0.1" {
		t.Errorf("Expected dst to be set to '10.0.0.1', got %v", val)
	}
}

// fakeRouteHandle is an in-memory link and IPv4 main-table route list.
type fakeRouteHandle struct {
	mu           sync.Mutex
	links        map[string]int
	routes       []netlink.Route
	added        []netlink.Route
	replaced     []netlink.Route
	listErr      error
	addErr       error
	replaceErr   error
	addCalls     int
	replaceCalls int
}

func (f *fakeRouteHandle) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	idx, ok := f.links[name]
	if !ok {
		return nil, netlink.LinkNotFoundError{}
	}

	return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
}

func (f *fakeRouteHandle) RouteListFiltered(_ int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.listErr != nil {
		return nil, f.listErr
	}

	return append([]netlink.Route(nil), f.routes...), nil
}

func (f *fakeRouteHandle) RouteAdd(route *netlink.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.addCalls++
	if f.addErr != nil {
		return f.addErr
	}

	f.added = append(f.added, *route)

	return nil
}

func (f *fakeRouteHandle) RouteReplace(route *netlink.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.replaceCalls++
	if f.replaceErr != nil {
		return f.replaceErr
	}

	f.replaced = append(f.replaced, *route)

	return nil
}
