package timesync_test

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"sync"

	"github.com/digineo/go-uci/v2"

	"github.com/openmanet/openmanetd/internal/timesync"
)

// fakeConfigReader is an in-memory network.ConfigReader.
type fakeConfigReader struct {
	mu          sync.Mutex
	values      map[string][]string // "config.section.option"
	sections    map[string][]string // "config.type" -> section names
	commits     int
	reloads     int
	commitErr   error
	sectionsErr error
}

func newFakeConfigReader() *fakeConfigReader {
	return &fakeConfigReader{values: map[string][]string{}, sections: map[string][]string{}}
}

func (f *fakeConfigReader) addSection(config, typ, section string, opts map[string][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.sections[config+"."+typ] = append(f.sections[config+"."+typ], section)
	for k, v := range opts {
		f.values[config+"."+section+"."+k] = v
	}
}

func (f *fakeConfigReader) Get(config, section, option string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.values[config+"."+section+"."+option]

	return slices.Clone(v), ok
}

func (f *fakeConfigReader) GetSections(config, secType string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.sectionsErr != nil {
		return nil, f.sectionsErr
	}

	return slices.Clone(f.sections[config+"."+secType]), nil
}

func (f *fakeConfigReader) SetType(config, section, option string, _ uci.OptionType, values ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.values[config+"."+section+"."+option] = values

	return nil
}

func (f *fakeConfigReader) Del(config, section, option string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.values, config+"."+section+"."+option)

	return nil
}

func (f *fakeConfigReader) AddSection(config, section, typ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.sections[config+"."+typ] = append(f.sections[config+"."+typ], section)

	return nil
}

func (f *fakeConfigReader) DelSection(_, _ string) error { return errors.New("not supported") }

func (f *fakeConfigReader) Commit() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.commits++

	return f.commitErr
}

func (f *fakeConfigReader) ReloadConfig() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reloads++

	return nil
}

func (f *fakeConfigReader) commitCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.commits
}

// fakeFileStore records writes in memory and reports changes like DiskFiles.
type fakeFileStore struct {
	mu       sync.Mutex
	files    map[string]fakeFile
	writes   int
	writeErr error
}

type fakeFile struct {
	data []byte
	perm fs.FileMode
	gid  int
}

func newFakeFileStore() *fakeFileStore { return &fakeFileStore{files: map[string]fakeFile{}} }

func (f *fakeFileStore) WriteIfChanged(path string, data []byte, perm fs.FileMode, gid int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.writeErr != nil {
		return false, f.writeErr
	}

	if cur, ok := f.files[path]; ok && string(cur.data) == string(data) && cur.perm == perm && cur.gid == gid {
		return false, nil
	}

	f.files[path] = fakeFile{data: slices.Clone(data), perm: perm, gid: gid}
	f.writes++

	return true, nil
}

func (f *fakeFileStore) Remove(path string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.files[path]
	delete(f.files, path)

	return ok, nil
}

func (f *fakeFileStore) file(path string) (fakeFile, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	v, ok := f.files[path]

	return v, ok
}

// fakeNode bundles the manager's injected side effects.
type fakeNode struct {
	mu            sync.Mutex
	facts         timesync.Facts
	factsErr      error
	restarts      int
	restartErr    error
	ensureChanged bool
	ensureErr     error
}

func (n *fakeNode) setFacts(f timesync.Facts) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.facts = f
}

func (n *fakeNode) readFacts(_ context.Context) (timesync.Facts, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.facts, n.factsErr
}

func (n *fakeNode) ensure() (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	changed := n.ensureChanged
	n.ensureChanged = false

	return changed, n.ensureErr
}

func (n *fakeNode) restart(_ context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.restarts++

	return n.restartErr
}

func (n *fakeNode) restartCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.restarts
}
