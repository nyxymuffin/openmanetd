package openmanet

import (
	"context"
	"sync"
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
