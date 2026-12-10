package openmanet

import (
	"context"
	"testing"

	"github.com/openmanet/openmanetd/internal/mgmt"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

func TestStartManagement(t *testing.T) {
	tests := []struct {
		name          string
		wantCalls     []string
		alfredEnabled bool
		wantManager   bool
	}{
		{
			name:          "alfred enabled applies settings before starting alfred",
			alfredEnabled: true,
			wantCalls:     []string{"settings", "alfred"},
			wantManager:   true,
		},
		{
			name:          "alfred disabled still applies settings",
			alfredEnabled: false,
			wantCalls:     []string{"settings"},
			wantManager:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := &callLog{}
			settings := &fakeDeviceSettingsApplier{log: calls}
			alfredManager := &mgmt.ManagementConfig{}

			got := startManagement(context.Background(), tc.alfredEnabled, settings,
				func(_ context.Context) *mgmt.ManagementConfig {
					calls.add("alfred")

					return alfredManager
				}, zerolog.Nop())

			assert.Equal(t, tc.wantCalls, calls.all())

			if tc.wantManager {
				assert.Same(t, alfredManager, got)
			} else {
				assert.Nil(t, got)
			}
		})
	}
}
