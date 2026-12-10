package config

import (
	"os"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeCallsign(t *testing.T) {
	tests := []struct {
		name, raw, want string
	}{
		{"empty", "", ""},
		{"plain", "ALPHA1", "ALPHA1"},
		{"trimmed", "  ALPHA 1  ", "ALPHA 1"},
		{"twelve", "ABCDEFGHIJKL", "ABCDEFGHIJKL"},
		{"thirteen", "ABCDEFGHIJKLM", ""},
		{"newline", "AL\nPHA", ""},
		{"non_ascii", "ÄLPHA", ""},
		{"del", "AL\x7fPHA", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, NormalizeCallsign(tt.raw))
		})
	}
}

func TestPersistCommsSettings_RoundTrip(t *testing.T) {
	c := newAudioTestConfig(t, "# keep me\ncomms:\n  enable: true\n  callsign: [old, list]\n")
	assert.Empty(t, c.GetCommsCallsign(), "a non-scalar value is no callsign")

	require.NoError(t, c.PersistCommsSettings(true, "web", "ALPHA1"))
	assert.Equal(t, "ALPHA1", c.GetCommsCallsign())
	assert.Equal(t, "web", c.GetCommsControlSource())

	data, err := os.ReadFile(c.GetConfigFilePath())
	require.NoError(t, err)
	assert.Contains(t, string(data), "# keep me")
	assert.Contains(t, string(data), "callsign: ALPHA1")
	assert.NotContains(t, string(data), "old")

	// Empty keeps it; a bad one is refused and changes nothing.
	require.NoError(t, c.PersistCommsSettings(false, "web", ""))
	assert.Equal(t, "ALPHA1", c.GetCommsCallsign())
	require.Error(t, c.PersistCommsSettings(true, "openvlm", " BAD"))
	assert.Equal(t, "ALPHA1", c.GetCommsCallsign())
	assert.False(t, c.GetCommsEnable())
}

func TestPersistCommsSettings_numericCallsignStaysAString(t *testing.T) {
	c := newAudioTestConfig(t, "comms:\n  enable: false\n")
	require.NoError(t, c.PersistCommsSettings(false, "openvlm", "1234"))

	// A fresh read of the file, as after a restart.
	v := viper.New()
	v.SetConfigFile(c.GetConfigFilePath())
	require.NoError(t, v.ReadInConfig())
	assert.Equal(t, "1234", NewWithoutWatch(v).GetCommsCallsign())
}

func TestPersistCommsSettings_commsNotAMapping(t *testing.T) {
	c := newAudioTestConfig(t, "comms: off\n")
	require.Error(t, c.PersistCommsSettings(true, "web", "ALPHA1"))
}

func TestCommsCallsign_badFileValueIgnored(t *testing.T) {
	c := newAudioTestConfig(t, "comms:\n  callsign: \"WAY-TOO-LONG-CALLSIGN\"\n")
	assert.Empty(t, c.GetCommsCallsign())
}
