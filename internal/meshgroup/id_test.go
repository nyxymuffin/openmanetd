package meshgroup_test

import (
	"strings"
	"testing"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeriveID_vectors pins the derivation: bytes 0-1 of
// SHA-256("openmanet-group-id:" || name). The values are the MACsec
// build's IDs for the same names, so groups keep their IDs.
func TestDeriveID_vectors(t *testing.T) {
	tests := map[string]struct {
		id      meshgroup.GroupID
		display string
	}{
		"Blue":      {id: meshgroup.GroupID{0x8e, 0x40}, display: "8E40"},
		"CT":        {id: meshgroup.GroupID{0x37, 0xd9}, display: "37D9"},
		"TA":        {id: meshgroup.GroupID{0xe9, 0x4b}, display: "E94B"},
		"openmanet": {id: meshgroup.GroupID{0xcd, 0xa0}, display: "CDA0"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := meshgroup.DeriveID(name)
			require.NoError(t, err)
			assert.Equal(t, tc.id, got)
			assert.Equal(t, tc.display, got.String())
			assert.False(t, got.IsZero())
		})
	}
}

func TestDeriveID_reservedZero(t *testing.T) {
	// SHA-256("openmanet-group-id:g56392") starts 00 00.
	_, err := meshgroup.DeriveID("g56392")
	assert.ErrorIs(t, err, meshgroup.ErrReservedID)
}

func TestDeriveID_names(t *testing.T) {
	tests := []struct {
		name  string
		valid bool
	}{
		{"", false},
		{"a", true},
		{"Team Blue", true},
		{strings.Repeat("n", 32), true},
		{strings.Repeat("n", 33), false},
		{"tab\there", false},
		{"new\nline", false},
		{"del\x7f", false},
		{"café", false},
	}

	for _, tc := range tests {
		_, err := meshgroup.DeriveID(tc.name)
		if tc.valid {
			assert.NoError(t, err, "name %q", tc.name)
		} else {
			assert.ErrorIs(t, err, meshgroup.ErrInvalidName, "name %q", tc.name)
		}
	}
}

func TestGroupID_zero(t *testing.T) {
	var g meshgroup.GroupID
	assert.True(t, g.IsZero())
	assert.Equal(t, "0000", g.String())
}
