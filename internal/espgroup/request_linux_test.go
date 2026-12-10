package espgroup_test

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

func ipv4Packet(proto byte, ihl int, src, dst [4]byte, payload []byte) []byte {
	b := make([]byte, ihl*4, ihl*4+len(payload))
	b[0] = 0x40 | byte(ihl)
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])

	return append(b, payload...)
}

func espPayload(spi uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b, spi)

	return b
}

func TestCaptureFilter(t *testing.T) {
	raw, err := espgroup.CaptureFilter([]uint32{0x2000, 0x1000}, false)
	require.NoError(t, err)

	prog := make([]bpf.Instruction, len(raw))
	for i, r := range raw {
		prog[i] = r.Disassemble()
	}

	vm, err := bpf.NewVM(prog)
	require.NoError(t, err)

	src, dst := [4]byte{10, 41, 0, 2}, [4]byte{10, 41, 0, 1}

	for name, tc := range map[string]struct {
		pkt    []byte
		accept bool
	}{
		"unknown SPI":          {pkt: ipv4Packet(50, 5, src, dst, espPayload(0x3000)), accept: true},
		"unknown SPI, options": {pkt: ipv4Packet(50, 6, src, dst, espPayload(0x3000)), accept: true},
		"skipped SPI":          {pkt: ipv4Packet(50, 5, src, dst, espPayload(0x1000))},
		"other skipped SPI":    {pkt: ipv4Packet(50, 6, src, dst, espPayload(0x2000))},
		"UDP":                  {pkt: ipv4Packet(17, 5, src, dst, espPayload(0x3000))},
	} {
		t.Run(name, func(t *testing.T) {
			n, runErr := vm.Run(tc.pkt)
			require.NoError(t, runErr)

			if tc.accept {
				assert.Positive(t, n)
			} else {
				assert.Zero(t, n)
			}
		})
	}
}

func TestCaptureFilter_capsSkipList(t *testing.T) {
	skip := make([]uint32, espgroup.FilterMax+50)
	for i := range skip {
		skip[i] = uint32(0x1000 + i)
	}

	raw, err := espgroup.CaptureFilter(skip, true)
	require.NoError(t, err)
	assert.Len(t, raw, espgroup.FilterMax+8)
}

func TestParseESP(t *testing.T) {
	src, dst := [4]byte{10, 41, 0, 2}, [4]byte{239, 192, 41, 1}

	p, ok := espgroup.ParseESP(ipv4Packet(50, 6, src, dst, espPayload(0xdeadbeef)))
	require.True(t, ok)
	assert.Equal(t, espgroup.ESPPacket{
		Src: netip.AddrFrom4(src), Dst: netip.AddrFrom4(dst), SPI: 0xdeadbeef,
	}, p)

	for name, pkt := range map[string][]byte{
		"UDP":       ipv4Packet(17, 5, src, dst, espPayload(1)),
		"truncated": ipv4Packet(50, 5, src, dst, nil),
		"bad IHL":   ipv4Packet(50, 4, src, dst, espPayload(1)),
		"short":     {0x45, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			_, ok := espgroup.ParseESP(pkt)
			assert.False(t, ok)
		})
	}
}

func TestParseIGMP(t *testing.T) {
	// /proc/net/igmp from a little-endian host: groups print as the
	// in-memory value of the network-order address.
	text := "Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n" +
		"1\tlo        :     1      V3\n" +
		"\t\t\t\t010000E0     1 0:00000000\t\t0\n" +
		"5\tbr-ahwlan :     2      V3\n" +
		"\t\t\t\t0129C0EF     1 0:00000000\t\t0\n" +
		"\t\t\t\tzzzzzzzz     1 0:00000000\t\t0\n"

	got, err := espgroup.ParseIGMP(strings.NewReader(text))
	require.NoError(t, err)

	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("expectations are written for a little-endian host")
	}

	assert.Contains(t, got, netip.MustParseAddr("239.192.41.1"))
	assert.Contains(t, got, netip.MustParseAddr("224.0.0.1"))
	assert.Len(t, got, 2)
}

func TestCaptureFilter_keepsFirstSPIs(t *testing.T) {
	skip := make([]uint32, espgroup.FilterMax+1)
	for i := range skip {
		skip[i] = uint32(0x9000 - i) // descending: the first must be kept, not the lowest
	}

	raw, err := espgroup.CaptureFilter(skip, false)
	require.NoError(t, err)

	prog := make([]bpf.Instruction, len(raw))
	for i, r := range raw {
		prog[i] = r.Disassemble()
	}

	vm, err := bpf.NewVM(prog)
	require.NoError(t, err)

	src, dst := [4]byte{10, 41, 0, 2}, [4]byte{10, 41, 0, 1}

	n, err := vm.Run(ipv4Packet(50, 5, src, dst, espPayload(0x9000)))
	require.NoError(t, err)
	assert.Zero(t, n, "first SPI is filtered")

	n, err = vm.Run(ipv4Packet(50, 5, src, dst, espPayload(skip[espgroup.FilterMax])))
	require.NoError(t, err)
	assert.Positive(t, n, "the SPI past FilterMax is not")
}
