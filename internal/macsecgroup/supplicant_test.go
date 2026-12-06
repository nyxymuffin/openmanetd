package macsecgroup_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/stretchr/testify/assert"
)

func TestNames(t *testing.T) {
	assert.Equal(t, "macsec-grp3", macsecgroup.LinkName(3))
	assert.Equal(t, "br-grp3", macsecgroup.BridgeName(3))
	assert.Equal(t, "grp3", macsecgroup.NetworkName(3))
	assert.Equal(t, "/var/run/openmanet-macsec/grp3.ctrl", macsecgroup.CtrlDir(3))
	assert.LessOrEqual(t, len(macsecgroup.LinkName(8)), 15, "IFNAMSIZ-1")
	assert.Equal(t, 3003, macsecgroup.VLANID(3))
	assert.Equal(t, "bat0.3003", macsecgroup.VLANName("bat0", 3))
	assert.LessOrEqual(t, len(macsecgroup.VLANName("bat0", 8)), 15, "IFNAMSIZ-1")
}

func TestRenderConfig(t *testing.T) {
	rec := makeRecord(t, 2)
	rec.Cipher = macsecgroup.CipherGCMAES256

	conf := string(macsecgroup.RenderConfig(rec, 128))

	for _, want := range []string{
		"ctrl_interface=/var/run/openmanet-macsec/grp2.ctrl\n",
		"ap_scan=0\n",
		"eapol_version=3\n",
		"\tkey_mgmt=NONE\n",
		"\teapol_flags=0\n",
		"\tmacsec_policy=1\n",
		"\tmacsec_integ_only=0\n",
		"\tmacsec_replay_protect=1\n",
		"\tmacsec_port=2\n",
		"\tmacsec_csindex=1\n",
		"\tmka_cak=" + hex.EncodeToString(rec.CAK) + "\n",
		"\tmka_ckn=" + hex.EncodeToString(rec.CKN) + "\n",
		"\tmka_priority=128\n",
	} {
		assert.Contains(t, conf, want)
	}

	assert.True(t, strings.HasSuffix(conf, "}\n"))
}

// statusMember is wpa_cli status from node b of the MKA namespace emulation
// (hostap 2024.09.15, three members, node a elected key server). The
// top-level "Is Key Server" reads No on every node, including a.
const statusMember = `wpa_state=COMPLETED
address=02:00:00:00:00:02
PAE KaY status=Active
Authenticated=No
Secured=Yes
Failed=No
Actor Priority=128
Key Server Priority=128
Is Key Server=No
Number of Keys Distributed=0
Number of Keys Received=2
MKA Hello Time=2000
actor_sci=02:00:00:00:00:02@1
key_server_sci=02:00:00:00:00:01@1
participant_idx=0
ckn=00112233445566778899aabbccddeeff
mi=64b82341cf31663aa3fcd33a
mn=30
active=Yes
participant=Yes
retain=No
live_peers=2
potential_peers=0
is_key_server=No
is_elected=Yes
`

// statusKeyServer is node a in the same run.
const statusKeyServer = `PAE KaY status=Active
Secured=Yes
Failed=No
Key Server Priority=128
Is Key Server=No
Number of Keys Distributed=2
actor_sci=02:00:00:00:00:01@1
key_server_sci=02:00:00:00:00:01@1
live_peers=2
is_key_server=Yes
is_elected=Yes
`

func TestParseStatus_member(t *testing.T) {
	st := macsecgroup.ParseStatus(statusMember)

	assert.True(t, st.Active)
	assert.True(t, st.Secured)
	assert.False(t, st.Failed)
	assert.False(t, st.IsKeyServer)
	assert.Equal(t, "02:00:00:00:00:01", st.KeyServerMAC)
	assert.Equal(t, 2, st.LivePeers)
}

func TestParseStatus_keyServerFromSCI(t *testing.T) {
	st := macsecgroup.ParseStatus(statusKeyServer)

	assert.True(t, st.IsKeyServer, `key_server_sci == actor_sci, though "Is Key Server" reads No`)
	assert.Empty(t, st.KeyServerMAC)
	assert.Equal(t, 2, st.LivePeers)
}

func TestParseStatus_noKeyServerYet(t *testing.T) {
	st := macsecgroup.ParseStatus("PAE KaY status=Active\nactor_sci=02:00:00:00:00:01@1\nkey_server_sci=00:00:00:00:00:00@0\nlive_peers=0\n")
	assert.True(t, st.Active)
	assert.False(t, st.IsKeyServer)
	assert.Empty(t, st.KeyServerMAC)

	assert.Equal(t, macsecgroup.KaYStatus{}, macsecgroup.ParseStatus(""))
}
