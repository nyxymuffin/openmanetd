package announce

import (
	"os"
	"testing"

	"github.com/openmanet/openmanetd/internal/comms/codec/codectest"
)

func TestMain(m *testing.M) {
	codectest.RunFakeHelperIfRequested()
	os.Exit(m.Run())
}
