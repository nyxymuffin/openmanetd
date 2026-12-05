package timesync

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DriftPath is ntpd's frequency file (driftfile in the init script). It
	// is on tmpfs, so it is gone after every boot.
	DriftPath = "/var/lib/ntp/ntp.drift"

	// PersistedDriftPath keeps the last known frequency on flash.
	PersistedDriftPath = "/etc/openmanetd/ntp.drift"

	// DriftPersistInterval limits flash writes to a few a day.
	DriftPersistInterval = 6 * time.Hour

	// driftPersistDelta is the smallest frequency change worth a flash write.
	driftPersistDelta = 1.0

	// maxDriftPPM is ntpd's frequency limit; anything beyond is corrupt.
	maxDriftPPM = 500.0

	driftPerm fs.FileMode = 0o644

	// maxDriftFileSize bounds a drift file read; ntpd writes one short line.
	maxDriftFileSize = 256
)

// SeedDrift creates ntpd's drift file when it is missing, from the copy on
// flash or, failing that, 0 ppm.
//
// Without a drift file ntpd steps the clock and then spends its 300 s stepout
// measuring the frequency before it reports itself synchronized; a GPS node
// broadcasts nothing in that time and a client keeps its leap indicator at
// "not synchronized". With a drift file ntpd is synchronized at the first
// update after the step, and its PLL corrects a wrong frequency as it runs.
func SeedDrift(files FileStore, driftPath, persistedPath string, gid int) (bool, error) {
	if _, err := os.Lstat(driftPath); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("timesync: stat drift: %w", err)
	}

	ppm, ok := readDrift(persistedPath)
	if !ok {
		ppm = 0
	}

	changed, err := files.WriteIfChanged(driftPath, formatDrift(ppm), driftPerm, gid)
	if err != nil {
		return false, fmt.Errorf("timesync: seed drift: %w", err)
	}

	return changed, nil
}

// PersistDrift copies ntpd's current frequency to flash when it differs from
// the stored one by at least 1 ppm. It reports whether it wrote.
func PersistDrift(files FileStore, driftPath, persistedPath string) (bool, error) {
	current, ok := readDrift(driftPath)
	if !ok {
		return false, nil
	}

	if stored, ok := readDrift(persistedPath); ok && math.Abs(current-stored) < driftPersistDelta {
		return false, nil
	}

	changed, err := files.WriteIfChanged(persistedPath, formatDrift(current), driftPerm, -1)
	if err != nil {
		return false, fmt.Errorf("timesync: persist drift: %w", err)
	}

	return changed, nil
}

// ParseDrift parses an ntpd drift file: a frequency in ppm, optionally
// followed by other fields.
func ParseDrift(data []byte) (float64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}

	ppm, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(ppm) || math.Abs(ppm) > maxDriftPPM {
		return 0, false
	}

	return ppm, true
}

// readDrift reads a drift file as root from a directory ntpd owns, so it
// refuses symlinks and anything but a small regular file.
func readDrift(path string) (float64, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxDriftFileSize {
		return 0, false
	}

	data, err := os.ReadFile(path) //nolint:gosec // G304: fixed drift file paths, checked above
	if err != nil {
		return 0, false
	}

	return ParseDrift(data)
}

func formatDrift(ppm float64) []byte {
	return []byte(strconv.FormatFloat(ppm, 'f', 3, 64) + "\n")
}
