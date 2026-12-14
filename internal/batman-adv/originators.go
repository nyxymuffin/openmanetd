package batmanadv

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// Originator represents a single entry from batctl's originator JSON output.
//
// batctl emits multiple rows per originator — one per candidate next hop — and
// flags the selected route with Best=true. Only those flagged entries
// describe the forwarding state; everything else is informational.
type Originator struct {
	OrigAddress string  `json:"orig_address"`
	HardIfname  string  `json:"hard_ifname"`
	BestNeigh   string  `json:"best_next_hop"`
	LastSeenMs  int     `json:"last_seen_msecs"`
	TQ          int     `json:"tq"`
	Throughput  float64 `json:"throughput"`
	Best        bool    `json:"best"`
}

// OriginatorProvider abstracts originator retrieval for testability.
type OriginatorProvider interface {
	GetOriginators() ([]Originator, error)
}

// BatctlOriginatorProvider is the production implementation using batctl.
type BatctlOriginatorProvider struct{}

// GetOriginators executes `batctl oj` and returns the parsed originator list.
func (p *BatctlOriginatorProvider) GetOriginators() ([]Originator, error) {
	cmd := exec.Command("batctl", "oj") //nolint:noctx // short-lived local command

	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("batctl oj: %w", err)
	}

	return parseOriginators(output)
}

// parseOriginators unmarshals the `batctl oj` JSON payload and
// lower-cases every MAC field so downstream handlers skip a
// per-request strings.ToLower on every originator. Exposed separately
// from GetOriginators so tests can exercise the normalization without
// exec'ing batctl.
//
// batctl writes each row's next hop as neigh_address (the kernel's
// BATADV_ATTR_NEIGH_ADDRESS); batctl 2025.4 has no best_next_hop key.
// BestNeigh takes neigh_address and falls back to best_next_hop only
// when a row carries no neigh_address.
func parseOriginators(output []byte) ([]Originator, error) {
	var rows []originatorRow
	if err := json.Unmarshal(output, &rows); err != nil {
		return nil, fmt.Errorf("unmarshal originators: %w", err)
	}

	originators := make([]Originator, len(rows))

	for i := range rows {
		o := rows[i].Originator
		if rows[i].NeighAddress != "" {
			o.BestNeigh = rows[i].NeighAddress
		}

		o.OrigAddress = strings.ToLower(o.OrigAddress)
		o.BestNeigh = strings.ToLower(o.BestNeigh)
		originators[i] = o
	}

	return originators, nil
}

// originatorRow is one `batctl oj` row as decoded: the Originator fields
// plus batctl's neigh_address key for the next hop.
type originatorRow struct {
	NeighAddress string `json:"neigh_address"`
	Originator
}

// GetOriginatorCount returns the number of unique originators.
func GetOriginatorCount(originators []Originator) int {
	seen := make(map[string]struct{}, len(originators))
	for _, o := range originators {
		seen[o.OrigAddress] = struct{}{}
	}

	return len(seen)
}
