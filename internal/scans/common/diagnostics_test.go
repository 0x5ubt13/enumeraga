package common

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x5ubt13/enumeraga/internal/bounds"
	"github.com/0x5ubt13/enumeraga/internal/utils"
	"github.com/Ullaakut/nmap/v3"
)

// TestSweepRateBand pins the default sweep to a band rather than a bare floor.
// A --min-rate with no ceiling is what kept nmap flooding a host that had
// started dropping probes.
func TestSweepRateBand(t *testing.T) {
	originalBounds := bounds.Active
	originalGentle := utils.GentleMode
	defer func() {
		bounds.Active = originalBounds
		utils.GentleMode = originalGentle
	}()
	bounds.Active = &bounds.Bounds{}
	utils.GentleMode = false

	args := rateFlags(t, RateOptions(SweepRate))
	assertFlagValue(t, args, "--min-rate", "300")
	assertFlagValue(t, args, "--max-rate", "1000")

	args = rateFlags(t, RateOptions(SlowSweepRate))
	assertFlagValue(t, args, "--min-rate", "100")
	assertFlagValue(t, args, "--max-rate", "300")

	// A caller's --rate still replaces the whole band.
	b, err := bounds.Validate(bounds.Config{Rate: 50})
	if err != nil {
		t.Fatalf("Validate returned an error: %v", err)
	}
	bounds.Active = b
	args = rateFlags(t, RateOptions(SweepRate))
	assertFlagValue(t, args, "--max-rate", "50")
	assertNoFlag(t, args, "--min-rate")

	// Every band must finish a full TCP sweep inside the scan timeout.
	for _, r := range []Rate{SweepRate, SlowSweepRate} {
		if full := time.Duration(65535/r.Min) * time.Second; full >= DefaultTimeout {
			t.Errorf("floor %d pps needs %s for 65535 ports, over the %s timeout", r.Min, full, DefaultTimeout)
		}
	}
}

func TestDiagnose(t *testing.T) {
	tests := []struct {
		name    string
		outcome SweepOutcome
		want    string
	}{
		{"error", SweepOutcome{Err: "boom"}, "did not complete"},
		{"open", SweepOutcome{HostsUp: 1, Open: 3}, "3 open port(s)"},
		{"down", SweepOutcome{HostsDown: 1}, "considered the host down"},
		{"retransmission cap", SweepOutcome{HostsUp: 1, Warnings: []string{"Warning: 1.2.3.4 giving up on port because retransmission cap hit (6)."}}, "retransmission cap"},
		{"all filtered", SweepOutcome{HostsUp: 1, ExtraPorts: []string{"65535 filtered (65535 no-response)"}}, "every probed port was filtered"},
		{"all closed", SweepOutcome{HostsUp: 1, ExtraPorts: []string{"65535 closed (65535 reset)"}}, "answered every probe as closed"},
		{"mixed", SweepOutcome{HostsUp: 1, ExtraPorts: []string{"60000 filtered", "5535 closed"}}, "no open ports were reported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Diagnose(tt.outcome); !strings.Contains(got, tt.want) {
				t.Errorf("Diagnose() = %q, want it to contain %q", got, tt.want)
			}
		})
	}
}

func TestLooksThrottled(t *testing.T) {
	filtered := SweepOutcome{HostsUp: 1, ExtraPorts: []string{"65535 filtered (65535 no-response)"}}
	closed := SweepOutcome{HostsUp: 1, ExtraPorts: []string{"65535 closed (65535 reset)"}}
	udpFiltered := filtered
	udpFiltered.UDP = true

	if !LooksThrottled([]SweepOutcome{closed, filtered}) {
		t.Error("a TCP sweep with every port filtered should look throttled")
	}
	if LooksThrottled([]SweepOutcome{closed}) {
		t.Error("every port closed means the host answered, so it is not throttled")
	}
	// UDP ports routinely show as open|filtered or filtered, so they prove nothing.
	if LooksThrottled([]SweepOutcome{udpFiltered}) {
		t.Error("a filtered UDP sweep should not count as throttling")
	}
}

func TestSummariseSweep(t *testing.T) {
	result := &nmap.Run{
		Stats: nmap.Stats{Hosts: nmap.HostStats{Up: 1, Total: 1}},
		Hosts: []nmap.Host{{
			Status: nmap.Status{State: "up", Reason: "echo-reply"},
			Ports: []nmap.Port{
				{ID: 22, State: nmap.State{State: "open"}},
				{ID: 23, State: nmap.State{State: "closed"}},
			},
			ExtraPorts: []nmap.ExtraPort{{State: "filtered", Count: 65533, Reasons: []nmap.Reason{{Reason: "no-response", Count: 65533}}}},
		}},
	}
	o := summariseSweep(ScanRecord{Name: "nmap TCP sweep", StartedAt: time.Now()}, result, nil, nil)
	if o.Open != 1 || o.HostState != "up" || o.HostReason != "echo-reply" {
		t.Errorf("unexpected outcome: %+v", o)
	}
	if len(o.ExtraPorts) != 1 || o.ExtraPorts[0] != "65533 filtered (65533 no-response)" {
		t.Errorf("ExtraPorts = %v", o.ExtraPorts)
	}

	// A failed scan with no result still yields an outcome carrying the error.
	o = summariseSweep(ScanRecord{Name: "x"}, nil, nil, errors.New("exit status 1"))
	if o.Err != "exit status 1" {
		t.Errorf("Err = %q", o.Err)
	}
}

// TestRecordSweepWritesLog checks the outcome reaches both memory and the
// target's sweep log, and that BeginTargetSweeps starts each target afresh.
func TestRecordSweepWritesLog(t *testing.T) {
	dir := t.TempDir()
	BeginTargetSweeps(dir)
	defer BeginTargetSweeps("")

	recordSweep(ScanRecord{Name: "nmap TCP sweep", Target: "192.0.2.1", StartedAt: time.Now()},
		&nmap.Run{Stats: nmap.Stats{Hosts: nmap.HostStats{Down: 1, Total: 1}}},
		[]string{"Note: Host seems down."}, nil)

	if got := len(SweepOutcomes()); got != 1 {
		t.Fatalf("len(SweepOutcomes()) = %d, want 1", got)
	}
	data, err := os.ReadFile(filepath.Join(dir, SweepLogName))
	if err != nil {
		t.Fatalf("sweep log not written: %v", err)
	}
	for _, want := range []string{"nmap TCP sweep against 192.0.2.1", "0 up, 1 down", "considered the host down", "Note: Host seems down."} {
		if !strings.Contains(string(data), want) {
			t.Errorf("sweep log missing %q:\n%s", want, data)
		}
	}

	BeginTargetSweeps(t.TempDir())
	if got := len(SweepOutcomes()); got != 0 {
		t.Errorf("BeginTargetSweeps did not reset outcomes: %d left", got)
	}
}
