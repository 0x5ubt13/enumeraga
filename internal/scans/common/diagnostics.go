package common

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Ullaakut/nmap/v3"
)

// SweepLogName is the file, inside a target's output folder, that receives one
// block per port sweep: the nmap arguments, every warning nmap printed, the host
// state and the summary of ports nmap did not list individually.
const SweepLogName = "sweep_debug.log"

// SweepOutcome is what one port sweep saw. It exists because a sweep that runs
// cleanly but finds nothing returns no error, and without it the only thing left
// to report is "no ports were found open" — which says nothing about whether the
// host was down, silent, or answering every probe with a reset.
type SweepOutcome struct {
	Name       string
	UDP        bool
	Err        string
	HostsUp    int
	HostsDown  int
	HostState  string
	HostReason string
	Open       int
	// ExtraPorts summarises the ports nmap folded into "Not shown", for example
	// "65535 filtered (no-response)".
	ExtraPorts []string
	Warnings   []string
	Elapsed    time.Duration
}

// sweepState holds the outcomes for the target currently being swept. The
// sweeps for a target run one after another, but HandleScanResult is also the
// seam for the targeted scans that run concurrently, so access is guarded.
var sweepState struct {
	mu       sync.Mutex
	dir      string
	outcomes []SweepOutcome
}

// BeginTargetSweeps resets the recorded outcomes and sets the folder the sweep
// log and raw XML are written to. Call it once per target before sweeping. An
// empty dir records outcomes in memory only.
func BeginTargetSweeps(dir string) {
	sweepState.mu.Lock()
	defer sweepState.mu.Unlock()
	sweepState.dir = dir
	sweepState.outcomes = nil
}

// SweepOutcomes returns a copy of the outcomes recorded since BeginTargetSweeps.
func SweepOutcomes() []SweepOutcome {
	sweepState.mu.Lock()
	defer sweepState.mu.Unlock()
	return append([]SweepOutcome(nil), sweepState.outcomes...)
}

// SweepLogPath returns where the sweep log for the current target is written,
// or "" when no folder has been set.
func SweepLogPath() string {
	sweepState.mu.Lock()
	defer sweepState.mu.Unlock()
	if sweepState.dir == "" {
		return ""
	}
	return filepath.Join(sweepState.dir, SweepLogName)
}

// summariseSweep reduces an nmap result to a SweepOutcome. result may be nil
// when the scan failed before nmap produced any output.
func summariseSweep(scan ScanRecord, result *nmap.Run, warnings []string, err error) SweepOutcome {
	outcome := SweepOutcome{
		Name:     scan.Name,
		UDP:      scan.UDP,
		Warnings: append([]string(nil), warnings...),
		Elapsed:  time.Since(scan.StartedAt),
	}
	if err != nil {
		outcome.Err = err.Error()
	}
	if result == nil {
		return outcome
	}

	outcome.HostsUp = result.Stats.Hosts.Up
	outcome.HostsDown = result.Stats.Hosts.Down
	if outcome.Err == "" && result.Stats.Finished.ErrorMsg != "" {
		outcome.Err = result.Stats.Finished.ErrorMsg
	}

	for _, host := range result.Hosts {
		if outcome.HostState == "" {
			outcome.HostState = host.Status.State
			outcome.HostReason = host.Status.Reason
		}
		for _, port := range host.Ports {
			if port.State.State == string(nmap.Open) {
				outcome.Open++
			}
		}
		for _, extra := range host.ExtraPorts {
			outcome.ExtraPorts = append(outcome.ExtraPorts, describeExtraPorts(extra))
		}
	}
	if outcome.HostState == "" && outcome.HostsDown > 0 {
		outcome.HostState = "down"
	}
	return outcome
}

// describeExtraPorts renders one "Not shown" entry the way nmap's own normal
// output does, e.g. "65532 filtered (65532 no-response)".
func describeExtraPorts(extra nmap.ExtraPort) string {
	if len(extra.Reasons) == 0 {
		return fmt.Sprintf("%d %s", extra.Count, extra.State)
	}
	reasons := make([]string, 0, len(extra.Reasons))
	for _, r := range extra.Reasons {
		reasons = append(reasons, fmt.Sprintf("%d %s", r.Count, r.Reason))
	}
	return fmt.Sprintf("%d %s (%s)", extra.Count, extra.State, strings.Join(reasons, ", "))
}

// recordSweep stores the outcome and, when a folder is set, appends it to the
// sweep log and keeps nmap's raw XML beside it. Failing to write either is
// reported but never fails the scan: the diagnostics exist to explain a
// result, not to change it.
func recordSweep(scan ScanRecord, result *nmap.Run, warnings []string, err error) SweepOutcome {
	outcome := summariseSweep(scan, result, warnings, err)

	sweepState.mu.Lock()
	sweepState.outcomes = append(sweepState.outcomes, outcome)
	seq := len(sweepState.outcomes)
	dir := sweepState.dir
	sweepState.mu.Unlock()

	if dir == "" {
		return outcome
	}

	var argv []string
	if scan.Scanner != nil {
		argv = append([]string{"nmap"}, scan.Scanner.Args()...)
	}
	if werr := appendSweepLog(filepath.Join(dir, SweepLogName), outcome, argv, scan.Target); werr != nil {
		outcome.Warnings = append(outcome.Warnings, fmt.Sprintf("could not write %s: %v", SweepLogName, werr))
	}
	if result != nil {
		xmlPath := filepath.Join(dir, fmt.Sprintf("sweep_%02d_%s.xml", seq, slug(scan.Name)))
		_ = result.ToFile(xmlPath)
	}
	return outcome
}

// appendSweepLog writes one human-readable block for a sweep.
func appendSweepLog(path string, o SweepOutcome, argv []string, target string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s against %s at %s (%.1fs) ===\n", o.Name, target, time.Now().Format(time.RFC3339), o.Elapsed.Seconds())
	if len(argv) > 0 {
		fmt.Fprintf(&b, "command:  %s\n", strings.Join(argv, " "))
	}
	if o.Err != "" {
		fmt.Fprintf(&b, "error:    %s\n", o.Err)
	}
	fmt.Fprintf(&b, "hosts:    %d up, %d down\n", o.HostsUp, o.HostsDown)
	if o.HostState != "" {
		fmt.Fprintf(&b, "state:    %s (reason: %s)\n", o.HostState, valueOr(o.HostReason, "none given"))
	}
	fmt.Fprintf(&b, "open:     %d\n", o.Open)
	for _, extra := range o.ExtraPorts {
		fmt.Fprintf(&b, "not shown: %s\n", extra)
	}
	fmt.Fprintf(&b, "verdict:  %s\n", Diagnose(o))
	if len(o.Warnings) > 0 {
		b.WriteString("nmap warnings:\n")
		for _, w := range o.Warnings {
			fmt.Fprintf(&b, "  %s\n", w)
		}
	}
	b.WriteString("\n")

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Diagnose gives a one-line reading of a sweep outcome, aimed at the question
// "why did this find nothing?".
func Diagnose(o SweepOutcome) string {
	switch {
	case o.Err != "":
		return "the scan did not complete: " + o.Err
	case o.Open > 0:
		return fmt.Sprintf("%d open port(s) found", o.Open)
	case o.HostsUp == 0:
		return "nmap considered the host down: it answered none of the host discovery probes, so no ports were scanned"
	case hitRetransmissionCap(o.Warnings):
		return "host is up but probes went unanswered and nmap hit its retransmission cap: replies are being dropped, most likely by rate limiting or a scan-detecting device"
	case allExtraPortsIn(o.ExtraPorts, "filtered"):
		return "host is up but every probed port was filtered (no reply): consistent with a firewall, rate limiting or a scan-detecting device dropping the sweep"
	case allExtraPortsIn(o.ExtraPorts, "closed"):
		return "host is up and answered every probe as closed: nothing is listening, or a device is answering on its behalf"
	default:
		return "host is up but no open ports were reported"
	}
}

// LooksThrottled reports whether any sweep for the current target shows the
// signs of probes being dropped rather than ports genuinely being shut.
func LooksThrottled(outcomes []SweepOutcome) bool {
	for _, o := range outcomes {
		if o.UDP || o.Err != "" || o.HostsUp == 0 || o.Open > 0 {
			continue
		}
		if hitRetransmissionCap(o.Warnings) || allExtraPortsIn(o.ExtraPorts, "filtered") {
			return true
		}
	}
	return false
}

func hitRetransmissionCap(warnings []string) bool {
	for _, w := range warnings {
		if strings.Contains(w, "retransmission cap hit") {
			return true
		}
	}
	return false
}

// allExtraPortsIn reports whether every "Not shown" entry is in the given state.
// It is false when there are none, since that says nothing either way.
func allExtraPortsIn(extra []string, state string) bool {
	if len(extra) == 0 {
		return false
	}
	for _, e := range extra {
		fields := strings.Fields(e)
		if len(fields) < 2 || fields[1] != state {
			return false
		}
	}
	return true
}

func slug(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(strings.ReplaceAll(name, ",", ""))), " ", "_")
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
