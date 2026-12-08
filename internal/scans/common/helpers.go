package common

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/0x5ubt13/enumeraga/internal/bounds"
	"github.com/0x5ubt13/enumeraga/internal/runrecord"
	"github.com/0x5ubt13/enumeraga/internal/utils"
	"github.com/Ullaakut/nmap/v3"
)

// ScanDefaults holds common scan configuration
const (
	DefaultTimeout  = 15 * time.Minute
	DefaultMinRate  = 500
	GentleScanDelay = 400 * time.Millisecond
)

// Rate is the packets-per-second band given to nmap when the caller has not set
// --rate. Min becomes --min-rate and keeps a full sweep inside DefaultTimeout;
// Max becomes --max-rate and is omitted when zero.
type Rate struct {
	Min int
	Max int
}

var (
	// TargetedRate is used by the per-port scans run against ports already known
	// to be open. They probe a handful of ports, so a floor alone is enough.
	TargetedRate = Rate{Min: DefaultMinRate}

	// SweepRate is used by the first discovery sweep. The sweeps previously ran
	// with --min-rate 2000 and no ceiling, which forces nmap to keep sending at
	// that rate even while replies are being dropped. Against a rate limiter or a
	// scan-detecting device that reads as every port filtered, and across a list
	// of hosts it is a sustained flood. The ceiling lets nmap's own congestion
	// control back off; the floor still finishes 65535 ports in under four minutes.
	SweepRate = Rate{Min: 300, Max: 1000}

	// SlowSweepRate is used by the re-sweep that runs when the first sweep found
	// little or nothing, which is precisely when the first sweep may have been
	// dropped. A floor of 100 still completes 65535 ports inside DefaultTimeout.
	SlowSweepRate = Rate{Min: 100, Max: 300}
)

// ScanRecord carries what the run record needs to know about one nmap invocation.
//
// Scanner is held so the record can take the real argument vector from
// Scanner.Args() rather than reconstructing it: enumeraga does not build nmap's
// command line, the library does. A nil Scanner records a null vector instead of
// panicking, because a scan that failed before construction is still worth
// recording.
type ScanRecord struct {
	Name      string
	Target    string
	Ports     string
	UDP       bool
	Artefact  string
	StartedAt time.Time
	Scanner   *nmap.Scanner
	// Sweep marks a port-discovery sweep, whose outcome is kept for diagnosis
	// and written to the target's sweep log. Targeted scans leave it false.
	Sweep bool
}

// HandleScanResult processes nmap scan results and warnings, and records the
// invocation.
//
// This is the single seam through which every nmap scan is recorded, which is why
// it takes the ScanRecord rather than each caller writing its own entry. The
// alternative considered was changing NmapScanFunc to return the arguments; that
// would not have covered the port sweeps, which never pass through it.
func HandleScanResult(scan ScanRecord, result *nmap.Run, warnings *[]string, err error, optVVerbose *bool) error {
	var warningList []string
	if warnings != nil {
		warningList = *warnings
	}
	if len(warningList) > 0 && *optVVerbose {
		utils.PrintCustomBiColourMsg("red", "yellow", "[!] Nmap scan finished with warnings: ", strings.Join(warningList, "\n"))
	}
	if scan.Sweep {
		recordSweep(scan, result, warningList, err)
		// Without -V the warnings were previously discarded outright, and they
		// are often the only sign that a sweep was being dropped.
		if len(warningList) > 0 && !*optVVerbose {
			where := "re-run with -V to see them"
			if path := SweepLogPath(); path != "" {
				where = "see " + path
			}
			utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] nmap reported ", fmt.Sprint(len(warningList)), " warning(s) during the ", scan.Name, "; ", where)
		}
	}
	recordScan(scan, err)
	return err
}

// recordScan writes the run record entry for one nmap invocation.
//
// The vector is taken from Scanner.Args() and given a leading "nmap" so it reads
// like the vector recorded for a spawned tool. It is what enumeraga asked the
// library for rather than the exact exec vector: the library appends its own
// "-oX" pair when the scan runs, so that pair is absent here.
func recordScan(scan ScanRecord, err error) {
	protocol := "tcp"
	if scan.UDP {
		protocol = "udp"
	}
	entry := runrecord.Entry{
		Kind:      runrecord.KindTool,
		Name:      scan.Name,
		Target:    scan.Target,
		Ports:     scan.Ports,
		Protocol:  protocol,
		Artefact:  scan.Artefact,
		StartedAt: &scan.StartedAt,
		Status:    runrecord.StatusCompleted,
	}
	if scan.Scanner != nil {
		entry.Argv = append([]string{"nmap"}, scan.Scanner.Args()...)
	}
	if err != nil {
		entry.Status = runrecord.StatusFailed
		entry.Error = err.Error()
	}
	runrecord.Active.Write(entry)
}

// CreateContext creates a scan context bounded both by the default scan timeout
// and by the run's global context.
//
// Deriving from the global context is what makes Ctrl+C and a wall-clock budget
// actually reach nmap. This previously used context.Background(), so a running
// port sweep ignored both.
func CreateContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(utils.GetGlobalContext(), DefaultTimeout)
}

// GentleTimingOptions returns nmap timing options for gentle mode.
func GentleTimingOptions() []nmap.Option {
	if !utils.GentleMode {
		return nil
	}
	return []nmap.Option{
		nmap.WithTimingTemplate(nmap.TimingPolite),
		nmap.WithScanDelay(GentleScanDelay),
	}
}

// RateOptions returns the nmap timing options implied by the active bounds,
// falling back to the fallback band when no rate cap is in force.
//
// Under a rate cap the minimum-rate option is deliberately omitted: the caller's
// cap may sit below the fallback floor, and keeping both would let nmap exceed
// the cap the caller asked for.
//
// Gentle mode and explicit bounds (--rate, --concurrency) are mutually exclusive
// by validation, so this short-circuit to gentle timing cannot discard a caller's bound.
func RateOptions(fallback Rate) []nmap.Option {
	if utils.GentleMode {
		return GentleTimingOptions()
	}

	var options []nmap.Option
	if rate := bounds.Active.Rate; rate > 0 {
		options = append(options, nmap.WithMaxRate(rate))
	} else {
		options = append(options, nmap.WithMinRate(fallback.Min))
		if fallback.Max > 0 {
			options = append(options, nmap.WithMaxRate(fallback.Max))
		}
	}
	// A concurrency cap must also reach nmap: capping tool processes at two while
	// a single nmap opens a hundred parallel probes is not the cap that was asked for.
	if concurrency := bounds.Active.Concurrency; concurrency > 0 {
		options = append(options, nmap.WithMaxParallelism(concurrency))
	}
	return options
}

// PrintScanStart prints scan start message
func PrintScanStart(target, port string) {
	utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] Starting nmap scan against port(s) '", port, "' on target '", target, "' and sending it to the background")
}

// PrintScanComplete prints scan completion message
func PrintScanComplete(target, port, outFile string) {
	utils.PrintCustomBiColourMsg("green", "cyan", "[+] Done! nmap scan against port(s) '", port, "' on target '", target, "' finished successfully")
	utils.PrintCustomBiColourMsg("yellow", "cyan", "    Shortcut: less -R '", outFile+".nmap", "'")
}

// PrintUDPScanStart prints UDP scan start message
func PrintUDPScanStart(target, port string) {
	utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] Starting UDP scan against port(s) '", port, "' on target '", target, "' and sending it to the background")
}

// PrintUDPScanComplete prints UDP scan completion message
func PrintUDPScanComplete(target, port, outFile string) {
	utils.PrintCustomBiColourMsg("green", "cyan", "[+] Done! UDP scan against port(s) '", port, "' on target '", target, "' finished successfully")
	utils.PrintCustomBiColourMsg("yellow", "cyan", "    Shortcut: less -R '", outFile+".nmap", "'")
}
