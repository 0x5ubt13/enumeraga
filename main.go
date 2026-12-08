package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/0x5ubt13/enumeraga/internal/bounds"
	"github.com/0x5ubt13/enumeraga/internal/checks"
	"github.com/0x5ubt13/enumeraga/internal/commands"
	"github.com/0x5ubt13/enumeraga/internal/portsIterator"
	"github.com/0x5ubt13/enumeraga/internal/progress"
	"github.com/0x5ubt13/enumeraga/internal/runrecord"
	"github.com/0x5ubt13/enumeraga/internal/scans"
	"github.com/0x5ubt13/enumeraga/internal/scans/common"
	"github.com/0x5ubt13/enumeraga/internal/utils"
	"github.com/Ullaakut/nmap/v3"
)

// Main logic of Enumeraga infra
func main() {
	// Initialize global context with signal handling for graceful shutdown
	utils.InitGlobalContext()

	// Show version info
	if utils.Version != "dev" {
		fmt.Printf("%s\n", utils.GetVersion())
	} else {
		fmt.Println("----------\n[!] WARNING: \nYou're running a version currently under beta development. \nPlease use the latest pre-compiled version of Enumeraga in the official repo instead (unless you're helping me debug).\nThanks!\n----------")
	}

	// Perform pre-flight checks and get number of lines if cloud logic hasn't kicked off.
	//
	// A cloud scan, a help request and an install all finish inside checks.Run and
	// report that by returning a sentinel. Those are successful exits: treating
	// every non-nil error as a failure made a completed cloud scan exit 1, which
	// the MCP server surfaces to its caller as "Command failed with code 1" and
	// which hides valid reports behind an apparent crash.
	//
	// A cloud scan stopped by a signal returns its own sentinel and exits 130,
	// so a caller can tell partial results from a completed run.
	totalLines, err := checks.Run()
	if err != nil {
		os.Exit(utils.ExitCodeForError(err))
	}

	// Apply the run's wall-clock budget now the flags have been parsed. Signal
	// handling was installed at start-up; this narrows the same context.
	utils.SetRunDeadline(bounds.Active.MaxRuntime)

	// The record goes in the output root rather than a per-target directory:
	// utils.BaseDir is reassigned per target below, so a per-target file would
	// fragment a multi-target run into several partial records with no single
	// view of the invocation.
	runrecord.Active = runrecord.Open(*checks.OptOutput)
	defer runrecord.Active.Close()

	progress.Active = progress.Open(*checks.OptOutput, progress.Meta{
		Kind:       "infra",
		Target:     *checks.OptTarget,
		MaxRuntime: bounds.Active.MaxRuntime,
	})
	utils.ToolRegistry.SetObserver(progress.Active.Update)

	runStart := time.Now()
	runrecord.Active.Write(runrecord.Entry{
		Kind:    runrecord.KindRun,
		Version: utils.Version,
		// The target as it was given, which for a multi-target run is the file:
		// utils.Target is not set until a target is actually being scanned.
		Target:    *checks.OptTarget,
		Bounds:    bounds.Active.SummaryLine(),
		StartedAt: &runStart,
	})

	// Initialize worker pool for concurrent tool execution (limits goroutines)
	workers := utils.MaxWorkersForMode()
	if bounds.Active.Concurrency > 0 {
		workers = bounds.Active.Concurrency
	}
	utils.InitWorkerPool(workers)

	// Timing the execution
	start := time.Now()

	// Cidr handling
	cidrErr := cidrInit()
	if cidrErr != nil {
		utils.PrintCustomBiColourMsg("yellow", "red", "[!] CIDR range ", "NOT ", "detected. Aborting CIDR enumeration for this run")
		utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] Remember you can also pass a range in ", "CIDR notation ", "to use ", "enum tools ", "that scan a wide range with '", "-r", "'")
	}

	// Main flow
	flowErr := targetInit(totalLines)
	progress.Active.DiscoveryDone()
	if flowErr != nil {
		utils.ErrorMsg(fmt.Sprintf("%s", flowErr))
	}

	// Finish and show elapsed time
	utils.FinishLine(start, utils.Interrupted)

	// Wait for goroutines to finish to terminate the program
	utils.Wg.Wait()

	// Print final tool execution summary
	utils.ToolRegistry.PrintFinalSummary(bounds.Active.SummaryLine())

	// A run stopped by its own wall-clock budget is not a failure: the artefacts
	// produced so far are complete and valid. Exit 124 (the GNU timeout
	// convention) so the caller can tell the two apart. A run stopped by a
	// signal (Ctrl+C, docker stop) exits 130 instead: its results are partial
	// and it must not be recorded as finished.
	deadlineHit := utils.RunDeadlineExceeded()
	exitCode := utils.RunExitCode(deadlineHit, utils.IsShuttingDown())
	runEnd := time.Now()
	runrecord.Active.Write(runrecord.ClosingLine(*checks.OptTarget, runEnd, deadlineHit, exitCode))
	progress.Active.Finish(exitCode, deadlineHit)

	switch exitCode {
	case utils.ExitDeadline:
		utils.PrintCustomBiColourMsg("yellow", "red",
			"[!] Wall-clock limit of ", bounds.Active.MaxRuntime.String(),
			" reached. Results above are partial but valid.")
	case utils.ExitInterrupted:
		utils.PrintCustomBiColourMsg("yellow", "red",
			"[!] Scan ", "stopped by a signal", ". Results above are partial.")
	}
	if exitCode != 0 {
		// os.Exit skips deferred calls, so the record is flushed explicitly.
		// Without this the flagship bounded case would be the one run with no
		// closing line.
		runrecord.Active.Close()
		os.Exit(exitCode)
	}
}

// Check whether a target CIDR range has been passed to Enumeraga
func cidrInit() error {
	if *checks.OptRange != "" {
		commands.RunRangeTools(*checks.OptRange, checks.OptVVerbose, checks.OptOutput)
		return nil
	}

	return fmt.Errorf("CIDR range target not passed to Enumeraga")
}

// Start of main flow:
// Check total number of lines to select targets accordingly
func targetInit(totalLines int) error {
	// If bruteforce flag was passed, initialise the wordlists
	if *checks.OptBrute && !*checks.OptNmapOnly {
		if !*checks.OptQuiet {
			fmt.Printf("%s\n", utils.Cyan("[*] Bruteforce flag detected. Activating fuzzing and bruteforce tools where applicable."))
		}
		if err := utils.GetWordlists(checks.OptVVerbose); err != nil {
			utils.ErrorMsg(fmt.Sprintf("Failed to locate wordlists: %v", err))
		}
	}

	// If not single target, initialise multi target flow
	if totalLines != 0 {
		multiTarget(checks.OptTarget)
		return nil
	}

	// If made it this far, run single target scan
	err := singleTarget(*checks.OptTarget, *checks.OptOutput)
	if err != nil {
		utils.Interrupted = true
		return err
	}

	utils.PrintCustomBiColourMsg("green", "yellow", "[+] Done! All well-known ports included in Enumeraga for '", utils.Target, "' were successfully parsed.")

	return nil
}

func sweepPorts() ([]nmap.Host, []nmap.Host, error) {
	// An explicit port list replaces discovery entirely: exactly these ports are
	// probed, so no full sweep and no hardcoded UDP list are involved.
	if bounds.Active.HasPortList() {
		return scans.BoundedPortSweep(utils.Target, bounds.Active.TCPPorts, bounds.Active.UDPPorts, checks.OptVVerbose)
	}

	var tcpHosts, udpHosts []nmap.Host
	var tcpErr, udpErr error

	// If top ports flag passed, branch to use a common ports scan instead
	if *checks.OptTopPorts != "" {
		tcpHosts, tcpErr = scans.TcpPortSweepWithTopPorts(utils.Target, checks.OptTopPorts, checks.OptVVerbose)
		udpHosts, udpErr = scans.UdpPortSweep(utils.Target, checks.OptVVerbose)
	} else if utils.TimesSwept == 0 {
		tcpHosts, tcpErr = scans.TcpPortSweep(utils.Target, checks.OptVVerbose)
		udpHosts, udpErr = scans.UdpPortSweep(utils.Target, checks.OptVVerbose)
	} else {
		tcpHosts, tcpErr = scans.SlowerTcpPortSweep(utils.Target, checks.OptVVerbose)
		udpHosts, udpErr = scans.SlowerUdpPortSweep(utils.Target, checks.OptVVerbose)
	}

	// Combine errors if both failed
	if tcpErr != nil && udpErr != nil {
		return nil, nil, fmt.Errorf("TCP scan error: %v; UDP scan error: %v", tcpErr, udpErr)
	}
	if tcpErr != nil {
		utils.ErrorMsg(fmt.Sprintf("TCP scan failed: %v", tcpErr))
	}
	if udpErr != nil {
		utils.ErrorMsg(fmt.Sprintf("UDP scan failed: %v", udpErr))
	}

	return tcpHosts, udpHosts, nil
}

// Run all phases of scanning using a single target
func singleTarget(target string, baseFilePath string) error {
	// Clean up trailing not alphanumeric characters in target
	target = strings.TrimFunc(target, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '.' && r != '-' && r != ':'
	})

	// Validate target is not empty after trimming
	if target == "" {
		return fmt.Errorf("target is empty after sanitization")
	}

	utils.Target = target
	// The sweep count is per host. Left over from the previous target in a
	// targets file, it sent every later host straight to the slow sweep and
	// denied it the re-sweep.
	utils.TimesSwept = 0

	// Make base dir for the target
	targetPath := fmt.Sprintf("%s/%s/", baseFilePath, target)
	_, err := utils.CustomMkdir(targetPath)
	if err != nil {
		if *checks.OptVVerbose {
			utils.ErrorMsg(err)
		}
	}
	common.BeginTargetSweeps(targetPath)

	// Perform ports sweep
	utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] Sweeping TCP and UDP ports on target '", target, "', please wait...")
	sweptHostTcp, sweptHostUdp, sweepErr := sweepPorts()
	if sweepErr != nil {
		return fmt.Errorf("port sweep failed: %w", sweepErr)
	}

	// Save open ports in dedicated slice
	// Convert slice to nmap-friendly formatted numbers
	openPortsSlice := utils.GetOpenPortsSlice(sweptHostTcp, sweptHostUdp)

	// Join our string slice for printing purposes
	openPorts := utils.RemoveDuplicates(strings.Join(openPortsSlice, ","))

	// Introducing a control to repeat the scan in case there are no ports or there is only one port open
	// Do it only once. A bounded run skips this: re-sweeping is enumeraga widening
	// the scan on its own initiative, which is what the caller ruled out.
	if len(openPortsSlice) <= 1 && utils.TimesSwept == 1 && !bounds.Active.Enabled {
		sweptHostTcpSecond, sweptHostUdpSecond, secondSweepErr := sweepPorts()
		if secondSweepErr != nil {
			utils.ErrorMsg(fmt.Sprintf("Second port sweep failed: %v", secondSweepErr))
		} else {
			openPortsSliceSecondTry := utils.GetOpenPortsSlice(sweptHostTcpSecond, sweptHostUdpSecond)

			if len(openPortsSliceSecondTry) > len(openPortsSlice) {
				openPortsSlice = openPortsSliceSecondTry
				openPorts = utils.RemoveDuplicates(strings.Join(openPortsSliceSecondTry, ","))
				utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] More ports found in the second slow run for target '", target, "'.")
			} else {
				utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] No further ports were found in the second slow run for target '", target, "'.")
			}
		}
	}

	if len(openPorts) > 0 {
		utils.PrintCustomBiColourMsg("green", "cyan", "[+] Open ports for target '", target, "' : ", openPorts)
		if _, err := utils.WritePortsToFile(targetPath, openPorts, target); err != nil {
			utils.ErrorMsg(fmt.Sprintf("Failed to write ports to file: %v", err))
		}

		// Launch main aggressive nmap scan in parallel that covers all open ports found
		outFile := targetPath + "aggressive_scan"
		commands.CallFullAggressiveScan(target, openPorts, outFile, checks.OptVVerbose)
	} else {
		return explainNoOpenPorts(target)
	}

	// Run ports iterator with the open ports found if nmap only flag not passed
	if *checks.OptNmapOnly {
		return nil
	}
	utils.BaseDir = targetPath
	portsIterator.Run(openPortsSlice)

	return nil
}

// explainNoOpenPorts prints what each sweep actually saw and returns an error
// that carries the reading, rather than only reporting that nothing was found.
func explainNoOpenPorts(target string) error {
	outcomes := common.SweepOutcomes()
	for _, o := range outcomes {
		utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] ", o.Name, ": ", common.Diagnose(o))
	}

	reason := "no ports were found open"
	if len(outcomes) > 0 {
		reason += ": " + common.Diagnose(outcomes[len(outcomes)-1])
	}
	// Firewalls, rate limiters and fragile devices can make a live host look
	// empty, so an empty result is worth a second, gentler look before the
	// operator moves on.
	if common.LooksThrottled(outcomes) {
		utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] Probes to '", target, "' appear to have been dropped, which usually means a rate limiter or IPS rather than a closed host.")
	}
	utils.PrintCustomBiColourMsg("yellow", "cyan", "[!] No open ports found on '", target, "'. Before writing this host off, re-scan it more gently: '--gentle' for a polite timing profile, or '--rate <pps>' (e.g. '--rate 100') to cap the packet rate. The two cannot be combined. Use either when scanning sensitive or production infrastructure.")
	if path := common.SweepLogPath(); path != "" {
		utils.PrintCustomBiColourMsg("yellow", "cyan", "[*] nmap's warnings, host state and raw XML for each sweep are in ", path)
	}
	return fmt.Errorf("%s", reason)
}

// Wrapper of single target for multi-target
func multiTarget(targetsFile *string) {
	if !*checks.OptQuiet {
		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Using multi-targets file: '", *targetsFile, "'")
	}

	fileNameWithExtension := strings.Split(*targetsFile, "/")
	fileName := strings.Split(fileNameWithExtension[len(fileNameWithExtension)-1], ".")

	// Make base folder for the output
	targetsBaseFilePath := fmt.Sprintf("%s/%s", *checks.OptOutput, fileName[0])
	_, err := utils.CustomMkdir(targetsBaseFilePath)
	if err != nil {
		if *checks.OptVVerbose {
			utils.ErrorMsg(err)
		}
	}

	// Loop through the targets in the file
	targets, lines := utils.ReadTargetsFile(checks.OptTarget)
	if !*checks.OptQuiet {
		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Found ", fmt.Sprintf("%d", lines), " targets")
	}

	for i := 0; i < lines; i++ {
		// Reset visited flags for each new target to allow fresh enumeration
		utils.ResetVisitedFlags()

		target := targets[i]

		// Clean up trailing not alphanumeric characters in target
		target = strings.TrimFunc(target, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '.' && r != '-' && r != ':'
		})

		// Skip empty targets after sanitization
		if target == "" {
			utils.PrintCustomBiColourMsg("yellow", "red", "[!] Skipping empty target at line ", fmt.Sprint(i+1))
			continue
		}

		// Check if target is a CIDR IP range (IPv4 or IPv6)
		_, _, err := net.ParseCIDR(target)
		if err == nil {
			utils.PrintCustomBiColourMsg("red", "yellow", "[!] Target validation failed for '",target,"' : CIDR detected ")
			continue 
		}

		// Check if target have '/' char && valid netmask
		parts := strings.Split(target, "/")
		if len(parts) == 2 {
			// Check if netmask
			netmask := net.ParseIP(parts[1])
			if netmask != nil {
				utils.PrintCustomBiColourMsg("red", "yellow", "[!] Target validation failed for '",target,"' : netmask detected ")
				continue
			}
		}

		// Check if it's not already an IP address
		if net.ParseIP(target) == nil {
			// Try to resolve as hostname/URL
			if resolvedIP, err := utils.ResolveHostToIP(target); err == nil {
				utils.PrintCustomBiColourMsg("green", "cyan", "[+] Resolved hostname '", target, "' to IP: ", resolvedIP)
			} else {
				utils.PrintCustomBiColourMsg("red", "yellow", "[!] Failed to resolve hostname '", target, "': ", err.Error())
				continue
			}
		}

		// Launch enumeration for the target
		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Attacking target ", fmt.Sprint(i+1), " of ", fmt.Sprint(lines), ": ", target)
		err = singleTarget(target, targetsBaseFilePath)
		if err != nil {
			utils.PrintCustomBiColourMsg("red", "yellow", "[-] Aborting the rest of scans for host '", target, "': ", err.Error())
			continue
		}

		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Done! All well-known ports included in Enumeraga for '", target, "' were successfully parsed.")
	}
}
