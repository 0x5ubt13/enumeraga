package infra

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/0x5ubt13/enumeraga/internal/utils"
	"github.com/pborman/getopt/v2"
)

// Run performs the infra pre-flight checks and returns the number of targets when
// the target is a file of them.
//
// validateBounds is called immediately after the flags are parsed and before any
// other work. It carries the bound-flag validation, which lives in the caller
// because that is where the flags are declared; running it here rather than on
// return means a malformed --ports fails within milliseconds instead of after a
// tool-installation phase that can take minutes. It may be nil, in which case no
// bound validation is performed.
func Run(OptHelp, OptInstall, OptNmapOnly, OptQuiet, OptVVerbose *bool, OptOutput, OptTarget *string, OptTimeout *int, validateBounds func() error) (int, error) {
	// Parse optional infra arguments, getting rid of the 'infra' arg
	os.Args = os.Args[1:]
	getopt.Parse()
	if OptTimeout != nil {
		utils.ToolTimeout = *OptTimeout
	}

	// Bounds are validated before anything else happens: this is the parse that
	// actually populates the infra flags, so it is the earliest point at which
	// they can be read, and a startup error should be immediate for an automated
	// caller rather than arriving after tools have been installed.
	if validateBounds != nil {
		if err := validateBounds(); err != nil {
			utils.ErrorMsg(err.Error())
			return 0, err
		}
	}

	// Check 0: banner!
	if !*OptQuiet {
		utils.PrintBanner()
	}
	if utils.GentleMode && !*OptQuiet {
		utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] Gentle mode enabled: nmap timing T2 (polite), scan delay 400ms, maximum workers 2, tool start delay 750ms.")
		utils.PrintCustomBiColourMsg("cyan", "yellow", "[*] Gentle tool settings: ffuf rate 50/t=2, dirsearch t=2, gobuster t=5, hydra t=2, wpscan max-threads 1, whatweb aggression 1.")
	}

	if !*OptQuiet {
		fmt.Printf("\n%s%s%s\n", utils.Cyan("[*] ---------- "), utils.Green("Starting infra checks"), utils.Cyan(" ----------"))
	}

	// Check 1: Args passed fine?
	if len(os.Args) == 1 {
		utils.ErrorMsg("No arguments were provided.")
		printInfraUsage()
		utils.PrintInfraUsageExamples()
		return 0, fmt.Errorf("no arguments provided")
	}

	// Check 2: Help flag or nmap flag passed?
	if *OptHelp {
		if !*OptQuiet {
			fmt.Println(utils.Cyan("[*] Help flag detected. Aborting other checks and printing usage.\n"))
		}
		printInfraUsage()
		utils.PrintInfraUsageExamples()
		return 0, utils.ErrHelpRequested
	}

	if *OptNmapOnly {
		if !*OptQuiet {
			fmt.Println(utils.Cyan("[*] Nmap only flag detected. Aborting other functionality of Enumeraga and only launching nmap scans.\n"))
		}
	}

	// Check 3: I AM GROOT!!!!
	utils.CheckAdminPrivileges("infra")

	// Check 4: key tools exist in the system
	if !*OptQuiet && !*OptNmapOnly {
		fmt.Println(utils.Cyan("[*] Checking all tools are installed... "))
	}

	if !*OptNmapOnly {
		utils.InstallMissingTools('i', OptInstall)
	}

	if *OptInstall && !*OptNmapOnly {
		fmt.Println(utils.Green("[+] All pre-required tools have been installed! You're good to go! Run your first scan with enumeraga infra -t!"))
		return 0, utils.ErrInstallComplete
	}

	// Call check 5
	if err := checkFive(OptTarget); err != nil {
		return 0, err
	}

	// Call check 6
	checkSix(OptOutput, OptQuiet, OptVVerbose)

	// Check 7: Determine whether it is a single target or multi-target and return number of lines
	lines, err := checkSeven(OptTarget)
	return lines, err

	// End of checks
}

// printInfraUsage prints only the infra-relevant flags, not cloud flags
func printInfraUsage() {
	fmt.Println("Usage: enumeraga infra [OPTIONS]")
	fmt.Println("\nOptions:")
	fmt.Println("  -b, --brute          Activate all fuzzing and bruteforce in the tool")
	fmt.Println("  -g, --gentle         Throttle scans and tools for a gentler scan profile (not compatible with --rate or --concurrency)")
	fmt.Println("  -h, --help           Display this help and exit")
	fmt.Println("  -i, --install        Only try to install pre-requisite tools and exit")
	fmt.Println("  -n, --nmap-only      Activate nmap scans only and ignore all other tools")
	fmt.Println("  -o, --output DIR     Select a different base folder for output (default: /tmp/enumeraga_output)")
	fmt.Println("  -p, --top-ports N    Run port sweep with nmap --top-ports=N")
	fmt.Println("  -q, --quiet          Don't print the banner and decrease overall verbosity")
	fmt.Println("  -r, --range CIDR     Specify a CIDR range to use tools for whole subnets")
	fmt.Println("  -t, --target TARGET  Specify target single IP / List of IPs file (required)")
	fmt.Println("  -T, --timeout MINS   Maximum time in minutes for long-running tools (default: 10)")
	fmt.Println("  -V, --vv             Flood your terminal with plenty of verbosity!")
	fmt.Println("      --bounded        Enforce a strict scan contract: single target, no port widening, no re-sweeps")
	fmt.Println("      --ports SPEC     Scan exactly these ports, e.g. '80,443' or '80,U:53' (implies --bounded)")
	fmt.Println("      --rate N         Cap requests/packets per second (implies --bounded; not compatible with --gentle)")
	fmt.Println("      --concurrency N  Maximum simultaneous tool processes (implies --bounded)")
	fmt.Println("      --max-runtime N  Wall-clock limit in seconds for the whole run (implies --bounded)")
	fmt.Println("      --allow-multi-target       Permit a targets file or CIDR range under --bounded")
	fmt.Println("      --allow-unthrottled-tools  Run tools that have no rate control instead of skipping them")
	fmt.Println()
}

// checkFive ensures there's a valid target
func checkFive(OptTarget *string) error {
	if *OptTarget == "" {
		utils.ErrorMsg("You must provide an IP address or targets file with the flag -t to start the attack.")
		return fmt.Errorf("no target provided")
	}
	return nil
}

// checkSix ensures base output directory is correctly set and exists
func checkSix(OptOutput *string, OptQuiet, OptVVerbose *bool) {
	_, err := utils.CustomMkdir(*OptOutput)
	if err != nil {
		if *OptVVerbose {
			utils.ErrorMsg(err)
		}
	} else {
		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Directory ", *OptOutput, " created successfully")
	}
	if !*OptQuiet {
		utils.PrintCustomBiColourMsg("green", "yellow", "[+] Using '", *OptOutput, "' as base directory to save the ", "output ", "files")
	}
}

// checkSeven finishes this section by returning number of lines if multi-target or 0 if single-target
func checkSeven(OptTarget *string) (int, error) {

	// Check if target is a CIDR IP range (IPv4 or IPv6)
	_, _, err := net.ParseCIDR(*OptTarget)
	if err == nil {
		utils.ErrorMsg(fmt.Sprintf("Target validation failed: %s CIDR provided", *OptTarget))
		return 0, fmt.Errorf("target validation failed ")
	}

	// Check if target have '/' char && valid netmask
	parts := strings.Split(*OptTarget, "/")
	if len(parts) == 2 {
		// Check if netmask
		netmask := net.ParseIP(parts[1])
		if netmask != nil {
			utils.ErrorMsg(fmt.Sprintf("Target validation failed: %s netmask detected", netmask))
			return 0, fmt.Errorf("target validation failed ")
		}
	}

	// Check if it's a valid IP address (IPv4 or IPv6)
	targetInput := net.ParseIP(*OptTarget)
	if targetInput != nil {
		// Valid IP - single target mode
		return 0, nil
	}

	// Not a valid IP - try to resolve as hostname/URL
	resolvedIP, err := utils.ResolveHostToIP(*OptTarget)
	if err == nil {
		// Successfully resolved hostname to IP. Keep the hostname as the target:
		// web tools (nikto, whatweb, dirsearch, etc.) must send the correct Host
		// header so name-based virtual hosts are scanned as the user intended,
		// and TLS tools rely on the hostname for SNI. Resolution is used only to
		// confirm the target is reachable before proceeding.
		utils.PrintCustomBiColourMsg("green", "cyan", "[+] Resolved hostname '", *OptTarget, "' to IP: ", resolvedIP)
		return 0, nil
	}

	// Not a valid IP or hostname - assume it's a targets file
	// Validate file exists before attempting to read
	if err := utils.ValidateFilePath(*OptTarget); err != nil {
		utils.ErrorMsg(fmt.Sprintf("Target validation failed: %v", err))
		return 0, fmt.Errorf("target validation failed: %w", err)
	}

	// Multi-target. Check file exists and get lines
	_, totalLines := utils.ReadTargetsFile(OptTarget)
	return totalLines, nil
}
