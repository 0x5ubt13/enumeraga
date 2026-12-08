package sweeps

import (
	"fmt"
	"time"

	"github.com/0x5ubt13/enumeraga/internal/scans/common"
	"github.com/Ullaakut/nmap/v3"
)

// udpSweepPorts is the fixed list both unbounded UDP sweeps probe. It is named so
// the run record reports what was actually requested rather than a second copy of
// the string that can drift from it.
const udpSweepPorts = "53,67,69,111,161,162,10161,10162,623,500,123,5060,514"

// UdpPortSweep runs a quick port sweep on UDP
func UdpPortSweep(target string, optVVerbose *bool) ([]nmap.Host, error) {
	ctx, cancel := common.CreateContext()
	defer cancel()

	// Equivalent to `nmap -sU -p111,161,162,10161,10162,623 --min-rate=300 --max-rate=1000 --privileged <target>`
	options := []nmap.Option{
		nmap.WithTargets(target),
		nmap.WithUDPScan(),
		nmap.WithPorts(udpSweepPorts),
		nmap.WithPrivileged(),
	}
	options = append(options, common.RateOptions(common.SweepRate)...)
	startedAt := time.Now()
	scanner, err := nmap.NewScanner(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("unable to create nmap scanner udpPortSweep: %s %w", target, err)
	}

	result, warnings, err := scanner.Run()
	if err := common.HandleScanResult(common.ScanRecord{
		Name:      "nmap UDP sweep",
		Target:    target,
		Ports:     udpSweepPorts,
		UDP:       true,
		StartedAt: startedAt,
		Scanner:   scanner,
		Sweep:     true,
	}, result, warnings, err, optVVerbose); err != nil {
		return nil, fmt.Errorf("unable to run nmap scan udpPortSweep: %w", err)
	}

	return result.Hosts, nil
}

// SlowerUdpPortSweep runs a slower port sweep on UDP
func SlowerUdpPortSweep(target string, optVVerbose *bool) ([]nmap.Host, error) {
	ctx, cancel := common.CreateContext()
	defer cancel()

	// Equivalent to `nmap -sU -p111,161,162,10161,10162,623 --min-rate=100 --max-rate=300 --privileged <target>`
	options := []nmap.Option{
		nmap.WithTargets(target),
		nmap.WithUDPScan(),
		nmap.WithPorts(udpSweepPorts),
		nmap.WithPrivileged(),
	}
	options = append(options, common.RateOptions(common.SlowSweepRate)...)
	startedAt := time.Now()
	scanner, err := nmap.NewScanner(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("unable to create nmap scanner udpPortSweep: %s %w", target, err)
	}

	result, warnings, err := scanner.Run()
	if err := common.HandleScanResult(common.ScanRecord{
		Name:      "nmap slower UDP sweep",
		Target:    target,
		Ports:     udpSweepPorts,
		UDP:       true,
		StartedAt: startedAt,
		Scanner:   scanner,
		Sweep:     true,
	}, result, warnings, err, optVVerbose); err != nil {
		return nil, fmt.Errorf("unable to run nmap scan udpPortSweep: %w", err)
	}

	return result.Hosts, nil
}
