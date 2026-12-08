<img src="img/Enumeraga-logo_transparent.png" align="left" width="130" height="130"/>

# Enumeraga - Hack your initial scans

[![Go Tests](https://github.com/0x5ubt13/enumeraga/actions/workflows/test.yml/badge.svg)](https://github.com/0x5ubt13/enumeraga/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/0x5ubt13/enumeraga.svg)](https://pkg.go.dev/github.com/0x5ubt13/enumeraga)
[![Go Version](https://img.shields.io/github/go-mod/go-version/0x5ubt13/enumeraga)](https://golang.org)
[![Latest Release](https://img.shields.io/github/v/release/0x5ubt13/enumeraga?sort=semver)](https://github.com/0x5ubt13/enumeraga/releases/latest)
![License](https://img.shields.io/github/license/0x5ubt13/enumeraga?color=blue)

Automatic multiprocess Linux CLI tool that aims for a quick enumeration wrapping pentesting tools. Scan your target in 20 seconds! This is an attempt to develop a rich tool that leverages the nice features Go has to offer. Now available in containerised versions for both infrastructure and cloud scanning!

![Enumeraga demo gif](./img/enumeraga_demo_gif_v0.1.4-beta.gif)

## Features

- **Fast parallel infrastructure scanning** - Runs multiple tools concurrently with configurable worker pool (default: 20 concurrent tools)
- **Smart protocol detection** - Groups ports by protocol and runs appropriate enumeration tools
- **Graceful shutdown** - Ctrl+C cleanly terminates all running tools, and the run exits 130 so its partial results are never mistaken for a finished scan
- **Configurable timeouts** - `-T/--timeout` caps every long-running tool (default: 10 minutes). On expiry the tool's whole process group is signalled INT, then TERM, then KILL, so it gets a chance to flush partial results before it is forced out
- **Broad protocol coverage** - Over eighty ports are routed to protocol-specific handlers, from the usual web, SMB, LDAP and database suspects to VNC, IRC, RTSP, Java RMI, iSCSI, IPP and the OT/ICS trio of Modbus, Siemens S7 and PROFINET
- **Bounded scans** - `--bounded`, `--ports`, `--rate`, `--concurrency` and `--max-runtime` give callers who must account for every packet a strict scan contract, recorded in a per-run `run.jsonl`
- **Progress tracking** - Real-time progress counter showing completed/total tools, plus a `progress.json` snapshot that the MCP server's `enumeraga_scan_status` polls
- **Docker support** - Containerised versions for both infrastructure and cloud scanning
- **Cloud scanning** - Supports the major Cloud Service Providers, plus Kubernetes via kubenumerate
- **Debian/Kali package** - `build-deb-package.sh` produces a `.deb` whose dependencies pull in the wrapped tools
- **MCP server** - [`mcp-server-enumeraga/`](mcp-server-enumeraga/README.md) lets an AI agent drive infra and cloud scans in sibling containers

## Wrapped Tools

### Infrastructure Scanning

| Category | Tools |
|----------|-------|
| **Port Scanning** | Nmap, plus the protocol-specific NSE scripts of every handler below |
| **Web Enumeration** | Nikto, Dirsearch, Ffuf, Gobuster, WPScan, WhatWeb, WafW00f, CeWL, Gowitness |
| **SMB/NetBIOS** | NetExec, SMBMap, Enum4linux-ng, Nmblookup, Nbtscan-unixwiz |
| **LDAP** | Ldapsearch |
| **SNMP** | SNMPWalk, Onesixtyone, Braa |
| **Database** | ODAT (Oracle), NetExec (MSSQL), OpenSSL `s_client` (PostgreSQL STARTTLS), Nmap `pgsql-brute` |
| **Remote Access** | SSH-Audit, Nmap `vnc-*` and `realvnc-auth-bypass` |
| **SSL/TLS** | Testssl |
| **OT/ICS** | Nmap `modbus-discover`, `s7-info`, `profinet-cm-lookup`; Metasploit `modbus_findunitid` |
| **Templates** | Nuclei: `http/` templates on web ports, and the `ftp`, `ssh`, `telnet`, `rdp`, `smb`, `mysql`, `oracle`, `postgresql` and `vnc` tags on theirs |
| **Other** | Metasploit (IPMI), Ident-user-enum, Responder-RunFinger, impacket-rpcdump, Rusers, Rwho, SIPPTS |
| **Brute Force (`-b`)** | Hydra (FTP, SSH, Telnet, MySQL, RDP, Tomcat manager), NetExec (SMB, MSSQL), Nmap `pgsql-brute` |

### Cloud Scanning

| Provider | Tools | Scan order |
|----------|-------|------------|
| **AWS** | ScoutSuite, Prowler, CloudFox, Nuclei | sequential |
| **Azure** | monkey365, ScoutSuite, Prowler, CloudFox, Nuclei | sequential |
| **GCP** | gcp_scanner, gcp-iam-brute, ScoutSuite, Prowler, CloudFox, Nuclei | sequential |
| **OCI** | ScoutSuite | sequential |
| **AliCloud** | ScoutSuite | sequential |
| **DigitalOcean** | ScoutSuite | sequential |
| **Kubernetes** | kubenumerate | — |

Tools run sequentially per provider to avoid cloud API rate limiting. Inventory tools run first (`gcp_scanner`, `monkey365`), then IAM permission testing (`gcp-iam-brute`), then compliance/misconfiguration scanners, and finally external template checks (Nuclei).

## Usage

### Enumeraga Infra

Give `enumeraga infra` either a single IP address or a file containing a list of IPs. Sit back, relax, and laugh maniacally while it handles all enumeration for you, going through every open port on your target on your behalf.

`enumeraga -h` on its own lists the two subcommands (`infra`/`i` and `cloud`/`c`); each has its own help:

    enumeraga infra -h

                                                            dev
    __________                                    ______________________ 
    ___  ____/__________  ________ __________________    |_  ____/__    |
    __  __/  __  __ \  / / /_  __ `__ \  _ \_  ___/_  /| |  / __ __  /| |
    _  /___  _  / / / /_/ /_  / / / / /  __/  /   _  ___ / /_/ / _  ___ |
    /_____/  /_/ /_/\__,_/ /_/ /_/ /_/\___//_/    /_/  |_\____/  /_/  |_|
                                by 0x5ubt13

    Usage: enumeraga infra [OPTIONS]

    Options:
    -b, --brute          Activate all fuzzing and bruteforce in the tool
    -g, --gentle         Throttle scans and tools for a gentler scan profile (not compatible with --rate or --concurrency)
    -h, --help           Display this help and exit
    -i, --install        Only try to install pre-requisite tools and exit
    -n, --nmap-only      Activate nmap scans only and ignore all other tools
    -o, --output DIR     Select a different base folder for output (default: /tmp/enumeraga_output)
    -p, --top-ports N    Run port sweep with nmap --top-ports=N
    -q, --quiet          Don't print the banner and decrease overall verbosity
    -r, --range CIDR     Specify a CIDR range to use tools for whole subnets
    -t, --target TARGET  Specify target single IP / List of IPs file (required)
    -T, --timeout MINS   Maximum time in minutes for long-running tools (default: 10)
    -V, --vv             Flood your terminal with plenty of verbosity!
        --bounded        Enforce a strict scan contract: single target, no port widening, no re-sweeps
        --ports SPEC     Scan exactly these ports, e.g. '80,443' or '80,U:53' (implies --bounded)
        --rate N         Cap requests/packets per second (implies --bounded; not compatible with --gentle)
        --concurrency N  Maximum simultaneous tool processes (implies --bounded)
        --max-runtime N  Wall-clock limit in seconds for the whole run (implies --bounded)
        --allow-multi-target       Permit a targets file or CIDR range under --bounded
        --allow-unthrottled-tools  Run tools that have no rate control instead of skipping them


    Examples:
     enumeraga infra -i
     enumeraga infra -bq -t 10.10.11.230
     enumeraga infra -V -r 10.129.121.0/24 -t 10.129.121.60
     enumeraga infra -t targets_file.txt -r 10.10.8.0/24


#### Examples

```bash
# Basic scan of a single target
sudo enumeraga infra -t 192.168.1.100

# Scan with brute force tools enabled
sudo enumeraga infra -t 192.168.1.100 -b

# Scan with verbose output
sudo enumeraga infra -t 192.168.1.100 -V

# Scan with 5-minute timeout for long-running tools
sudo enumeraga infra -t 192.168.1.100 -T 5

# Scan top 1000 ports only
sudo enumeraga infra -t 192.168.1.100 -p 1000

# Scan a CIDR range
sudo enumeraga infra -t 192.168.1.100 -r 192.168.1.0/24

# Scan multiple targets from a file
sudo enumeraga infra -t targets.txt

# Quiet mode (minimal output)
sudo enumeraga infra -t 192.168.1.100 -q
```

### Bounded scans

`--bounded` enforces a strict scan contract for callers that must guarantee what
their traffic did. It is implied by any of `--ports`, `--rate`, `--concurrency`
or `--max-runtime`, so bounds never have to be paired with a mode flag.

```bash
enumeraga infra -t ptp.ninja --ports 80,443 --rate 5 --concurrency 2 --max-runtime 900
```

Under `--bounded`:

- A targets file or a `-r` CIDR range is refused unless `--allow-multi-target` is passed.
- There is no second re-sweep, and the extra port normally added for OS fingerprinting
  is suppressed.
- Without `U:` entries in `--ports`, no UDP scan runs at all.
- The run stops at `--max-runtime` and exits **124**, having printed the results
  produced so far. Partial results are valid; they are not discarded.
- `--gentle` cannot be combined with `--rate` or `--concurrency`: it is itself a
  rate/concurrency preset, and passing it alongside either is rejected at startup
  with an error naming both flags.

`--rate` is requests per second for HTTP tools and packets per second for nmap.
Tools differ in what they can honour, and the end-of-run summary says which was
which rather than implying the cap applied uniformly:

| Behaviour | Tools |
|-----------|-------|
| Rate-capped directly | `nmap`, `ffuf`, `nikto`, `onesixtyone`, `fping`, `nuclei` |
| Thread-capped only (not a true rate) | `gobuster`, `dirsearch`, `hydra`, `wpscan`, `whatweb`, `netexec`, `crackmapexec`, `gowitness` |
| Roughly one request, run uncapped | `ldapsearch`, `showmount`, `nmblookup`, `nc`, `openssl`, `impacket-rpcdump`, `ssh-audit`, `rusers`, `rwho`, `ident-user-enum` |
| No throttle available — skipped under `--rate` | `cmseek`, `braa`, `snmpwalk`, `smbmap`, `enum4linux-ng`, `odat`, `cewl`, `wafw00f`, `msfconsole`, `nbtscan-unixwiz`, `responder-RunFinger`, `sippts`, `testssl` (also as `testssl.sh`) |

Pass `--allow-unthrottled-tools` to run the last group anyway. A tool with no
table entry is treated as unthrottled, so a newly added tool is skipped and
reported rather than quietly running uncapped. `testssl` is worth calling out: a
full TLS sweep is many hundreds of handshakes with no rate or delay control, so
under `--rate` it is skipped and the summary says so. A caller who wants TLS
coverage under a rate cap has to pass `--allow-unthrottled-tools`.

**What `--ports` does and does not guarantee.** Every nmap scan, and every tool
that takes a port as an argument, is confined to the ports named in `--ports`.
The port clusters that protocol handlers used to scan wholesale — SMB's
137/138/139/445, MSRPC's 135/593, R-services' 512/513/514, SNMP's
161/162/10161/10162 — are filtered down to whichever of those ports were
actually authorised, and `impacket-rpcdump` and `nuclei` (its SMB templates
target 445 specifically) only run against a port that is in scope.

Nmap scans are confined by protocol as well as by port number: a `T:`/`U:` prefix
is honoured, so `--ports U:53` produces no TCP probe of port 53 and the aggressive
scan, which is TCP, omits any port authorised only for UDP. Tools other than nmap
are held to the port numbers but not to the protocol, since most of them speak one
protocol by construction and take no protocol argument to constrain. Some tools
take no port argument at all, though — they connect to whatever port their
protocol implies, and `--ports` cannot constrain them. `nmblookup`,
`enum4linux-ng`, `netexec`, `smbmap`, `snmpwalk`, `showmount` and `ssh-audit`
all behave this way, and the list should not be assumed complete. So with
`--ports 445` the SMB tool suite may still reach port 139. A caller who needs
an absolute guarantee that nothing beyond the named ports is touched should
combine `--ports` with `-n`/`--nmap-only`, which runs nmap alone and skips the
tool suite entirely.

#### The run record

Every run writes `run.jsonl` into the output root — one JSON object per line, appended as the scan proceeds, so it can be read while a scan is still running. It exists for callers that must account for their own traffic: a scanner invoked as one approved executable makes many connections, so a record of what it launched is the only thing that lets an outer audit log and a packet capture be reconciled against each other.

Three kinds of line appear:

- `run`: exactly twice. The opening line carries the version, the target as given and the bounds verbatim, and is what a caller hashes against the request it approved. The closing line carries the target, the end timestamp, whether the wall-clock budget expired and the exit code the process is about to use. It always carries `target`, `deadline_exceeded` and `process_exit_code`, for infra and cloud runs alike.
- `tool`: one per external command launch, including every nmap invocation. It carries the argument vector, the timings, the artefact path, the terminal status and the real exit code, plus the signal where one was received.
- `probe`: one per in-process HTTP or HTTPS detection probe. These spawn no process, so they appear nowhere in the process table; without an entry they would be the one class of action reaching the target that leaves no local trace.

`argv` is recorded verbatim and is explicitly `null` for a probe, so a consumer can see that the action had no command line rather than inferring a gap. For nmap it is the vector taken from the library that builds it rather than a reconstruction, with the `-oX` pair the library appends at run time absent. A skipped tool records its reason and omits `exit_code` entirely, because nothing ran.

`status` and `exit_code` can legitimately disagree. Enumeraga treats `nikto`, `fping` and `ssh-audit` as completed despite their non-zero exits, because those tools do not exit cleanly by design; the record reports the status enumeraga acted on and the exit code the process actually returned, without normalising either to match the other. A `failed` status with no `exit_code` beside it means the launch never produced one — a refused exec rather than a tool that ran and failed.

Alongside it, the run keeps a small `progress.json` in the output root, replaced as tools start and finish, so that something outside the process can report how far a scan has got without reading logs. It holds the phase (`discovery`, `running`, `finished` or `failed`), the counts of completed, failed, skipped and total tools, whether that total is still provisional (it can grow a little after port discovery, for example when wpscan is added once WordPress is detected), the tools currently running, and the deadline and exit-code disposition. It is evidence of progress, not a record: each write replaces the last, and `run.jsonl` stays the account of what ran. The MCP server's `enumeraga_scan_status` tool reads it.

**Exit codes.** A run that completes exits 0, and one stopped by its `--max-runtime` budget exits 124 with valid partial results. One stopped by a signal (Ctrl+C, `docker stop`) exits **130**, for infra and cloud runs alike: its results are partial, so the closing `run` line carries `process_exit_code: 130` and `progress.json` ends in the `failed` phase rather than `finished`.

If the file cannot be written the scan continues with recording disabled, after one warning on stderr. A scan abandoned because a log file could not be opened is a worse outcome than a scan with no log, so the absence of `run.jsonl` means recording was disabled, not that nothing ran.

**The limit.** The record is self-reported. It is trustworthy because something else constrains it — a packet capture, if the caller has one. From the record alone, a scanner reporting honestly and a scanner reporting what it wants believed are indistinguishable.

For why these bounds exist, and the trade-offs taken to get there, see [the bounded scanning rationale](docs/bounded-scanning-rationale.md).

### Enumeraga Cloud

Give `enumeraga cloud` a CSP, and depending on which, a couple more parameters for it to go through your fave cloud enumeration tools. Just like enumeraga infra, sit back, relax, and laugh maniacally while it handles all enumeration for you, going through every relevant cloud tool on your behalf:

    enumeraga cloud -h

                                                            dev
    __________                                    ______________________ 
    ___  ____/__________  ________ __________________    |_  ____/__    |
    __  __/  __  __ \  / / /_  __ `__ \  _ \_  ___/_  /| |  / __ __  /| |
    _  /___  _  / / / /_/ /_  / / / / /  __/  /   _  ___ / /_/ / _  ___ |
    /_____/  /_/ /_/\__,_/ /_/ /_/ /_/\___//_/    /_/  |_\____/  /_/  |_|
                                by 0x5ubt13

    Usage: enumeraga cloud [OPTIONS] <provider>

    Cloud Providers:
      aws, amazon          Amazon Web Services
      azure, az            Microsoft Azure
      gcp, gcloud, g       Google Cloud Platform
      oci, oracle          Oracle Cloud Infrastructure
      aliyun, alibaba      Alibaba Cloud
      do, digitalocean     DigitalOcean
      k8s, kubernetes      Kubernetes

    Options:
      -c, --creds FILE         Path to credentials file (e.g. GCP service account JSON)
          --profile NAME       AWS profile from ~/.aws/credentials (AWS only; falls back to $AWS_PROFILE)
          --tenant ID          Azure Tenant ID (optional service principal auth; see note below)
          --client-id ID       Azure Client/App ID (optional service principal auth; see note below)
          --client-secret SEC  Azure Client Secret (optional service principal auth; see note below)
                               Azure: omit all three to scan unattended as your signed-in user
                               via 'az login' (ScoutSuite + Prowler). Supply all three to add a
                               service principal — required for monkey365's M365/Entra inventory.
          --project ID         GCP project ID for gcp_scanner and prowler (GCP only)
          --gcp-token FILE     Path to file containing a raw GCP OAuth2 access token (GCP only)
          --iam-brute-email EMAIL  Override service account email for gcp-iam-brute (GCP only)
          --no-iam-brute           Disable gcp-iam-brute permission enumeration (GCP only)
          --nuclei-url URL     Target URL for nuclei cloud/exposure template scan
      -s, --services LIST      Restrict the scan to these services, using Prowler's names (AWS and Azure only),
                               e.g. -s ec2,s3 or -s vm,storage. Tools that cannot be limited to them are skipped.
      -h, --help               Display this help and exit
      -o, --output DIR         Select a different base folder for output (default: /tmp/enumeraga_output)
      -q, --quiet              Don't print the banner and decrease overall verbosity
      -V, --vv                 Flood your terminal with plenty of verbosity!

    Examples:
     enumeraga cloud aws
     enumeraga cloud aws -s ec2,s3
     enumeraga cloud gcp --creds sa-key.json --project <project-id>
     enumeraga cloud azure --tenant <tenant-id> --client-id <app-id> --client-secret <secret>

#### Examples

```bash
# AWS — uses ~/.aws credentials (default profile, or $AWS_PROFILE)
enumeraga cloud aws

# AWS — a named profile from ~/.aws/credentials
enumeraga cloud aws --profile assessment

# AWS — only EC2 and S3 (Prowler's service names; see below)
enumeraga cloud aws -s ec2,s3

# Azure — unattended, as the user signed in with 'az login' (ScoutSuite + Prowler)
enumeraga cloud azure

# Azure — only virtual machines and storage accounts
enumeraga cloud azure -s vm,storage

# Azure — service principal (required for monkey365 full M365 + Entra ID coverage)
enumeraga cloud azure --tenant <tenant-id> --client-id <app-id> --client-secret <secret>

# GCP — Application Default Credentials (gcp-iam-brute runs automatically)
enumeraga cloud gcp

# GCP — service account key file with explicit project
enumeraga cloud gcp --creds /path/to/sa-key.json --project <project-id>

# GCP — override the service account email used by gcp-iam-brute
enumeraga cloud gcp --creds /path/to/sa-key.json --project <project-id> --iam-brute-email sa@project.iam.gserviceaccount.com

# GCP — skip gcp-iam-brute (e.g. if testIamPermissions is restricted by policy)
enumeraga cloud gcp --creds /path/to/sa-key.json --project <project-id> --no-iam-brute

# GCP — a raw OAuth2 access token instead of a key file
enumeraga cloud gcp --gcp-token /path/to/token.txt --project <project-id>

# Any provider — also run nuclei's cloud/exposure templates against a URL
enumeraga cloud aws --nuclei-url https://app.example.com

# Kubernetes — kubenumerate against the current kubeconfig context
enumeraga cloud k8s
```

#### Restricting a scan to specific services

`-s, --services` limits an AWS or Azure scan to the services you name, such as EC2 or Azure virtual machines. Give a comma-separated list, or repeat the flag:

```bash
enumeraga cloud aws -s ec2,s3
enumeraga cloud aws -s ec2 -s s3
enumeraga cloud azure -s vm,storage --tenant <tenant-id> --client-id <app-id> --client-secret <secret>
```

Names are Prowler's, because Prowler covers the most services: `prowler aws --list-services` and `prowler azure --list-services` print them. Matching ignores case. On Azure, ScoutSuite's names are accepted too (`virtualmachines` for `vm`, `storageaccounts` for `storage`, and so on). An unknown name stops the run before anything is scanned, and the error lists the valid names. `-s` is accepted for AWS and Azure only; any other provider is refused.

Each tool is either limited to the requested services or skipped. Nothing runs unrestricted. A skipped tool appears in the coverage summary as `not_applicable`, with the reason:

| Tool | How it is limited | Skipped when |
|---|---|---|
| Prowler | `--services <names>` | never: every valid name is one of Prowler's |
| ScoutSuite | `--services <names>`, using ScoutSuite's names (table below) | no requested service exists in ScoutSuite, e.g. `guardduty` or `aks` |
| CloudFox | one run per CloudFox command that stays within the requested services, each saved as `<command>.out`. On AWS, `--skip-admin-check` is added unless `iam` is requested, because the admin check simulates IAM policies | no command qualifies |
| Nuclei (Azure, with `--nuclei-url`) | `-t cloud/azure/<folder>/` per service | no template folder matches |
| aws-enumerator | `-services <names>`, in runs of at most 10, its limit | no requested service exists in aws-enumerator |
| PMapper | — | always: it reads IAM and the resource policies of S3, SNS, SQS, KMS and Secrets Manager, whatever is requested |
| monkey365 | — | always: its collection is not mapped to services |

ScoutSuite's Azure names that differ from Prowler's (on AWS, ScoutSuite's 27 services use the same names as Prowler):

| `-s` (Prowler) | ScoutSuite |
|---|---|
| `vm` | `virtualmachines` |
| `storage` | `storageaccounts` |
| `sqlserver` | `sqldatabase` |
| `mysql` | `mysqldatabase` |
| `postgresql` | `postgresqldatabase` |
| `app` | `appservice` |
| `monitor` | `loggingmonitoring` |
| `defender` | `securitycenter` |
| `entra` | `aad` |
| `iam` | `rbac` |

CloudFox has no service flag, so its per-service commands are the filter. A command runs only when every service whose inventory it lists was requested. Look-ups that only add detail to a resource it has already found don't count, such as an EC2 instance's IAM instance profile or a VM's NIC and public IP:

| Provider | CloudFox command | Needs |
|---|---|---|
| AWS | `instances`, `elastic-network-interfaces` | `ec2` |
| AWS | `ecs-tasks` | `ecs` and `ec2` |
| AWS | `eks`, `ecr`, `lambda`, `buckets`, `cloudformation`, `codebuild`, `sns`, `sqs`, `route53`, `orgs`, `ds` | `eks`, `ecr`, `awslambda`, `s3`, `cloudformation`, `codebuild`, `sns`, `sqs`, `route53`, `organizations`, `directoryservice` respectively |
| AWS | `filesystems` | `efs` and `fsx` |
| AWS | `databases` | `rds`, `redshift`, `dynamodb`, `documentdb` and `neptune`, because it also reports the DocumentDB and Neptune clusters the RDS API returns |
| AWS | `api-gw` | `apigateway` and `apigatewayv2` |
| AWS | `secrets` | `secretsmanager` and `ssm` |
| AWS | `principals`, `permissions`, `role-trusts`, `access-keys` | `iam` |
| Azure | `vms` | `vm` |
| Azure | `storage` | `storage` |
| Azure | `rbac` | `iam` and `entra`, because it lists every Entra user |

CloudFox's Azure commands need a subscription or tenant, just as `inventory` does. Nuclei's Azure template folders are `virtualmachines` (`vm`), `storageaccounts` (`storage`), `appservice` and `functions` (`app`), `monitor` and `activitylog` (`monitor`), `activedirectory` (`entra`), `accesscontrol` (`iam`), `securitycenter` (`defender`), `sql` (`sqlserver`), `apimanagement` (`apim`) and `search` (`aisearch`). The folders for `aiservices`, `aks`, `cosmosdb`, `keyvault`, `network` and `postgresql` have the same names as the services.

These translations were read from Prowler 5.50.0, ScoutSuite 5.14.0, CloudFox v2.0.5, aws-enumerator 9ff6976 and the nuclei-templates repository. They live in `internal/cloudservices`, and must be re-checked when any of those tools is upgraded.

## Installation

### Requirements

- Go 1.26 or later
- Linux (Kali recommended for tool availability)
- Root/sudo privileges (for nmap privileged scans)

### Build from source

```bash
git clone https://github.com/0x5ubt13/enumeraga.git
cd enumeraga
make build          # version-stamped, PIE, -trimpath, stripped
sudo ./enumeraga infra -h
```

`go build -o enumeraga main.go` also works; it just produces an unstamped binary that reports its version as `dev`.

### Debian / Kali package

On Kali, `build-deb-package.sh` installs the build prerequisites, builds the binary with `make build` and packages it. Only the `apt` step runs as root (via `sudo` if you are not already); the build itself is unprivileged.

```bash
./build-deb-package.sh
sudo apt install ../enumeraga_*.deb
```

The package's `Depends` pulls in the Kali-packaged tools the infrastructure scanner wraps (nmap, netexec, hydra, nikto, …), so a fresh machine needs nothing else for `enumeraga infra`. Cloud tools that have no Kali package (gcloud, Prowler, ScoutSuite, gcp-iam-brute) are not included. Set `KALI_BUILD_ALLOW_NONKALI=1` to try the build on another Debian derivative.

### Quick install (download latest release)

```bash
sudo mkdir -p /opt/enumeraga
sudo curl -L https://github.com/0x5ubt13/enumeraga/releases/latest/download/enumeraga -o /opt/enumeraga/enumeraga
sudo chmod +x /opt/enumeraga/enumeraga
sudo ln -s /opt/enumeraga/enumeraga /usr/bin/enumeraga
enumeraga -h
```

### Containerised version - Infrastructure Scanning

Build and run the infrastructure scanner in a container:

```bash
# Build the image
docker build -t gagarter/enumeraga_infra .

# ...Or use the latest built image on Dockerhub:
docker pull gagarter/enumeraga_infra

# Run against a single target
docker run --network host --cap-add NET_RAW -v ./output:/tmp/enumeraga_output gagarter/enumeraga_infra -t 192.168.1.99

# Run with bruteforce enabled
docker run --network host --cap-add NET_RAW -v ./output:/tmp/enumeraga_output gagarter/enumeraga_infra -t 192.168.1.99 -b

# Run against targets from a file
docker run --network host --cap-add NET_RAW -v ./output:/tmp/enumeraga_output -v ./targets.txt:/targets.txt gagarter/enumeraga_infra -t /targets.txt
```
**Note:** `--cap-add NET_RAW` is what nmap's privileged scans need. `NET_ADMIN` used to be granted alongside it and no longer is: it confers netfilter administration, which no scan performs, and withholding it means a container sharing another container's network namespace cannot alter the firewall rules confining it. The image strips nmap's own file capabilities to make that possible, so an image older than that change fails with exit 126 under these arguments rather than scanning less.

`--network host` is the **default**, not a requirement — it is simply the simplest way for a scan to reach a target on the local network. A scan whose traffic must cross a recording proxy or gateway instead joins that container's network namespace; through the MCP server that is the `network_mode` argument, and directly it is `--network container:<name-or-id>`.

#### M-series MacOS (ARM64)!

If you want all the goodies of Enumeraga without having to emulate an entire x86_64 virtual machine, I gotchu! Use this:

```bash
docker run --privileged --platform linux/amd64 --network host -v ./enumeraga_output:/tmp/enumeraga_output gagarter/enumeraga_infra -t 192.168.1.99
```

### Containerised version - Cloud Scanning

Build and run the cloud scanner in a container:

```bash
# Build the image (MUST run from repo root)
docker build -f internal/cloud/Dockerfile -t gagarter/enumeraga_cloud .

# ... Or use the latest built image on Dockerhub:
docker pull gagarter/enumeraga_cloud

# Run against AWS (mount AWS credentials)
docker run -v ~/.aws:/root/.aws -v ./output:/tmp/enumeraga_output gagarter/enumeraga_cloud aws

# Run against AWS, restricted to EC2 and S3
docker run -v ~/.aws:/root/.aws -v ./output:/tmp/enumeraga_output gagarter/enumeraga_cloud aws -s ec2,s3

# Run against Azure with ADC (mount Azure CLI session)
docker run -v ~/.azure:/root/.azure -v ./output:/tmp/enumeraga_output gagarter/enumeraga_cloud azure

# Run against Azure with a service principal (required for monkey365 full coverage)
docker run -v ./output:/tmp/enumeraga_output gagarter/enumeraga_cloud azure \
  --tenant <tenant-id> --client-id <app-id> --client-secret <secret>

# Run against GCP using Application Default Credentials
# IMPORTANT: you must run this on your host first, or the scan will fail at the auth pre-flight:
#   gcloud auth application-default login
# This writes ~/.config/gcloud/application_default_credentials.json, which is what ScoutSuite,
# Prowler, and CloudFox all require. gcloud auth login alone is NOT sufficient.
docker run -v ~/.config/gcloud:/root/.config/gcloud -v ./output:/tmp/enumeraga_output gagarter/enumeraga_cloud gcp

# Run against GCP with a service account key file
docker run -v ./sa-key.json:/creds/sa-key.json -v ./output:/tmp/enumeraga_output \
  gagarter/enumeraga_cloud gcp --creds /creds/sa-key.json

# Run against GCP with a service account key and explicit project ID
docker run -v ./sa-key.json:/creds/sa-key.json -v ./output:/tmp/enumeraga_output \
  gagarter/enumeraga_cloud gcp --creds /creds/sa-key.json --project <project-id>

# Run against GCP, skipping gcp-iam-brute
docker run -v ./sa-key.json:/creds/sa-key.json -v ./output:/tmp/enumeraga_output \
  gagarter/enumeraga_cloud gcp --creds /creds/sa-key.json --project <project-id> --no-iam-brute
```

**Key points for cloud scanning:**
- Mount the appropriate credentials directory for your target cloud provider
- Mount an output directory to persist scan results: `-v ./output:/tmp/enumeraga_output`
- Supports AWS, Azure, GCP, OCI, AliCloud, and DigitalOcean
- **Azure:** pass `--tenant`, `--client-id`, and `--client-secret` for service principal auth — required for [monkey365](https://github.com/silverhack/monkey365) to enumerate M365, Entra ID, Exchange Online, and SharePoint alongside Azure resources
- **GCP — ADC (mounted gcloud config):** before running, execute `gcloud auth application-default login` on your host. This writes `~/.config/gcloud/application_default_credentials.json`, which ScoutSuite, Prowler, and CloudFox all require. `gcloud auth login` alone is **not** sufficient — the scan will abort at the auth pre-flight if the ADC file is missing.
- **GCP — service account key:** pass `--creds /path/to/sa-key.json`; no ADC file needed.
- **GCP:** [gcp-iam-brute](https://github.com/hac01/gcp-iam-brute) runs automatically after `gcp_scanner` to actively test IAM permissions via the `testIamPermissions` API; use `--no-iam-brute` to disable it or `--iam-brute-email` to override the detected service account email
- **Azure — subscription scope reaches CloudFox as well as Prowler.** Set `AZURE_SUBSCRIPTION_ID` (the MCP server's `subscription` argument does this for you). CloudFox's Azure modules take their scope from the command line and refuse to run without one, so with no subscription and no `--tenant` the CloudFox step is skipped explicitly and named in the coverage summary rather than being attempted and lost.

#### How cloud tool results are reported

Cloud scanners are independent: one failing never stops the ones after it, and its failure never invalidates the output the others produced. Every tool's disposition is recorded and printed as a coverage summary at the end of the run, and written to the run record (`run.jsonl`) with its exact argument vector and exit code.

A tool's exit code alone cannot say what happened, so each is classified:

| Outcome | Meaning | Full coverage? |
|---|---|---|
| `completed` | ran cleanly | yes |
| `completed_with_findings` | ran fully and found problems — Prowler exits **3** for this | yes |
| `completed_partial_coverage` | ran and saved its report, but some checks could not be made — ScoutSuite exits **200** for this | no |
| `invalid_invocation` | the tool rejected its command line and scanned nothing | no |
| `unavailable` | the binary could not be executed | no |
| `not_applicable` | deliberately not run for this provider, or required scope was absent | no |
| `failed` | crashed, or ended before producing its report | no |

Two consequences worth knowing:

- **A non-zero exit code does not mean the reports are invalid.** Prowler exits 3 when its checks found failures; its JSON, CSV and HTML reports are already written and are kept. The scan is not a crash.
- **Azure read permissions limit ScoutSuite's coverage.** When the assessment identity cannot perform an action such as `Microsoft.Web/sites/config/list/action`, ScoutSuite records the error, still saves its report, and exits 200. Enumeraga reports this as partial coverage and preserves the underlying `AuthorizationFailed` messages in the tool's output file. It is a coverage limitation to resolve on the Azure side, not something enumeraga suppresses — and it is never reported as a clean run.

A scan in which any tool fell short is labelled **PARTIAL COVERAGE** in the summary, naming the tools involved. Full results from the other tools remain valid and are kept.

**CloudFox version.** The cloud image pins CloudFox to **v2.0.5** (`internal/cloud/Dockerfile`, mirrored by `CloudfoxPinnedVersion` in `internal/installer/github.go`; a test asserts the two agree). The pin exists because CloudFox takes its Azure scope from the command line: a release that renames those flags makes every Azure inventory run a no-op that still exits 0. Before raising it, check that `cloudfox azure inventory --help` still accepts `--subscription` and `--tenant`.

### Drive it from an AI agent (MCP server)

[`mcp-server-enumeraga/`](mcp-server-enumeraga/README.md) exposes `enumeraga_infra_scan`, `enumeraga_cloud_scan`, `enumeraga_scan_status`, `enumeraga_pull_images` and `enumeraga_check_docker` to any MCP client, running each scan in one of the containers above. A scan started with `detach: true` returns straight away with a `scan_id` (pulling the image in the background if it is missing), and `enumeraga_scan_status` reports its stage and progress by that ID or by results path, so a caller polls it instead of reading `docker logs`. Install it with pipx, pinned to a release tag so every machine runs the same server:

```bash
pipx install "git+https://github.com/0x5ubt13/enumeraga@v0.7.0-beta#subdirectory=mcp-server-enumeraga"
claude mcp add enumeraga -- mcp-server-enumeraga     # Claude Code; other clients in the server README
```

The server README covers the HTTP mode for shared or remote use (`docker compose up -d` in that directory), how results are mapped back to the host, and the scope arguments such as `subscription` for Azure.

## Flow chart

```mermaid
flowchart TD
    START([START]) --> INFRA_MODE & CLOUD_MODE

    %% ─────────────────────────────────────
    %% INFRA COLUMN
    %% ─────────────────────────────────────
    subgraph INFRA["infra"]
        direction TB
        INFRA_MODE(["enumeraga infra"])

        subgraph INFRA_CHECKS["Checks phase"]
            direction TB
            TOOL_CHECK{Missing tool?}
            INSTALL_TOOL([Install tool])
            MULTI{Multiple targets?}
            FOR_TARGET([For each target])
            SINGLE_IP{Single IP}

            TOOL_CHECK -- yes --> INSTALL_TOOL --> TOOL_CHECK
            TOOL_CHECK -- all ok --> MULTI
            MULTI -- yes --> FOR_TARGET --> SINGLE_IP
            MULTI -- no --> SINGLE_IP
        end

        subgraph INFRA_ENUM["Enumeration phase"]
            direction TB
            SWEEP([Sweep open ports])
            ALL_PORTS([All open ports\nNmap scan])
            PARSE([Parse open protocols])
            FOR_PROTO{For each protocol}
            PROTO_NMAP([Dedicated protocol\nNmap scan])
            PROTO_TOOLS([Run specific\nenumeration tools])
            INFRA_DONE([Finish in parallel])

            SWEEP --> ALL_PORTS & PARSE
            PARSE --> FOR_PROTO
            FOR_PROTO --> PROTO_NMAP & PROTO_TOOLS
            PROTO_NMAP & PROTO_TOOLS --> INFRA_DONE
        end

        INFRA_MODE --> INFRA_CHECKS
        SINGLE_IP --> INFRA_ENUM
    end

    %% ─────────────────────────────────────
    %% CLOUD COLUMN
    %% ─────────────────────────────────────
    subgraph CLOUD["cloud"]
        direction TB
        CLOUD_MODE(["enumeraga cloud"])

        subgraph CLOUD_CHECKS["Checks phase"]
            direction TB
            PROVIDER{Provider?}
            VALIDATE([Validate credentials])
            AUTH([Auth preflight\ngcloud / ADC / SP])

            PROVIDER --> VALIDATE --> AUTH
        end

        subgraph CLOUD_ENUM["Enumeration phase — sequential"]
            direction TB
            PSWITCH{Provider switch}

            subgraph GCP_PIPE["GCP"]
                direction TB
                GCP1([gcp_scanner\ninventory])
                GCP2([gcp-iam-brute\nIAM permissions])
                GCP3([ScoutSuite\ncompliance])
                GCP4([Prowler\nCIS checks])
                GCP5([CloudFox\ndeep enum])
                GCP6([Nuclei\nexternal checks])
                GCP1 --> GCP2 --> GCP3 --> GCP4 --> GCP5 --> GCP6
            end

            subgraph AZ_PIPE["Azure"]
                direction TB
                AZ1([monkey365\nM365 + Entra ID])
                AZ2([ScoutSuite\ncompliance])
                AZ3([Prowler\nCIS checks])
                AZ4([CloudFox\ndeep enum])
                AZ5([Nuclei\nexternal checks])
                AZ1 --> AZ2 --> AZ3 --> AZ4 --> AZ5
            end

            subgraph AWS_PIPE["AWS / other"]
                direction TB
                AWS1([ScoutSuite\ncompliance])
                AWS2([Prowler\nCIS checks])
                AWS3([CloudFox\ndeep enum])
                AWS4([Nuclei\nexternal checks])
                AWS1 --> AWS2 --> AWS3 --> AWS4
            end

            subgraph K8S_PIPE["k8s"]
                direction TB
                K8S1([kubenumerate])
            end

            PSWITCH -- GCP --> GCP_PIPE
            PSWITCH -- Azure --> AZ_PIPE
            PSWITCH -- AWS/other --> AWS_PIPE
            PSWITCH -- k8s --> K8S_PIPE

            OUTPUT([Write output reports])
            GCP_PIPE & AZ_PIPE & AWS_PIPE & K8S_PIPE --> OUTPUT
        end

        CLOUD_MODE --> CLOUD_CHECKS
        AUTH --> PSWITCH
    end
```

## Protocols Enumerated

Ports are grouped by protocol and handed to a dedicated handler. Anything not listed is service-detected, and probed as HTTP/HTTPS if it answers like a web server.

| Group | Protocol (ports) |
|-------|------------------|
| **File transfer** | FTP (20, 21), Rsync (873), NFS (2049), iSCSI (3260) |
| **Remote access** | SSH (22), Telnet (23), RDP (3389), WinRM (5985, 5986), VNC (5900-5903) |
| **Mail** | SMTP (25, 465, 587), IMAP (143, 993), POP3 (110, 995) |
| **Web** | HTTP (80, 8080), HTTPS (443), plus any other port that serves HTTP/HTTPS |
| **Windows / directory** | NetBIOS/SMB (137-139, 445), Kerberos (88), LDAP (389, 3268), LDAPS (636, 3269), MSRPC (135, 593) |
| **Databases** | MySQL (3306), PostgreSQL (5432, 5433), MSSQL (1433), Oracle TNS (1521-1529) |
| **OT / ICS** | Modbus (502), Siemens S7 (102), PROFINET (34964/UDP) |
| **Network services** | DNS (53), Finger (79), RPCbind (111), Ident (113), SNMP (161, 162, 10161, 10162/UDP), NTP (123/UDP), IPsec/IKE (500/UDP), IPMI (623/UDP), R-services (512-514), Webmin/NDMP (10000) |
| **Media / messaging** | SIP (5060), RTSP (554, 8554), IRC (194, 6660-6669, 7000), IPP/CUPS (631) |
| **Java** | RMI registry (1050, 1098, 1099) |

## Development

### Running Tests

```bash
# Quick tests
make test-short

# Full test suite
make test-verbose

# With coverage
make test-coverage

# Linting
golangci-lint run
```

### Project Structure

```
enumeraga/
├── main.go                    # Entry point
├── internal/
│   ├── bounds/               # Bounded-scan contract (--ports, --rate, ...)
│   ├── checks/               # CLI argument parsing
│   ├── cloud/                # Cloud scanning logic
│   ├── cloudScanner/         # Cloud provider handlers
│   ├── commands/             # Tool execution wrappers and process-group termination
│   ├── config/               # Configuration management
│   ├── dockerhygiene/        # Checks that the Dockerfiles keep their guarantees
│   ├── infra/                # Infrastructure scanning logic
│   ├── installer/            # Tool installation and consent prompts
│   ├── portsIterator/        # Port routing and protocol-specific handlers
│   ├── progress/             # progress.json snapshot writer
│   ├── runrecord/            # Per-run run.jsonl writer
│   ├── scans/                # Nmap wrapper functions
│   ├── types/                # Type definitions
│   └── utils/                # Shared utilities
├── debian/                    # Debian/Kali packaging
├── build-deb-package.sh       # Builds the .deb on Kali
├── mcp-server-enumeraga/      # MCP server that drives scans in containers
├── Dockerfile                 # Infrastructure container
└── internal/cloud/Dockerfile  # Cloud scanning container
```

## The motivation

Working as pentesters, or playing CTFs, or fiddling around with practice labs, we come across the same initial phases of recon and enumeration over and over again. Or how many times we have to spawn a new clean testing machine and reinstall everything? I thought it would be an amazing opportunity to practice my coding skills if I automated the installation process and the initial tools that I always run in new engagements. Then, after seeing the first results in Bash (if you're curious: [autoEnum](https://github.com/0x5ubt13/autoenum)), I liked what I had done, and I kept adding on more features, until the Bash script grew up so much that I started thinking: "what if I actually use Go and compile this to a binary? Would I be able to pull it off...?" And, well, I'm a sucker for a good challenge if learning is a joyful side effect.

## The name

Doing a casual search looking for my tool, I found out that the name "autoEnum" was already taken by a tool also written in Bash doing similar things developed years ago, so I decided to give my tool a different name. I thought of this version as the third iteration of the program, being the first one [autoNmap](https://github.com/0x5ubt13/myToolkit/tree/main/autoNmap), and the second one [autoEnum](https://github.com/0x5ubt13/autoenum).

The next name had to be some sort of third iteration. It was quite fun and creative trying to come up with a new name, and after brainstorming several possibilities, I tried Pokemon, but I could not think of cool name for a second "evolution" using "auto" as a prefix. It made sense borrowing from the spell naming convention of the Final Fantasy universe, which also includes a G in the third version of their spells, and so to honour the decision to use Go, and develop the third stage of a script that does automatic enumeration for you, `Enumeraga` was born.

## Disclaimer

This tool has to run as `root`, and despite my nickname, it's not precisely a subtle tool! Contrarily, it will create a ton of noise. Given its aggressive nature, please ensure you know what you're doing before launching it, and of course double-check you have absolute permission to enumerate your target(s).

## Similar tools out there

I am aware other enumeration tools exist, but this one aims to be very fast and concise. So far by the current testing times, Enumeraga is able to run its core logic in about 20 to 60 seconds per host, depending on the number of ports open.

Enumeraga's bottleneck is clearly identified at the port sweeping phase. Once that's out the way the rest of logic gets triggered almost instantly, grouping up several ports in their respective protocols and targeting protocols for enumeration instead.

If you have new ideas to implement in this tool or have any feedback please reach out!

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. For major changes, please open an issue first to discuss what you would like to change.

## To Do

- [x] Update flow chart to include the new Cloud enum flow
- [ ] Test thoroughly on various targets
- [ ] Release v1.0
- [ ] Add a flag to pass `vhosts` and functionality to use them
- [ ] Link each wrapped tool on README to their official repos
- [ ] Add more enumeration tools

Happy enumeration!
