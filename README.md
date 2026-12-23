# Network Reconnaissance and Attack Surface Assessment

CET332, Project 1 · VMware lab · 23 December 2026

Which network services could a Kali workstation reach on a single Metasploitable 2 virtual machine? This project uses Python to check the lab scope, organize Nmap observations, and produce a service inventory with recommendations for reducing unnecessary exposure.

**[Read the assessment](results/20261223T123639Z/assessment.md)** · [Browse the inventory](results/20261223T123639Z/services.csv) · [Review the evidence](results/20261223T123639Z/)

## Results

| Protocol | Ports checked | Open | Closed | Inconclusive |
| --- | ---: | ---: | ---: | ---: |
| TCP | 65,535 | 30 | 65,505 | 0 |
| UDP | 15 selected | 4 | 5 | 6 |

Kali confirmed **34 open endpoints** on one remote host. The report contains 40 rows because it also records six UDP observations classified as `open|filtered`. A service can use more than one endpoint. For example, DNS responded on both TCP and UDP port 53.

Three findings illustrate how to interpret the inventory.

- **Remote access.** Nmap labelled TCP 1524 as a command shell. That deserves immediate review. The assessment did not open a shell, attempt a login, or verify privileges.
- **Reachability and permissions.** The X11 service on TCP 6000 answered but denied access. A reachable service can still enforce access controls.
- **Identification confidence.** Nmap left TCP 8180 unnamed. A separate HTTP response advertised Apache-Coyote/1.1. The exact application remains unverified.

The first review should cover unnecessary remote administration services, followed by file sharing and databases. Restrict access to intended clients and remove unused services on production machines. The intentionally vulnerable lab image remained isolated for the exercise.

## Lab design

```text
VMware Workstation  /  VMnet1 host-only network
    Kali Linux                192.168.173.128    assessment workstation
    Metasploitable 2 Linux    192.168.173.129    sole service assessment target
```

The Windows host, physical LAN, Internet, and other VMs were outside scope. The program checked the local IPv4 route and compared the discovered MAC address with the target inventory. The host-only adapter configuration was checked separately in VMware.

## How the project works

1. [The main program](scripts/run_recon.py) checks the scope, tool availability and network configuration. It records the environment and confirms the target identity before service checks.
2. Nmap measures TCP and selected UDP ports. The program checks completion and coverage, then collects limited greetings and DNS responses from the lab target.
3. [The reporting module](scripts/collect_services.py) merges observations by IP address, protocol and port. It exports HTML, Markdown, CSV and JSON and assigns review priorities based on port and state.

The original lab used Kali Linux, Python 3.13.12, Nmap 7.99, Netcat, dig and iproute2. Both scripts use the Python standard library. The [example configuration](config/scope.example.json) leaves local target details unset and isolation unverified. Local settings and new run directories are excluded from Git.

## Review the saved run offline

Download the repository and open [assessment.html](results/20261223T123639Z/assessment.html) locally to follow its evidence links. The Markdown assessment renders directly on GitHub.

Run the five offline tests from the repository root with Python 3.

```sh
python3 -m unittest discover -s tests -v
```

The tests cover XML merging, handling of untrusted text, scope and route restrictions, banner limits and incomplete scan detection. They use local fixtures and mocked network operations.

## Evidence and limitations

The [saved run](results/20261223T123639Z/) includes the full set of 28 output files and a checksum manifest. The repository copy replaces guest home paths with repository paths, masks hardware identifiers and removes machine-specific names. The [SHA-256 manifest](results/20261223T123639Z/SHA256SUMS.txt) covers this edited copy. To check it, run `sha256sum -c SHA256SUMS.txt` from the results directory on Linux.

Only 15 UDP ports were tested. The [UDP log](results/20261223T123639Z/04_udp_selected.nmap) records a retry-limit warning. Two independent greeting reads timed out, and four high TCP ports remained unidentified. The review priorities describe what deserves attention. No vulnerability was validated or exploited.

See the Nmap documentation for [port states](https://nmap.org/book/man-port-scanning-basics.html) and [service identification](https://nmap.org/book/man-version-detection.html).
