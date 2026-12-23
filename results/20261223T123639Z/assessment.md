# Network Reconnaissance and Attack Surface Assessment

Generated: 2026-12-23T12:40:33.629730+00:00

Observed open endpoints: **34**. Ambiguous open|filtered endpoints: **6**.

## Scope and interpretation

This report organizes the supplied scan evidence. Scope, topology, tool versions, and execution logs accompany it in the run directory. Priorities are exposure triage suggestions, not confirmed vulnerabilities or CVSS scores. A banner or version string does not prove a vulnerability. UDP open|filtered means Nmap could not distinguish an open port from filtering.

## Service inventory

| Host | Endpoint | State | Service | Product / version | Priority |
|---|---|---|---|---|---|
| 192.168.173.129 | 21/tcp | open | ftp | vsftpd 2.3.4 | High |
| 192.168.173.129 | 22/tcp | open | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 protocol 2.0 | Medium |
| 192.168.173.129 | 23/tcp | open | telnet | Linux telnetd | High |
| 192.168.173.129 | 25/tcp | open | smtp | Postfix smtpd | Medium |
| 192.168.173.129 | 53/tcp | open | domain | ISC BIND 9.4.2 | Medium |
| 192.168.173.129 | 80/tcp | open | http | Apache httpd 2.2.8 (Ubuntu) DAV/2 | Medium |
| 192.168.173.129 | 111/tcp | open | rpcbind |  | High |
| 192.168.173.129 | 139/tcp | open | netbios-ssn | Samba smbd 3.X - 4.X workgroup: WORKGROUP | High |
| 192.168.173.129 | 445/tcp | open | netbios-ssn | Samba smbd 3.X - 4.X workgroup: WORKGROUP | High |
| 192.168.173.129 | 512/tcp | open | exec | netkit-rsh rexecd | High |
| 192.168.173.129 | 513/tcp | open | login |  | High |
| 192.168.173.129 | 514/tcp | open | shell | Netkit rshd | High |
| 192.168.173.129 | 1099/tcp | open | java-rmi | GNU Classpath grmiregistry | Medium |
| 192.168.173.129 | 1524/tcp | open | bindshell | Metasploitable root shell | High |
| 192.168.173.129 | 2049/tcp | open | rpcbind |  | High |
| 192.168.173.129 | 2121/tcp | open | ftp | ProFTPD 1.3.1 | Medium |
| 192.168.173.129 | 3306/tcp | open | mysql | MySQL 5.0.51a-3ubuntu5 | High |
| 192.168.173.129 | 3632/tcp | open | distccd | distccd v1 (GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4) | High |
| 192.168.173.129 | 5432/tcp | open | postgresql | PostgreSQL DB 8.3.0 - 8.3.7 | High |
| 192.168.173.129 | 5900/tcp | open | vnc | VNC protocol 3.3 | High |
| 192.168.173.129 | 6000/tcp | open | X11 | access denied | High |
| 192.168.173.129 | 6667/tcp | open | irc | UnrealIRCd | High |
| 192.168.173.129 | 6697/tcp | open | irc | UnrealIRCd | High |
| 192.168.173.129 | 8009/tcp | open | ajp13 | Apache Jserv Protocol v1.3 | Medium |
| 192.168.173.129 | 8180/tcp | open |  |  | Medium |
| 192.168.173.129 | 8787/tcp | open | drb | Ruby DRb RMI Ruby 1.8; path /usr/lib/ruby/1.8/drb | Medium |
| 192.168.173.129 | 35014/tcp | open |  |  | Medium |
| 192.168.173.129 | 42907/tcp | open |  |  | Medium |
| 192.168.173.129 | 53839/tcp | open |  |  | Medium |
| 192.168.173.129 | 54873/tcp | open |  |  | Medium |
| 192.168.173.129 | 53/udp | open | domain | ISC BIND 9.4.2 | Medium |
| 192.168.173.129 | 69/udp | open\|filtered | tftp |  | Unconfirmed |
| 192.168.173.129 | 111/udp | open | rpcbind |  | High |
| 192.168.173.129 | 137/udp | open | netbios-ns | Microsoft Windows netbios-ns workgroup: WORKGROUP | Medium |
| 192.168.173.129 | 138/udp | open\|filtered | netbios-dgm |  | Unconfirmed |
| 192.168.173.129 | 514/udp | open\|filtered | syslog |  | Unconfirmed |
| 192.168.173.129 | 520/udp | open\|filtered | route |  | Unconfirmed |
| 192.168.173.129 | 1900/udp | open\|filtered | upnp |  | Unconfirmed |
| 192.168.173.129 | 2049/udp | open | rpcbind |  | High |
| 192.168.173.129 | 5353/udp | open\|filtered | zeroconf |  | Unconfirmed |

## Recommendations and evidence

### 192.168.173.129:21/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
220 (vsFTPd 2.3.4)

```

### 192.168.173.129:22/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1

```

### 192.168.173.129:23/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:25/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Collection unavailable: TimeoutError: timed out
```

### 192.168.173.129:53/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:80/tcp — Medium

Inventory applications and admin pages; remove unused applications, maintain supported versions, and restrict administration.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
HTTP/1.1 200 OK
Date: Mon, 21 Dec 2026 16:48:56 GMT
Server: Apache/2.2.8 (Ubuntu) DAV/2
X-Powered-By: PHP/5.2.4-2ubuntu5.10
Connection: close
Content-Type: text/html


```

### 192.168.173.129:111/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:139/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:445/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:512/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:513/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: table; confidence: 3; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:514/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:1099/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:1524/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:2049/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:2121/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Collection unavailable: TimeoutError: timed out
```

### 192.168.173.129:3306/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:3632/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:5432/tcp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:5900/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:6000/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:6667/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:6697/tcp — High

Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:8009/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:8180/tcp — Medium

Inventory applications and admin pages; remove unused applications, maintain supported versions, and restrict administration.

Detection: unspecified; confidence: unspecified; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
HTTP/1.1 200 OK
Server: Apache-Coyote/1.1
Content-Type: text/html;charset=ISO-8859-1
Date: Mon, 21 Dec 2026 16:48:59 GMT
Connection: close


```

### 192.168.173.129:8787/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:35014/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: unspecified; confidence: unspecified; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:42907/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: unspecified; confidence: unspecified; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:53839/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: unspecified; confidence: unspecified; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:54873/tcp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: unspecified; confidence: unspecified; reason: syn-ack.

Evidence: results/20261223T123639Z/02_tcp_all.xml, results/20261223T123639Z/03_tcp_versions.xml

Banner / collection outcome:

```text
Not collected: outside the bounded banner allowlist
```

### 192.168.173.129:53/udp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: udp-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:69/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:111/udp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: udp-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:137/udp — Medium

Confirm business need, restrict network reachability, and maintain a supported service version.

Detection: probed; confidence: 10; reason: udp-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:138/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:514/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:520/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:1900/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:2049/udp — High

Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.

Detection: probed; confidence: 10; reason: udp-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

### 192.168.173.129:5353/udp — Unconfirmed

Validate UDP service presence before assigning exposure priority.

Detection: table; confidence: 3; reason: no-response.

Evidence: results/20261223T123639Z/04_udp_selected.xml

## Coverage and limitations

TCP coverage is determined by the recorded scan command. UDP coverage is limited to the selected ports. No authentication, exploitation, password testing, or vulnerability scripts were performed. Discovery is limited to explicitly allowlisted lab VM addresses; it is not a census of every address in the subnet. DNS queries, when present, use the target lab DNS service only. False negatives remain possible due to packet loss, timeouts, service changes, and filtering.

## Recorded scans

- results/20261223T123639Z/02_tcp_all.xml: `/usr/lib/nmap/nmap -n -e eth0 --reason -sS -p- -T3 --max-rate 500 --max-retries 2 --host-timeout 20m -oA results/20261223T123639Z/02_tcp_all 192.168.173.129`; coverage: `[{"type": "syn", "protocol": "tcp", "numservices": "65535", "services": "1-65535"}]`; completion: `{"time": "1798029549", "timestr": "Wed Dec 23 14:39:09 2026", "summary": "Nmap done at Wed Dec 23 14:39:09 2026; 1 IP address (1 host up) scanned in 131.31 seconds", "elapsed": "131.31", "exit": "success"}`
- results/20261223T123639Z/03_tcp_versions.xml: `/usr/lib/nmap/nmap -n -e eth0 --reason -sV --version-light -p 21,22,23,25,53,80,111,139,445,512,513,514,1099,1524,2049,2121,3306,3632,5432,5900,6000,6667,6697,8009,8180,8787,35014,42907,53839,54873 -T3 --host-timeout 10m -oA results/20261223T123639Z/03_tcp_versions 192.168.173.129`; coverage: `[{"type": "syn", "protocol": "tcp", "numservices": "30", "services": "21-23,25,53,80,111,139,445,512-514,1099,1524,2049,2121,3306,3632,5432,5900,6000,6667,6697,8009,8180,8787,35014,42907,53839,54873"}]`; completion: `{"time": "1798029582", "timestr": "Wed Dec 23 14:39:42 2026", "summary": "Nmap done at Wed Dec 23 14:39:42 2026; 1 IP address (1 host up) scanned in 32.86 seconds", "elapsed": "32.86", "exit": "success"}`
- results/20261223T123639Z/04_udp_selected.xml: `/usr/lib/nmap/nmap -n -e eth0 --reason -sU -sV --version-light -p 53,69,111,123,137,138,161,500,514,520,631,1434,1900,2049,5353 -T3 --max-rate 30 --max-retries 1 --host-timeout 8m -oA results/20261223T123639Z/04_udp_selected 192.168.173.129`; coverage: `[{"type": "udp", "protocol": "udp", "numservices": "15", "services": "53,69,111,123,137-138,161,500,514,520,631,1434,1900,2049,5353"}]`; completion: `{"time": "1798029609", "timestr": "Wed Dec 23 14:40:09 2026", "summary": "Nmap done at Wed Dec 23 14:40:09 2026; 1 IP address (1 host up) scanned in 27.18 seconds", "elapsed": "27.18", "exit": "success"}`

## References

- [Nmap reference guide](https://nmap.org/book/man.html)
- [Nmap host discovery](https://nmap.org/book/man-host-discovery.html)
- [Nmap UDP scan interpretation](https://nmap.org/book/scan-methods-udp-scan.html)
- [Rapid7 Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/)
