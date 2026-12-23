#!/usr/bin/env python3
"""Organize Nmap XML evidence and optionally collect small, bounded TCP banners."""
import argparse
import csv
import datetime as dt
import html
import ipaddress
import json
from pathlib import Path
import socket
import xml.etree.ElementTree as ET


def parse_xml(paths):
    merged = {}
    scans = []
    for path in paths:
        root = ET.parse(path).getroot()
        finish = root.find('runstats/finished')
        scans.append({'file': str(path), 'command': root.get('args', ''),
                      'coverage': [node.attrib for node in root.findall('scaninfo')],
                      'finished': finish.attrib if finish is not None else {}})
        for host in root.findall('host'):
            addr = host.find("address[@addrtype='ipv4']")
            if addr is None:
                continue
            for port in host.findall('ports/port'):
                state = port.find('state')
                if state is None or state.get('state') not in ('open', 'open|filtered'):
                    continue
                service = port.find('service')
                attrs = service.attrib if service is not None else {}
                key = (addr.get('addr'), port.get('protocol'), int(port.get('portid')))
                row = merged.setdefault(key, {'ip': key[0], 'protocol': key[1], 'port': key[2],
                                             'state': state.get('state'), 'reason': '',
                                             'service': '', 'product': '', 'version': '',
                                             'extra': '', 'method': '', 'confidence': '',
                                             'banner': '', 'evidence': []})
                # A later version scan must not downgrade a definite open result.
                if state.get('state') == 'open':
                    row['state'] = 'open'
                row['reason'] = state.get('reason', row['reason'])
                for dest, src in [('service', 'name'), ('product', 'product'), ('version', 'version'),
                                  ('extra', 'extrainfo'), ('method', 'method'), ('confidence', 'conf')]:
                    if attrs.get(src):
                        row[dest] = attrs[src]
                row['evidence'].append(str(path))
    return sorted(merged.values(), key=lambda r: (r['ip'], r['protocol'], r['port'])), scans


def grab_banner(ip, port):
    """No authentication, shell commands, exploit payloads, or TLS analysis."""
    address = ipaddress.ip_address(ip)
    if not address.is_private or address.is_loopback or address.is_link_local:
        raise ValueError('Banner target must be a private lab address')
    # Only passive greeting services and one HTTP HEAD request are supported.
    if port not in (21, 22, 25, 80, 110, 143, 2121, 8000, 8080, 8180):
        return 'Not collected: outside the bounded banner allowlist'
    try:
        with socket.create_connection((ip, port), timeout=3) as sock:
            sock.settimeout(3)
            if port in (80, 8000, 8080, 8180):
                sock.sendall(f'HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n'.encode('ascii'))
            data = sock.recv(2048)
            return data.decode('utf-8', errors='replace').replace('\x00', '')
    except OSError as exc:
        return f'Collection unavailable: {type(exc).__name__}: {exc}'


def recommendation(row):
    if row['state'] != 'open':
        return ('Unconfirmed', 'Validate UDP service presence before assigning exposure priority.')
    if row['port'] in (23, 512, 513, 514, 1524, 5900, 6000, 6667, 6697):
        return ('High', 'Review remote access or command services; remove unnecessary listeners and restrict administration to trusted hosts.')
    if row['port'] in (21, 111, 139, 445, 2049, 3306, 5432, 3632):
        return ('High', 'Review file sharing, database or development service exposure; bind to required interfaces and allowlist intended clients.')
    if row['port'] in (80, 8000, 8080, 8180):
        return ('Medium', 'Inventory applications and admin pages; remove unused applications, maintain supported versions, and restrict administration.')
    return ('Medium', 'Confirm business need, restrict network reachability, and maintain a supported service version.')


def write_outputs(rows, scans, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for row in rows:
        row['priority'], row['recommendation'] = recommendation(row)
    (out / 'services.json').write_text(json.dumps({'services': rows, 'scans': scans}, indent=2), encoding='utf-8')
    fields = ['ip', 'protocol', 'port', 'state', 'service', 'product', 'version', 'extra',
              'method', 'confidence', 'reason', 'banner', 'priority', 'recommendation', 'evidence']
    with (out / 'services.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {key: '; '.join(value) if isinstance(value, list) else value for key, value in row.items()}
            # Keep untrusted service banners from becoming spreadsheet formulas.
            flat = {key: "'" + value if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')) else value
                    for key, value in flat.items()}
            writer.writerow(flat)
    esc = lambda value: str(value).replace('|', '\\|').replace('\r', '').replace('\n', '<br>')
    definite = [r for r in rows if r['state'] == 'open']
    ambiguous = [r for r in rows if r['state'] != 'open']
    lines = ['# Network Reconnaissance and Attack Surface Assessment', '',
             f"Generated: {dt.datetime.now(dt.timezone.utc).isoformat()}", '',
             f'Observed open endpoints: **{len(definite)}**. Ambiguous open|filtered endpoints: **{len(ambiguous)}**.', '',
             '## Scope and interpretation', '',
             'This report organizes the supplied scan evidence. Scope, topology, tool versions, and execution logs accompany it in the run directory. '
             'Priorities are exposure triage suggestions, not confirmed vulnerabilities or CVSS scores. '
             'A banner or version string does not prove a vulnerability. UDP open|filtered means Nmap could not distinguish an open port from filtering.', '',
             '## Service inventory', '',
             '| Host | Endpoint | State | Service | Product / version | Priority |',
             '|---|---|---|---|---|---|']
    for r in rows:
        lines.append('| ' + ' | '.join(esc(v) for v in (r['ip'], f"{r['port']}/{r['protocol']}", r['state'], r['service'],
                                                     ' '.join(filter(None, (r['product'], r['version'], r['extra']))), r['priority'])) + ' |')
    lines += ['', '## Recommendations and evidence', '']
    for r in rows:
        lines += [f"### {r['ip']}:{r['port']}/{r['protocol']} — {r['priority']}", '',
                  r['recommendation'], '', f"Detection: {esc(r['method']) or 'unspecified'}; confidence: {esc(r['confidence']) or 'unspecified'}; reason: {esc(r['reason'])}.", '',
                  'Evidence: ' + ', '.join(esc(p) for p in r['evidence']), '']
        if r['banner']:
            lines += ['Banner / collection outcome:', '', '```text', r['banner'].replace('```', "'''"), '```', '']
    lines += ['## Coverage and limitations', '',
              'TCP coverage is determined by the recorded scan command. UDP coverage is limited to the selected ports. '
              'No authentication, exploitation, password testing, or vulnerability scripts were performed. '
              'Discovery is limited to explicitly allowlisted lab VM addresses; it is not a census of every address in the subnet. '
              'DNS queries, when present, use the target lab DNS service only. '
              'False negatives remain possible due to packet loss, timeouts, service changes, and filtering.', '',
              '## Recorded scans', '']
    for scan in scans:
        lines += [f"- {scan['file']}: `{scan['command']}`; coverage: `{json.dumps(scan['coverage'])}`; completion: `{json.dumps(scan['finished'])}`"]
    lines += ['', '## References', '',
              '- [Nmap reference guide](https://nmap.org/book/man.html)',
              '- [Nmap host discovery](https://nmap.org/book/man-host-discovery.html)',
              '- [Nmap UDP scan interpretation](https://nmap.org/book/scan-methods-udp-scan.html)',
              '- [Rapid7 Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/)', '']
    markdown = '\n'.join(lines)
    (out / 'assessment.md').write_text(markdown, encoding='utf-8')
    e = lambda value: html.escape(str(value))
    table = ''.join('<tr>' + ''.join(f'<td>{e(r[k])}</td>' for k in
                                  ('ip', 'protocol', 'port', 'state', 'service', 'product', 'version', 'priority')) + '</tr>' for r in rows)
    scope_path = out / 'scope.json'
    scope = json.loads(scope_path.read_text(encoding='utf-8-sig')) if scope_path.exists() else {}
    page = '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CET332 — Network Reconnaissance Assessment</title><style>
:root{color-scheme:light}*{box-sizing:border-box}body{font:15px/1.6 system-ui,sans-serif;max-width:1160px;margin:auto;padding:44px 28px;color:#203242;background:#fff}
header{border-top:7px solid #a65c15;border-bottom:1px solid #ccd5dc;padding:25px 0}h1{font-size:34px;line-height:1.2;max-width:850px;margin:12px 0}h2{font-size:22px;color:#244f6b;margin-top:38px}h3{font-size:17px;margin:8px 0}.eyebrow{letter-spacing:.15em;font-size:12px;font-weight:700;color:#935313}.muted{color:#5c6c77}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:24px 0}.metric{padding:16px;border:1px solid #d7e0e5;border-radius:8px}.metric strong{font-size:30px;display:block;line-height:1.2;color:#244f6b}.notice{padding:14px 18px;background:#fff7ec;border-left:4px solid #a65c15}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:12px}td,th{padding:9px;border:1px solid #d4dee4;text-align:left;vertical-align:top}th{background:#eaf1f5}tr:nth-child(even){background:#f8fafb}pre,code{font:12px/1.5 ui-monospace,monospace}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f5f7;padding:13px;border-radius:5px}.finding{border:1px solid #d7e0e5;border-radius:7px;padding:18px;margin:15px 0;break-inside:avoid}a{color:#205a81}footer{margin-top:35px;border-top:1px solid #ccd5dc;padding-top:15px;font-size:12px}@media(max-width:650px){h1{font-size:26px}.metrics{grid-template-columns:1fr}}@media print{body{padding:0;font-size:10pt}h1{font-size:24pt}.finding{break-inside:avoid}.table-wrap{overflow:visible}a{color:inherit}h2{break-after:avoid}}
</style><header><div class="eyebrow">CET332 · PROJECT 1 · AUTHORIZED LABORATORY</div>
<h1>Network Reconnaissance and Attack Surface Assessment</h1>'''
    page += f'<p class="muted">Generated {e(dt.datetime.now(dt.timezone.utc).isoformat())}</p></header>'
    tcp_count = sum(r['protocol'] == 'tcp' for r in definite)
    udp_count = sum(r['protocol'] == 'udp' for r in definite)
    page += f'<div class="metrics"><div class="metric"><strong>{tcp_count}</strong>Confirmed open TCP endpoints</div><div class="metric"><strong>{udp_count}</strong>Confirmed open UDP endpoints</div><div class="metric"><strong>{len(ambiguous)}</strong>Ambiguous UDP / filtered observations</div></div>'
    page += '<h2>1. Executive assessment</h2><p>This assessment inventories services reachable from the Kali lab workstation. Review unnecessary remote administration, file sharing, database, development, and web listeners using the evidence below. Priorities are suggestions for exposure review; no vulnerability or exploitation has been confirmed.</p>'
    page += '<div class="notice"><strong>Interpretation:</strong> A version string does not establish vulnerability. UDP <code>open|filtered</code> is unconfirmed service exposure and is counted separately.</div>'
    page += '<h2>2. Scope and laboratory topology</h2>'
    if scope:
        page += '<table><tr><th>Scope field</th><th>Verified configuration</th></tr>'
        for key in ('lab_cidr', 'interface', 'target_ip', 'target_mac', 'authorized_target', 'excluded'):
            page += f'<tr><td>{e(key.replace("_", " ").title())}</td><td>{e(scope.get(key, "Not recorded"))}</td></tr>'
        page += '</table>'
    else:
        page += '<p>No scope file accompanied these XML files. Consult the original evidence owner before interpreting authorization or network isolation.</p>'
    page += '<pre>VMware Windows host (excluded from scanning)\n  └─ VMnet1 · host-only lab network\n       ├─ Kali · reconnaissance workstation\n       └─ Metasploitable 2 · sole service-enumeration target</pre>'
    page += '<p>Host discovery uses only the explicitly allowlisted VM addresses. The full-subnet census, physical LAN, Internet, Windows host, and unrelated VMs are excluded. Guest IPs and routes are recorded in <a href="environment.txt">environment.txt</a>; executed arguments and outcomes are in <a href="commands.jsonl">commands.jsonl</a>.</p>'
    page += '<h2>3. Method and measured coverage</h2><p>ARP host discovery, TCP ports 1–65535, light service/version detection on observed TCP listeners, and 15 selected UDP ports are followed by bounded socket/Netcat greetings and target-only DNS queries where applicable. Scan completion is checked before reporting success. No authentication, password testing, exploit payloads, or NSE vulnerability scripts are used.</p>'
    for scan in scans:
        page += f'<h3>{e(Path(scan["file"]).name)}</h3><pre>{e(scan["command"])}\nCoverage: {e(json.dumps(scan["coverage"]))}\nCompletion: {e(json.dumps(scan["finished"]))}</pre>'
    page += '<h2>4. Observed service inventory</h2><div class="table-wrap"><table><tr>' + ''.join(f'<th>{k}</th>' for k in ('Host', 'Protocol', 'Port', 'State', 'Service', 'Product', 'Version', 'Priority')) + '</tr>' + table + '</table></div>'
    page += '<p class="muted">Machine-readable versions: <a href="services.csv">services.csv</a> · <a href="services.json">services.json</a>. Port-table names are hints; a probed detection provides stronger identification evidence. Unreported closed or filtered ports remain in the original XML.</p>'
    page += '<h2>5. Prioritized review and recommendations</h2>'
    for r in rows:
        page += f'<article class="finding"><h3>{e(r["ip"])}:{r["port"]}/{e(r["protocol"])} · {e(r["service"])} · {e(r["priority"])}</h3><p>{e(r["recommendation"])}</p>'
        page += f'<p class="muted">State: {e(r["state"])}; reason: {e(r["reason"])}; identification method: {e(r["method"] or "unspecified")}; confidence: {e(r["confidence"] or "unspecified")}.</p><p>Evidence: '
        page += ', '.join(f'<a href="{e(Path(p).name)}">{e(Path(p).name)}</a>' for p in r['evidence']) + '</p>'
        if r['banner'] and not r['banner'].startswith('Not collected:'):
            page += '<pre>' + e(r['banner']) + '</pre>'
        page += '</article>'
    page += '<h2>6. Security considerations and limitations</h2><p>Keep the intentionally vulnerable target on the isolated lab network. Preserve recovery snapshots and original evidence. Document recommendations without altering training services during the measurement. Only selected UDP ports were examined; silent UDP services can remain ambiguous. Packet loss, filtering, timeouts, service changes, and version-detection exclusions can affect results. No authenticated configuration review or vulnerability validation was performed.</p><p>For systems intended for production, confirm service ownership and need, disable unnecessary listeners, restrict interfaces and clients, and maintain supported software. Repeat the same scoped inventory after approved hardening and compare results.</p>'
    page += '<h2>7. Evidence integrity and references</h2><p>Raw Nmap files, environment details, scope, command logs, banner observations, and generated inventories accompany this report. Verify the run files against <a href="SHA256SUMS.txt">SHA256SUMS.txt</a>. Screenshots supplement the raw evidence.</p><ul>'
    for title, url in [('Nmap reference guide', 'https://nmap.org/book/man.html'), ('Nmap host discovery', 'https://nmap.org/book/man-host-discovery.html'), ('Nmap UDP interpretation', 'https://nmap.org/book/scan-methods-udp-scan.html'), ('Rapid7 Metasploitable 2', 'https://docs.rapid7.com/metasploit/metasploitable-2/')]:
        page += f'<li><a href="{url}">{title}</a></li>'
    page += '</ul><footer>CET332 · Reconnaissance evidence and exposure triage · Print this page to PDF if required.</footer></html>'
    (out / 'assessment.html').write_text(page, encoding='utf-8')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--xml', nargs='+', required=True, type=Path)
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--banner-target', help='Explicit private lab IP; omit for offline parsing only')
    args = ap.parse_args()
    rows, scans = parse_xml(args.xml)
    if args.banner_target:
        ipaddress.IPv4Address(args.banner_target)
        for row in rows:
            if row['ip'] == args.banner_target and row['protocol'] == 'tcp' and row['state'] == 'open':
                row['banner'] = grab_banner(row['ip'], row['port'])
    write_outputs(rows, scans, args.out)
    print(f'Wrote {len(rows)} service observations to {args.out}')


if __name__ == '__main__':
    main()
