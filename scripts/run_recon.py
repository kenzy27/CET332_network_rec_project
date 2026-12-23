#!/usr/bin/env python3
"""Run a bounded reconnaissance workflow inside the isolated Kali VMware guest."""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collect_services import parse_xml, grab_banner, write_outputs


def capture(argv):
    return subprocess.check_output(argv, text=True, timeout=20)


def verify_scan(path, target, expected_protocol, expected_count):
    root = ET.parse(path).getroot()
    finish = root.find('runstats/finished')
    hosts = [h for h in root.findall('host') if any(a.get('addr') == target for a in h.findall('address'))]
    coverage = root.find(f"scaninfo[@protocol='{expected_protocol}']")
    if finish is None or finish.get('exit') != 'success' or len(hosts) != 1:
        raise RuntimeError(f'Incomplete scan: {path}; preserve evidence and investigate')
    if hosts[0].get('timedout') == 'true' or hosts[0].find('ports') is None:
        raise RuntimeError(f'Target timed out or port evidence is absent: {path}')
    if coverage is None or int(coverage.get('numservices', '0')) != expected_count:
        raise RuntimeError(f'Unexpected scan coverage: {path}')


def validate(scope):
    network = ipaddress.IPv4Network(scope['lab_cidr'])
    if not network.is_private or network.prefixlen < 24:
        raise ValueError('Use one private lab subnet, /24 or smaller')
    target = ipaddress.IPv4Address(scope['target_ip'])
    if target not in network or target in (network.network_address, network.broadcast_address):
        raise ValueError('Target must be a host in the lab subnet')
    if not scope.get('isolation_verified'):
        raise ValueError('Verify VMware host-only adapters and set isolation_verified to true')
    iface = scope['interface']
    addresses = json.loads(capture(['ip', '-j', '-4', 'address', 'show', 'dev', iface]))
    local = [a['local'] for i in addresses for a in i.get('addr_info', []) if a.get('family') == 'inet']
    if not any(ipaddress.IPv4Address(a) in network for a in local) or str(target) in local:
        raise ValueError('Interface must be on the lab subnet and target must be a different VM')
    route = json.loads(capture(['ip', '-j', 'route', 'get', str(target)]))[0]
    if route.get('dev') != iface or 'gateway' in route:
        raise ValueError('Target must be directly on the selected lab interface')
    if json.loads(capture(['ip', '-j', '-4', 'route', 'show', 'default'])):
        raise ValueError('Remove external guest adapters/default routes before lab scanning')
    discovery = list(dict.fromkeys(local + [str(target)]))
    discovery = [a for a in discovery if ipaddress.IPv4Address(a) in network]
    return str(target), iface, discovery


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--scope', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SystemExit('Run with sudo inside the Kali VM')
    for tool in ('ip', 'nmap', 'dig', 'nc'):
        if not shutil.which(tool):
            raise SystemExit(f'Missing prerequisite: {tool}')
    scope = json.loads(args.scope.read_text(encoding='utf-8-sig'))
    target, iface, discovery = validate(scope)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'scope.json').write_text(json.dumps(scope, indent=2), encoding='utf-8')
    (out / 'environment.txt').write_text('\n'.join(capture(cmd) for cmd in
        (['date', '-u', '--iso-8601=seconds'], ['uname', '-a'], ['nmap', '--version'],
         ['python3', '--version'], ['ip', '-br', 'address'], ['ip', 'route'])), encoding='utf-8')
    log = out / 'commands.jsonl'

    def run(argv, name, timeout=1200, required=True):
        print('+ ' + ' '.join(argv), flush=True)
        start = dt.datetime.now(dt.timezone.utc).isoformat()
        try:
            result = subprocess.run(argv, input='', stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=timeout, check=False)
            code, content = result.returncode, result.stdout
        except subprocess.TimeoutExpired as exc:
            code = 124
            content = str(exc) + '\n' + (exc.stdout or b'').decode('utf-8', errors='replace')
        (out / f'{name}.txt').write_text(content, encoding='utf-8')
        with log.open('a', encoding='utf-8') as f:
            f.write(json.dumps({'started_utc': start, 'argv': argv, 'exit_code': code}) + '\n')
        if required and code:
            raise RuntimeError(f'{name} failed with {code}; see {out}')
        return content

    common = ['nmap', '-n', '-e', iface, '--reason']
    run(common + ['-sn', '-PR', '-oA', str(out / '01_discovery')] + discovery, '01_discovery_console')
    root = ET.parse(out / '01_discovery.xml').getroot()
    target_hosts = [h for h in root.findall('host') if any(a.get('addr') == target for a in h.findall('address'))]
    if len(target_hosts) != 1 or target_hosts[0].find('status').get('state') != 'up':
        raise RuntimeError('Allowlisted target was not discovered; no port scans were performed')
    actual_macs = [a.get('addr', '').lower() for a in target_hosts[0].findall("address[@addrtype='mac']")]
    if scope['target_mac'].lower() not in actual_macs:
        raise RuntimeError('Target MAC differs from VM inventory; no port scans were performed')
    run(common + ['-sS', '-p-', '-T3', '--max-rate', '500', '--max-retries', '2',
                  '--host-timeout', '20m', '-oA', str(out / '02_tcp_all')] + [target], '02_tcp_all_console', 1300)
    verify_scan(out / '02_tcp_all.xml', target, 'tcp', 65535)
    tcp_rows, _ = parse_xml([out / '02_tcp_all.xml'])
    ports = sorted({r['port'] for r in tcp_rows if r['state'] == 'open'})
    xmls = [out / '02_tcp_all.xml']
    if ports:
        run(common + ['-sV', '--version-light', '-p', ','.join(map(str, ports)), '-T3',
                      '--host-timeout', '10m', '-oA', str(out / '03_tcp_versions'), target], '03_tcp_versions_console', 650)
        verify_scan(out / '03_tcp_versions.xml', target, 'tcp', len(ports))
        xmls.append(out / '03_tcp_versions.xml')
    run(common + ['-sU', '-sV', '--version-light', '-p', '53,69,111,123,137,138,161,500,514,520,631,1434,1900,2049,5353',
                  '-T3', '--max-rate', '30', '--max-retries', '1', '--host-timeout', '8m',
                  '-oA', str(out / '04_udp_selected'), target], '04_udp_selected_console', 520)
    verify_scan(out / '04_udp_selected.xml', target, 'udp', 15)
    xmls.append(out / '04_udp_selected.xml')
    rows, scans = parse_xml(xmls)
    for row in rows:
        if row['protocol'] == 'tcp' and row['state'] == 'open':
            row['banner'] = grab_banner(target, row['port'])
    for port in (21, 22, 25):
        if port in ports:
            run(['nc', '-n', '-v', '-w', '3', target, str(port)], f'05_netcat_{port}', timeout=8, required=False)
    if any(r['port'] == 53 and r['state'] == 'open' for r in rows):
        run(['dig', '@' + target, '-x', target, '+time=2', '+tries=1', '+norecurse'], '06_dns_ptr', 10, False)
        run(['dig', '@' + target, 'version.bind', 'TXT', 'CH', '+time=2', '+tries=1', '+norecurse'], '06_dns_version', 10, False)
    else:
        (out / '06_dns_not_queried.txt').write_text('No confirmed DNS listener was observed; no external resolver was queried.\n', encoding='utf-8')
    write_outputs(rows, scans, out)
    manifest = []
    for path in sorted(out.iterdir()):
        if path.is_file():
            manifest.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}')
    (out / 'SHA256SUMS.txt').write_text('\n'.join(manifest) + '\n', encoding='utf-8')
    print(f'Completed. Open {out / "assessment.html"}', flush=True)


if __name__ == '__main__':
    main()
