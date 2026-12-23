import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(os.environ.get('CET332_SCRIPTS', Path(__file__).resolve().parents[1] / 'scripts'))
sys.path.insert(0, str(BASE))
import collect_services as collector
import run_recon as runner


class EvidenceTests(unittest.TestCase):
    def test_merge_and_untrusted_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            first = folder / 'tcp.xml'
            second = folder / 'udp.xml'
            first.write_text('''<nmaprun args="test fixture"><host><address addr="192.168.173.140" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="1.2" method="probed" conf="10"/></port><port protocol="tcp" portid="999"><state state="closed"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>''')
            second.write_text('''<nmaprun><host><address addr="192.168.173.140" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port><port protocol="udp" portid="22"><state state="open|filtered"/></port></ports></host></nmaprun>''')
            rows, scans = collector.parse_xml([first, second])
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]['product'], 'OpenSSH')
            self.assertEqual(rows[0]['version'], '1.2')
            self.assertEqual(rows[1]['state'], 'open|filtered')
            rows[0]['banner'] = '=FAKEFORMULA()<script>alert(1)</script>'
            collector.write_outputs(rows, scans, folder / 'report')
            self.assertIn("'=FAKEFORMULA()", (folder / 'report/services.csv').read_text(encoding='utf-8-sig'))
            self.assertNotIn('<script>alert', (folder / 'report/assessment.html').read_text(encoding='utf-8'))
            self.assertEqual(json.loads((folder / 'report/services.json').read_text())['services'][1]['priority'], 'Unconfirmed')

    def test_scope_rejects_public_and_unverified(self):
        for scope in ({'lab_cidr': '8.8.8.0/24'}, {'lab_cidr': '192.168.173.0/24', 'target_ip': '8.8.8.8'},
                      {'lab_cidr': '192.168.173.0/24', 'target_ip': '192.168.173.140', 'isolation_verified': False}):
            with self.assertRaises(ValueError):
                runner.validate(scope)

    def test_banner_does_not_contact_nonallowlisted_port(self):
        with patch('socket.create_connection') as connect:
            self.assertIn('Not collected', collector.grab_banner('192.168.173.140', 1524))
            connect.assert_not_called()

    def test_scan_timeout_is_never_treated_as_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            xml = Path(tmp) / 'partial.xml'
            xml.write_text('''<nmaprun><scaninfo protocol="tcp" numservices="65535"/><host timedout="true"><address addr="192.168.173.140" addrtype="ipv4"/><ports/></host><runstats><finished exit="success"/></runstats></nmaprun>''')
            with self.assertRaises(RuntimeError):
                runner.verify_scan(xml, '192.168.173.140', 'tcp', 65535)
            xml.write_text(xml.read_text().replace('timedout="true"', 'timedout="false"'))
            runner.verify_scan(xml, '192.168.173.140', 'tcp', 65535)

    def test_guest_default_route_blocks_scanning(self):
        scope = {'lab_cidr': '192.168.173.0/24', 'target_ip': '192.168.173.140',
                 'interface': 'eth0', 'isolation_verified': True}
        responses = [json.dumps([{'addr_info': [{'family': 'inet', 'local': '192.168.173.128'}]}]),
                     json.dumps([{'dev': 'eth0'}]), json.dumps([{'gateway': '1.2.3.4'}])]
        with patch.object(runner, 'capture', side_effect=responses):
            with self.assertRaises(ValueError):
                runner.validate(scope)


if __name__ == '__main__':
    unittest.main()
