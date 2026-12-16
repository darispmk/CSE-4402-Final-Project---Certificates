import unittest, json, base64
from unittest.mock import patch
from pathlib import Path
import dns.rdata, dns.resolver
import check_one as pilot
from certificate_parser import parse

class Tests(unittest.TestCase):
    def test_demo(self):
        rows=[json.loads(s) for s in Path('demo.jsonl').read_text().splitlines()]
        self.assertEqual([parse(base64.b64decode(r['der']))['validation']
                          for r in rows if 'der' in r],['DV','OV','EV','Unknown'])
    @patch('dns.resolver.resolve')
    def test_records(self, resolve):
        resolve.side_effect=[dns.resolver.NoAnswer(),[dns.rdata.from_text(1,'CAA','0 issue "ca.example"')],
                             [dns.rdata.from_text(1,'TLSA','3 1 1 '+'ab'*32)]]
        self.assertTrue(pilot.caa('www.site.example')['inherited'])
        self.assertEqual(pilot.lookup('_443._tcp.site.example','TLSA')['records'][0]['length'],32)
