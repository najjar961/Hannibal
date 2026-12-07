"""Real-target scan flags: ICMP-blocked hosts (HTB/prod) need -Pn, but a CIDR
sweep must not get it (that would mark every address up)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hannibal.commands import _with_structured_output, _targets_all_single
from hannibal.types import CommandSpec


def nmap(args, targets):
    return _with_structured_output(CommandSpec("nmap", args, targets))


class TestPnLogic(unittest.TestCase):
    def test_port_scan_single_host_gets_pn(self):
        self.assertIn("-Pn", nmap(["-p-"], ["10.129.165.56"]))

    def test_service_scan_gets_pn(self):
        self.assertIn("-Pn", nmap(["-sV"], ["10.129.165.56"]))

    def test_discovery_single_host_gets_pn(self):
        # a single ICMP-blocked host must still register as up
        self.assertIn("-Pn", nmap(["-sn"], ["10.129.165.56"]))

    def test_discovery_range_does_not_get_pn(self):
        # -Pn on a /24 sweep would mark all 256 addresses up — must not happen
        self.assertNotIn("-Pn", nmap(["-sn"], ["10.129.165.0/24"]))

    def test_pn_not_duplicated(self):
        out = nmap(["-p-", "-Pn"], ["10.129.165.56"])
        self.assertEqual(out.count("-Pn"), 1)

    def test_targets_all_single(self):
        self.assertTrue(_targets_all_single(["10.0.0.5"]))
        self.assertTrue(_targets_all_single(["10.0.0.5/32", "host.lab"]))
        self.assertFalse(_targets_all_single(["10.0.0.0/24"]))
        self.assertFalse(_targets_all_single([]))


if __name__ == "__main__":
    unittest.main()
