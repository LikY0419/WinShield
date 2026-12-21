import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winshield.guards.claude_policy import Exit, Resolver, dns_issue

class DnsEcsTests(unittest.TestCase):
    def test_ecs_split_subnet_no_trip(self):
        exits = (Exit(ip="48.47.17.16", country="US", asn="AS7922"),)
        samples = (Resolver(ip="8.8.8.8", country="US", asn="AS15169"),
                   Resolver(ip="23.148.204.0", country="US", asn="AS979", ecs=True))
        self.assertEqual(dns_issue(samples, exits, True,
                                   verified_public_dns=frozenset({"8.8.8.8"})), "")
    def test_domestic_resolver_still_trips(self):
        exits = (Exit(ip="48.47.17.16", country="US", asn="AS7922"),)
        samples = (Resolver(ip="114.114.114.114", country="CN", asn="AS4134"),)
        self.assertIn("DNS 高危", dns_issue(samples, exits, True))

if __name__ == "__main__":
    unittest.main()
