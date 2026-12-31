#!/usr/bin/env python3
"""Offline checks of IP indicator confidence, expiry, and stable Suricata SIDs.

Run:
    python3 -m unittest discover -s tests/feeds -p 'test_*.py' -v
"""
import importlib.util
import json
import re
import tempfile
import base64
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
module_spec = importlib.util.spec_from_file_location("build_feeds", ROOT / "tools" / "build_feeds.py")
feeds = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(feeds)


def record(value, confidence="medium", review_by="2027-04-01", *,
           kind="ipv4", actor="A", context="one", reported="2026-10-01"):
    return {
        "value": value, "type": kind, "confidence": confidence,
        "review_by": review_by, "actor": actor, "context": context, "reported": reported,
        "source": "synthetic", "source_url": "https://example.invalid/source",
        "framework": "artex",
    }


class ActiveIndicatorTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.original_root = feeds.ROOT
        feeds.ROOT = Path(self.tempdir.name)

    def tearDown(self):
        feeds.ROOT = self.original_root
        self.tempdir.cleanup()

    def output(self, relative):
        return (feeds.ROOT / relative).read_text(encoding="utf-8")

    def test_expired_address_omitted_on_all_active_surfaces(self):
        good = record("192.0.2.101")
        expired = record("192.0.2.102", review_by="2026-08-29")
        feeds.plain_lists([good, expired], feeds.ROOT / "feeds")
        feeds.zeek_intel([good, expired], "artex")
        feeds.suricata_ip([good, expired], "artex")
        for path in (
            "feeds/ipv4.txt", "frameworks/artex/zeek/intel/artex.intel",
            "frameworks/artex/suricata/artex-ip.rules",
        ):
            body = self.output(path)
            self.assertIn(good["value"], body, path)
            self.assertNotIn(expired["value"], body, path)

    def test_suricata_datasets_hold_only_active_medium_and_high_rows(self):
        rows = [
            record("192.0.2.101"), record("192.0.2.102", review_by="2026-08-29"), record("192.0.2.103", confidence="low"),
            record("198.51.100.0/30"),
            record("Example-C2.com", kind="domain"), record("cdn.example-c2.net", kind="domain"), record("lookup-service.example", kind="domain", confidence="low"),
            record("update.pentagi.com", kind="domain"),
        ]
        counts = feeds.suricata_datasets(rows)
        decode = lambda path: [base64.b64decode(line).decode() for line in self.output(path).splitlines()]  # noqa: E731
        self.assertEqual(self.output("feeds/suricata/td-ipv4.lst").split(), ["192.0.2.101", "198.51.100.0", "198.51.100.1", "198.51.100.2", "198.51.100.3"])
        self.assertEqual(decode("feeds/suricata/td-domains.lst"), ["example-c2.com"])          # two labels: the name and everything under it
        self.assertEqual(decode("feeds/suricata/td-hosts.lst"), ["cdn.example-c2.net"])        # longer names are matched as written
        self.assertEqual(decode("feeds/suricata/td-services.lst"), ["update.pentagi.com"])    # a vendor service, kept apart
        self.assertEqual(counts, (5, 1, 1, 1))
        rules = self.output("feeds/suricata/agentic-datasets.rules")
        alerts = [line for line in rules.splitlines() if line.startswith("alert ")]
        self.assertEqual(len(alerts), 10)
        for line in alerts:
            if "td-services.lst" in line:
                self.assertIn("confidence Low", line)
                self.assertIn("classtype:policy-violation", line)
        inbound = next(line for line in alerts if "sid:3801071;" in line)
        self.assertIn("track by_src", inbound, "a sweep from one reported address must give one alert, not one per inside address")
        for value in ("192.0.2", "example", "pentagi"):
            self.assertNotIn(value, rules, "the rules must name the lists, never a value")

    def test_suricata_datasets_refuse_what_a_dataset_cannot_hold(self):
        with self.assertRaises(SystemExit):
            feeds.suricata_datasets([record("203.0.113.0/16")])
        with self.assertRaises(SystemExit):
            feeds.suricata_datasets([record("*.example-c2.com", kind="domain")])

    def test_deadline_inclusive_and_empty_deadline_allowed(self):
        self.assertTrue(feeds.active_ip(record("192.0.2.201", review_by=feeds.ACTIVE_AS_OF)))
        self.assertFalse(feeds.active_ip(record("192.0.2.202", review_by="2026-11-21")))
        self.assertTrue(feeds.active_ip(record("192.0.2.203", review_by="")))

    def test_low_confidence_address_left_out_of_suricata_rules(self):
        rows = [
            record("192.0.2.1", confidence="medium"),
            record("192.0.2.2", confidence="low"),
            record("192.0.2.3", confidence="high", review_by="2026-08-29"),
        ]
        feeds.suricata_ip(rows, "artex")
        alerts = [line for line in self.output(
            "frameworks/artex/suricata/artex-ip.rules"
        ).splitlines() if line.startswith("alert ip ")]
        self.assertEqual(len(alerts), 2)
        for line in alerts:
            self.assertIn(rows[0]["value"], line)
            self.assertIn("confidence Medium", line)
            self.assertIn("classtype:trojan-activity", line)
            self.assertNotIn(rows[1]["value"], line)
            self.assertNotIn(rows[-1]["value"], line)

    def test_group_of_only_low_confidence_addresses_reserves_its_sids(self):
        rows = [
            record("192.0.2.1", actor="A"),
            record("192.0.2.2", actor="B", confidence="low"),
            record("192.0.2.3", actor="C"),
        ]
        feeds.suricata_ip(rows, "artex")
        body = self.output("frameworks/artex/suricata/artex-ip.rules")
        ids = re.findall(r"\bsid:(\d+);", body)
        first = feeds.FRAMEWORKS["artex"]["sid"]
        self.assertEqual(ids, [str(first), str(first + 1),
                               str(first + 4), str(first + 5)])
        self.assertNotIn(rows[1]["value"], body)

    def test_expired_group_reserves_suricata_sids(self):
        rows = [
            record("192.0.2.1", actor="A"),
            record("192.0.2.2", actor="B", review_by="2026-08-29"),
            record("192.0.2.3", actor="C"),
        ]
        feeds.suricata_ip(rows, "artex")
        body = self.output("frameworks/artex/suricata/artex-ip.rules")
        ids = re.findall(r"\bsid:(\d+);", body)
        first = feeds.FRAMEWORKS["artex"]["sid"]
        self.assertEqual(ids, [str(first), str(first + 1),
                               str(first + 4), str(first + 5)])
        self.assertNotIn(rows[1]["value"], body)

    def test_low_confidence_domains_remain_context_only(self):
        row = record("api.example.invalid", confidence="low", kind="domain")
        feeds.plain_lists([row], feeds.ROOT / "feeds")
        feeds.zeek_intel([row], "artex")
        self.assertNotIn(row["value"], self.output("feeds/domains.txt"))
        self.assertIn("low:", self.output("frameworks/artex/zeek/intel/artex.intel"))

    def test_stix_file_path_matches_a_file_as_well_as_a_folder(self):
        # file_path rows include files such as /etc/legal, not only folders. A directory:path
        # pattern never matches a file object, so a file indicator has to name the file.
        rows = [
            record("/etc/legal", kind="file_path"),
            record(r"C:\ProgramData\dsn_line.txt", kind="file_path"),
            record("/opt/gh0st/", kind="file_path"),
        ]
        feeds.stix(rows)
        bundle = json.loads(self.output("feeds/stix2.1-bundle.json"))
        patterns = {o["name"]: o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(
            patterns["ARTEX file_path: /etc/legal"],
            "[(file:name = 'legal' AND file:parent_directory_ref.path = '/etc') OR directory:path = '/etc/legal']",
        )
        self.assertEqual(
            patterns[r"ARTEX file_path: C:\ProgramData\dsn_line.txt"],
            "[(file:name = 'dsn_line.txt' AND file:parent_directory_ref.path = 'C:\\\\ProgramData') OR directory:path = 'C:\\\\ProgramData\\\\dsn_line.txt']",
        )
        self.assertEqual(patterns["ARTEX file_path: /opt/gh0st/"], "[directory:path = '/opt/gh0st/']")

    def test_committed_stix_file_paths_are_not_only_directories(self):
        bundle = json.loads((self.original_root / "feeds" / "stix2.1-bundle.json").read_text(encoding="utf-8"))
        legal = next(o for o in bundle["objects"] if o.get("type") == "indicator" and o.get("name", "").endswith("file_path: /etc/legal"))
        self.assertIn("file:name = 'legal'", legal["pattern"])
        self.assertNotEqual(legal["pattern"], "[directory:path = '/etc/legal']")

    def test_stix_file_path_keeps_root_parent_directory(self):
        # A file directly under a root directory must keep its root separator as parent_directory_ref.path
        # rather than an empty string or bare drive letter.
        rows = [
            record("/osint_users.txt", kind="file_path"),
            record(r"C:\foo.txt", kind="file_path"),
            record(r"\foo.txt", kind="file_path"),
            record(r"\\server\share\file.txt", kind="file_path"),
        ]
        feeds.stix(rows)
        bundle = json.loads(self.output("feeds/stix2.1-bundle.json"))
        patterns = {o["name"]: o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(
            patterns["ARTEX file_path: /osint_users.txt"],
            "[(file:name = 'osint_users.txt' AND file:parent_directory_ref.path = '/') OR directory:path = '/osint_users.txt']",
        )
        self.assertEqual(
            patterns[r"ARTEX file_path: C:\foo.txt"],
            "[(file:name = 'foo.txt' AND file:parent_directory_ref.path = 'C:\\\\') OR directory:path = 'C:\\\\foo.txt']",
        )
        self.assertEqual(
            patterns[r"ARTEX file_path: \foo.txt"],
            "[(file:name = 'foo.txt' AND file:parent_directory_ref.path = '\\\\') OR directory:path = '\\\\foo.txt']",
        )
        self.assertEqual(
            patterns[r"ARTEX file_path: \\server\share\file.txt"],
            "[(file:name = 'file.txt' AND file:parent_directory_ref.path = '\\\\\\\\server\\\\share') OR directory:path = '\\\\\\\\server\\\\share\\\\file.txt']",
        )

    def test_committed_stix_file_paths_have_non_empty_parent(self):
        bundle = json.loads((self.original_root / "feeds" / "stix2.1-bundle.json").read_text(encoding="utf-8"))
        bad = [
            o["pattern"] for o in bundle["objects"]
            if o.get("type") == "indicator" and (
                "file:parent_directory_ref.path = ''" in o.get("pattern", "")
                or re.search(r"file:parent_directory_ref\.path = '[A-Za-z]:'", o.get("pattern", ""))
            )
        ]
        self.assertEqual(bad, [], "STIX file_path patterns must not have an empty or bare-drive parent directory")

    def test_stix_like_treats_underscore_as_a_literal(self):
        # STIX LIKE uses _ as a single-character wildcard. File names and URI fragments in the
        # indicators often contain underscores, so those must be escaped or the pattern matches
        # names such as hexstrikeXserver.py.
        rows = [
            record("hexstrike_server.py", kind="file_name"),
            record("zzz_nonexistent_abc.txt", kind="uri_string"),
            record("clpz_svc", kind="account_name"),
            record("Set-Cookie:%20pwn=1", kind="uri_string"),
            record("plain.php", kind="file_name"),
        ]
        feeds.stix(rows)
        bundle = json.loads(self.output("feeds/stix2.1-bundle.json"))
        patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(patterns, {
            r"[file:name LIKE 'hexstrike\_server.py%']",
            r"[url:value LIKE '%zzz\_nonexistent\_abc.txt%']",
            r"[user-account:account_login LIKE '%clpz\_svc%']",
            r"[url:value LIKE '%Set-Cookie:\%20pwn=1%']",
            r"[file:name LIKE 'plain.php%']",
        })

    def test_committed_stix_like_patterns_escape_underscores(self):
        bundle = json.loads((self.original_root / "feeds" / "stix2.1-bundle.json").read_text(encoding="utf-8"))
        bad = []
        for obj in bundle["objects"]:
            if obj.get("type") != "indicator" or " LIKE '" not in obj.get("pattern", ""):
                continue
            literal = obj["pattern"].split(" LIKE '", 1)[1][:-2]
            i = 0
            while i < len(literal):
                if literal[i] == "\\":
                    i += 2
                    continue
                if literal[i] in "_%":
                    # uri_string and account_name patterns wrap the value in % wildcards
                    if literal[i] == "%" and i in (0, len(literal) - 1):
                        i += 1
                        continue
                    bad.append(obj["pattern"])
                    break
                i += 1
        self.assertEqual(bad, [], "STIX LIKE patterns must escape _ and % in indicator values")

    def test_stix_cidr_range_uses_issubset_not_equality(self):
        # Equality on a range only matches the identical subnet string, so a host inside
        # 192.0.2.0/24 would never match. ISSUBSET matches the host; a single address keeps "=".
        rows = [
            record("192.0.2.0/24"),
            record("192.0.2.1"),
            record("2001:db8::/32", kind="ipv6"),
        ]
        feeds.stix(rows)
        bundle = json.loads(self.output("feeds/stix2.1-bundle.json"))
        patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(patterns, {
            "[ipv4-addr:value ISSUBSET '192.0.2.0/24']",
            "[ipv4-addr:value = '192.0.2.1']",
            "[ipv6-addr:value ISSUBSET '2001:db8::/32']",
        })

    def test_committed_stix_cidr_range_uses_issubset(self):
        bundle = json.loads((self.original_root / "feeds" / "stix2.1-bundle.json").read_text(encoding="utf-8"))
        ranged = [o["pattern"] for o in bundle["objects"] if o.get("type") == "indicator"
                  and ("ipv4-addr:value" in o.get("pattern", "") or "ipv6-addr:value" in o.get("pattern", ""))
                  and "/" in o["pattern"]]
        self.assertTrue(ranged, "the committed bundle should carry the 92.255.57.0/24 range")
        for pattern in ranged:
            self.assertIn(" ISSUBSET '", pattern)

    def test_stix_validity_ends_after_it_starts(self):
        # STIX 2.1 requires valid_until later than valid_from. An address can expire before it is reported (VPN exits
        # used on two days and published days later); its validity then ends on the review date, as in the feeds.
        rows = [
            record("192.0.2.1", reported="2026-10-21", review_by="2026-10-17"),
            record("192.0.2.2", reported="2026-10-21", review_by="2026-10-21"),
            record("192.0.2.3", reported="2026-10-21", review_by="2027-04-19"),
            record("192.0.2.4", reported="2026-10-21", review_by=""),
        ]
        feeds.stix(rows)
        bundle = json.loads(self.output("feeds/stix2.1-bundle.json"))
        validity = {o["pattern"]: (o["valid_from"], o.get("valid_until"))
                    for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(validity, {
            "[ipv4-addr:value = '192.0.2.1']": ("2026-10-16T00:00:00Z", "2026-10-17T00:00:00Z"),
            "[ipv4-addr:value = '192.0.2.2']": ("2026-10-20T00:00:00Z", "2026-10-21T00:00:00Z"),
            "[ipv4-addr:value = '192.0.2.3']": ("2026-10-21T00:00:00Z", "2027-04-19T00:00:00Z"),
            "[ipv4-addr:value = '192.0.2.4']": ("2026-10-21T00:00:00Z", None),
        })

    def test_committed_stix_bundle_has_valid_validity_windows(self):
        bundle = json.loads((self.original_root / "feeds" / "stix2.1-bundle.json").read_text(encoding="utf-8"))
        bad = [o["id"] for o in bundle["objects"] if o["type"] == "indicator"
               and "valid_until" in o and o["valid_until"] <= o["valid_from"]]
        self.assertEqual(bad, [], "STIX 2.1 indicators need valid_until later than valid_from")

    def test_release_snapshot_matches_waf_cutoff(self):
        signatures = (self.original_root / "waf" / "signatures.yaml").read_text(
            encoding="utf-8"
        )
        match = re.search(r'^as_of:\s*["\x27]?(\d{4}-\d{2}-\d{2})', signatures, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(feeds.ACTIVE_AS_OF, match.group(1))


if __name__ == "__main__":
    unittest.main()
