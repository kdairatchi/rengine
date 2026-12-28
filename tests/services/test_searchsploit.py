"""Unit tests for shared.services.searchsploit.

No sqlmodel dependency — the pure helpers exercise directly, and
anything session-touching is deferred to the in-container test suite.
"""

from __future__ import annotations

import unittest

from shared.services import searchsploit


class ToPoc(unittest.TestCase):
    def test_well_formed_row_converts(self) -> None:
        poc = searchsploit._to_poc({
            "EDB-ID": "52269",
            "Title": "OpenSSH server (sshd) 9.8p1 - Race Condition",
            "Date_Added": "2025-04-22",
            "Path": "/usr/share/exploitdb/exploits/linux/remote/52269.c",
        })
        assert poc is not None
        self.assertEqual(poc["url"], "https://www.exploit-db.com/exploits/52269")
        self.assertEqual(poc["source"], searchsploit.SOURCE_TAG)
        self.assertEqual(poc["added_at"], "2025-04-22")
        self.assertTrue(poc["local_path"].endswith("52269.c"))
        self.assertIn("OpenSSH", poc["title"])

    def test_missing_edb_id_is_dropped(self) -> None:
        self.assertIsNone(searchsploit._to_poc({"Title": "x"}))

    def test_non_numeric_edb_id_is_dropped(self) -> None:
        self.assertIsNone(searchsploit._to_poc({"EDB-ID": "not-a-number"}))

    def test_title_control_chars_stripped(self) -> None:
        poc = searchsploit._to_poc({
            "EDB-ID": "100",
            "Title": "name\x00with\x07control",
        })
        assert poc is not None
        self.assertNotIn("\x00", poc["title"])
        self.assertNotIn("\x07", poc["title"])


class AppendUnique(unittest.TestCase):
    def test_new_poc_appended(self) -> None:
        existing = [{"url": "https://a", "source": "vulnx"}]
        new = [{"url": "https://b", "source": searchsploit.SOURCE_TAG}]
        merged, added = searchsploit._append_unique(existing, new)
        self.assertEqual(added, 1)
        self.assertEqual(len(merged), 2)

    def test_duplicate_url_skipped(self) -> None:
        existing = [{"url": "https://a", "source": "vulnx"}]
        new = [{"url": "https://a", "source": searchsploit.SOURCE_TAG}]
        merged, added = searchsploit._append_unique(existing, new)
        self.assertEqual(added, 0)
        self.assertEqual(len(merged), 1)
        # existing vulnx entry preserved, not overwritten by the dup
        self.assertEqual(merged[0]["source"], "vulnx")

    def test_cap_at_max(self) -> None:
        existing = [{"url": f"https://u{i}"} for i in range(searchsploit.MAX_POCS_PER_CVE)]
        new = [{"url": "https://new"}]
        merged, added = searchsploit._append_unique(existing, new)
        self.assertEqual(added, 0)
        self.assertEqual(len(merged), searchsploit.MAX_POCS_PER_CVE)


class LiveLookup(unittest.TestCase):
    """Hits the installed searchsploit binary. Skipped when absent."""

    def setUp(self) -> None:
        if not searchsploit.available():
            self.skipTest("searchsploit binary not installed")

    def test_known_cve_returns_rows(self) -> None:
        # CVE-2024-6387 (regreSSHion) has at least one published exploit.
        rows = searchsploit._lookup("CVE-2024-6387")
        self.assertIsInstance(rows, list)
        if rows:
            self.assertTrue(any(r.get("EDB-ID") for r in rows))

    def test_bogus_cve_returns_empty(self) -> None:
        # CVE from year 9999 can't exist; searchsploit returns no results.
        rows = searchsploit._lookup("CVE-9999-00001")
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
