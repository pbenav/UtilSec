"""Unit tests for automatic HTTP 410 Gone management and crawler 404 handling."""

import curses
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.config import ConfigManager
from core.detector import AttackDetector
from core.gone_manager import GoneManager
from core.models import AttackEvent
from core.storage import StorageManager
from ui.tui import SentinelTUI


class FakeScreen:
    def __init__(self, height=30, width=110, keys=None):
        self.h = height
        self.w = width
        self._keys = list(keys or [])
        self.buf = [[" "] * width for _ in range(height)]

    def getmaxyx(self):
        return (self.h, self.w)

    def erase(self):
        self.buf = [[" "] * self.w for _ in range(self.h)]

    def attron(self, *a):
        pass

    def attroff(self, *a):
        pass

    def addstr(self, y, x, s, attr=0):
        if y < 0 or y >= self.h or x >= self.w:
            raise curses.error("out of bounds")
        for i, ch in enumerate(str(s)):
            if x + i >= self.w - 1:
                break
            if x + i >= 0:
                self.buf[y][x + i] = ch

    def refresh(self):
        pass

    def timeout(self, ms):
        pass

    def getch(self):
        if self._keys:
            return self._keys.pop(0)
        return ord("q")

    @property
    def text(self):
        return "\n".join("".join(row) for row in self.buf)


class TestGoneManager(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "gone_test.db")
        self.cfg_path = os.path.join(self.tmp_dir.name, "config.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(
                """{
                "log_file": "test.log",
                "dry_run": true,
                "auto_410_enabled": true,
                "auto_410_threshold": 2,
                "ignored_paths": ["/apps/preview"],
                "rules": [
                    {
                        "id": "bot_spam_a",
                        "name": "Parameter Injection & Bot Spam",
                        "pattern": "\\\\?a=[a-z0-9]{6,}",
                        "is_regex": true,
                        "critical": false,
                        "category": "spam",
                        "enabled": true
                    }
                ]
            }"""
            )
        self.config = ConfigManager(config_path=self.cfg_path)
        self.storage = StorageManager(db_path=self.db_path)
        self.detector = AttackDetector(config=self.config)
        self.gone_mgr = GoneManager(config=self.config, storage=self.storage, dry_run=True)

    def tearDown(self):
        self.storage.close()
        self.tmp_dir.cleanup()

    def test_crawler_spam_query_param_not_banned_and_promoted_to_410(self):
        raw = '66.249.68.160 - - [27/Dec/2026:10:00:00 +0100] "GET /?a=s3e1l0f7i2m HTTP/1.1" 404 196 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"'
        ev1, should_ban1, _ = self.detector.analyze_request("66.249.68.160", "GET", "/?a=s3e1l0f7i2m", 404, raw)
        self.assertFalse(should_ban1)
        self.assertIsNotNone(ev1)
        self.assertEqual(ev1.category, "bot_404")

        rule1, promoted1 = self.gone_mgr.record_bot_404("66.249.68.160", "/?a=s3e1l0f7i2m", ev1.matched_rule)
        self.assertIsNone(rule1)
        self.assertFalse(promoted1)

        ev2, should_ban2, _ = self.detector.analyze_request("66.249.68.160", "GET", "/?a=m2u3m1b0l1e", 404, raw)
        self.assertFalse(should_ban2)
        rule2, promoted2 = self.gone_mgr.record_bot_404("66.249.68.160", "/?a=m2u3m1b0l1e", ev2.matched_rule)
        self.assertTrue(promoted2)
        self.assertIsNotNone(rule2)
        self.assertEqual(rule2.rule_type, "query_param")
        self.assertEqual(rule2.pattern, "a")
        self.assertEqual(rule2.status, "SIMULATED")

    def test_crawler_nonexistent_prefix_promoted_and_persisted(self):
        raw = '66.249.68.6 - - [27/Dec/2026:10:00:00 +0100] "GET /shops/caimacam/foo HTTP/1.1" 404 196 "-" "Googlebot/2.1"'
        ev1, ban1, _ = self.detector.analyze_request("66.249.68.6", "GET", "/shops/caimacam/foo", 404, raw)
        self.assertFalse(ban1)
        self.assertEqual(ev1.category, "bot_404")
        self.gone_mgr.record_bot_404("66.249.68.6", "/shops/caimacam/foo", ev1.matched_rule)

        ev2, ban2, _ = self.detector.analyze_request("66.249.68.6", "GET", "/shops/caimacam/bar", 404, raw)
        self.assertFalse(ban2)
        rule, promoted = self.gone_mgr.record_bot_404("66.249.68.6", "/shops/caimacam/bar", ev2.matched_rule)
        self.assertTrue(promoted)
        self.assertEqual(rule.rule_type, "prefix")
        self.assertEqual(rule.pattern, "/shops/caimacam")

        # Reload from SQLite
        reloaded = GoneManager(config=self.config, storage=self.storage, dry_run=True)
        self.assertEqual(len(reloaded.get_rules_list()), 1)
        self.assertEqual(reloaded.get_rules_list()[0].pattern, "/shops/caimacam")

    def test_exempts_safe_urls_and_previously_200_urls(self):
        self.gone_mgr.record_ok_url("/valid-page")
        for url in ["/robots.txt", "/logo.png", "/apps/preview/123", "/valid-page"]:
            for _ in range(3):
                rule, promoted = self.gone_mgr.record_bot_404("66.249.68.1", url, "Bot 404")
                self.assertIsNone(rule)
                self.assertFalse(promoted)

    def test_410_served_tracked_and_apache_snippet_generated(self):
        self.gone_mgr.add_manual_rule("query_param", "a", "Spam param ?a=")
        self.gone_mgr.add_manual_rule("prefix", "/shops/caimacam", "Residual spam")
        self.gone_mgr.add_manual_rule("exact", "/old-spam.html", "Old spam")

        snippet = self.gone_mgr.generate_apache_snippet()
        self.assertIn("RewriteCond %{QUERY_STRING} (^|&)a= [NC]", snippet)
        self.assertIn("RewriteCond %{REQUEST_URI} ^/shops/caimacam(/|$) [NC]", snippet)
        self.assertIn("RewriteCond %{REQUEST_URI} ^/old\\-spam\\.html$ [NC]", snippet)
        self.assertIn("RewriteRule ^ - [G,L]", snippet)

        nginx_snippet = self.gone_mgr.generate_nginx_snippet()
        self.assertIn('if ($arg_a != "") {', nginx_snippet)
        self.assertIn("location ~* ^/shops/caimacam(/|$) {", nginx_snippet)
        self.assertIn("location = /old-spam.html {", nginx_snippet)
        self.assertIn("return 410;", nginx_snippet)

        raw = '66.249.68.160 - - [27/Dec/2026:10:05:00 +0100] "GET /?a=xyz12345 HTTP/1.1" 410 210 "-" "Googlebot/2.1"'
        ev, should_ban, _ = self.detector.analyze_request("66.249.68.160", "GET", "/?a=xyz12345", 410, raw)
        self.assertFalse(should_ban)
        self.assertEqual(self.detector.total_410s, 1)
        self.assertEqual(ev.category, "gone_served")

        matched = self.gone_mgr.record_410_served("/?a=xyz12345")
        self.assertIsNotNone(matched)
        self.assertEqual(matched.hits, 1)

    def test_tui_displays_410_stats_and_modal(self):
        self.gone_mgr.add_manual_rule("query_param", "a", "Spam param ?a=")
        fw = MagicMock()
        fw.dry_run = True
        fw.active_backend = "dry-run"
        fw.get_active_bans_list.return_value = []
        wm = MagicMock()
        wm.watchers = {}
        wm.total_lines_per_sec = 0.0

        tui = SentinelTUI(
            config=self.config,
            detector=self.detector,
            firewall=fw,
            watcher_manager=wm,
            storage=self.storage,
            gone_manager=self.gone_mgr,
        )
        tui.add_attack_event(AttackEvent(
            ip="66.249.68.160", method="GET", url="/?a=xyz",
            status_code=410, matched_rule="HTTP 410 Gone Served", category="gone_served",
        ))

        with patch("curses.color_pair", return_value=0):
            screen = FakeScreen(30, 120)
            tui._draw_dashboard(screen, 30, 120)
            self.assertIn("[410: 1", screen.text)
            self.assertIn("[G]410", screen.text)

            modal_screen = FakeScreen(30, 120, keys=[ord("q")])
            tui._handle_key(modal_screen, ord("g"))
            self.assertIn("HTTP 410 GONE MANAGER", modal_screen.text)
            self.assertIn("query_param", modal_screen.text)


if __name__ == "__main__":
    unittest.main()
