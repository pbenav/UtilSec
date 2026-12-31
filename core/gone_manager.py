"""Automatic HTTP 410 Gone manager for bot 404s and residual SEO spam URLs."""

import collections
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from core.models import GoneRule

logger = logging.getLogger("UtilSec.GoneManager")

_STATIC_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico",
    ".css", ".js", ".svg", ".woff", ".woff2", ".ttf", ".map",
)
_SAFE_CRAWLER_PATHS = ("/", "/robots.txt", "/sitemap.xml", "/ads.txt", "/favicon.ico")
_MAX_OK_URLS = 10_000


class GoneManager:
    """Tracks bot 404 / spam URLs, promotes them to 410 Gone rules, and syncs Apache mod_rewrite."""

    def __init__(self, config, storage=None, dry_run: bool = True) -> None:
        self.config = config
        self.storage = storage
        self.dry_run = dry_run
        self._lock = threading.RLock()
        self.rules: Dict[str, GoneRule] = {}  # key: f"{rule_type}:{pattern}"
        self._candidate_hits: Dict[str, int] = collections.defaultdict(int)
        self._ok_urls: collections.deque = collections.deque(maxlen=_MAX_OK_URLS)
        self._ok_url_set: set = set()
        self.last_sync_status: str = "Sin sincronizar"

        if self.storage:
            try:
                for rule in self.storage.load_gone_rules():
                    self.rules[self._rule_key(rule.rule_type, rule.pattern)] = rule
            except Exception as exc:
                logger.warning("Failed to load gone_rules from storage: %s", exc)

    @staticmethod
    def _rule_key(rule_type: str, pattern: str) -> str:
        return f"{rule_type}:{pattern}"

    def record_ok_url(self, url: str) -> None:
        """Remember URLs that returned 200/301/302 so they are never auto-marked 410 Gone."""
        path = (urlparse(url).path or "/").lower()
        with self._lock:
            if path in self._ok_url_set:
                return
            if len(self._ok_urls) == _MAX_OK_URLS:
                oldest = self._ok_urls.popleft()
                self._ok_url_set.discard(oldest)
            self._ok_urls.append(path)
            self._ok_url_set.add(path)

    def _is_safe_exempt_url(self, url: str) -> bool:
        parsed = urlparse(url)
        path = (parsed.path or "/").lower()
        if path in _SAFE_CRAWLER_PATHS and not parsed.query:
            return True
        if path.startswith("/.well-known/"):
            return True
        if any(path.endswith(ext) for ext in _STATIC_EXTENSIONS):
            return True
        if self.config and self.config.is_path_ignored(url):
            return True
        with self._lock:
            if path in self._ok_url_set and not parsed.query:
                return True
        return False

    @staticmethod
    def extract_rule_spec(url: str, matched_rule: str = "") -> Tuple[str, str]:
        """Extract a safe (rule_type, pattern) from a bot 404/spam URL."""
        parsed = urlparse(url)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # Query-string spam (e.g. /?a=s3e1l0f7i2m... -> query_param:a)
        if "a" in qs and (path == "/" or "parameter injection" in matched_rule.lower() or "bot spam" in matched_rule.lower()):
            return "query_param", "a"

        # High-entropy or spammy single-char query parameter on root
        if path == "/" and qs:
            for param, vals in qs.items():
                if len(param) <= 2 and any(len(v) >= 8 for v in vals):
                    return "query_param", param

        # Residual multi-segment spam directory like /shops/prigging/... -> prefix:/shops/prigging
        segments = [seg for seg in path.split("/") if seg]
        if len(segments) >= 2 and segments[0].lower() in ("shops", "shop", "product", "products"):
            return "prefix", f"/{segments[0]}/{segments[1]}"

        if path != "/":
            return "exact", path
        return "exact", url

    def _matches_rule(self, rule: GoneRule, url: str) -> bool:
        parsed = urlparse(url)
        path = parsed.path or "/"
        if rule.rule_type == "query_param":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            return rule.pattern in qs
        if rule.rule_type == "prefix":
            return path.lower() == rule.pattern.lower() or path.lower().startswith(rule.pattern.lower().rstrip("/") + "/")
        return path.lower() == rule.pattern.lower()

    def record_bot_404(
        self,
        ip: str,
        url: str,
        matched_rule: str = "",
        source_log: str = "",
    ) -> Tuple[Optional[GoneRule], bool]:
        """Record a crawler 404/spam hit and promote to 410 Gone once threshold is reached."""
        if not getattr(self.config, "auto_410_enabled", True):
            return None, False
        if self._is_safe_exempt_url(url):
            return None, False

        rule_type, pattern = self.extract_rule_spec(url, matched_rule)
        key = self._rule_key(rule_type, pattern)
        now = time.time()
        threshold = max(1, int(getattr(self.config, "auto_410_threshold", 2)))

        with self._lock:
            existing = self.rules.get(key)
            if existing:
                existing.hits += 1
                existing.last_hit_at = now
                if self.storage:
                    self.storage.save_gone_rule(existing)
                return existing, False

            self._candidate_hits[key] += 1
            count = self._candidate_hits[key]
            if count < threshold:
                return None, False

            self._candidate_hits.pop(key, None)
            reason = matched_rule or f"Bot 404 ({ip})"
            rule = GoneRule(
                pattern=pattern,
                rule_type=rule_type,
                reason=reason,
                hits=count,
                status="SIMULATED" if self.dry_run else "ACTIVE",
                created_at=now,
                last_hit_at=now,
                source_log=source_log,
            )
            self.rules[key] = rule
            if self.storage:
                self.storage.save_gone_rule(rule)

        if not self.dry_run:
            ok, msg = self.sync_webserver_conf()
            if not ok:
                with self._lock:
                    rule.status = "ERROR"
                    if self.storage:
                        self.storage.save_gone_rule(rule)
                logger.warning("410 rule %s saved but web server sync failed: %s", key, msg)

        return rule, True

    def record_410_served(self, url: str) -> Optional[GoneRule]:
        """Increment hit counter when Apache serves HTTP 410 Gone for a matching rule."""
        now = time.time()
        with self._lock:
            for rule in self.rules.values():
                if self._matches_rule(rule, url):
                    rule.hits += 1
                    rule.last_hit_at = now
                    if self.storage:
                        self.storage.save_gone_rule(rule)
                    return rule
        return None

    def add_manual_rule(self, rule_type: str, pattern: str, reason: str = "Manual 410 Rule") -> GoneRule:
        pattern = pattern.strip()
        if rule_type in ("exact", "prefix") and not pattern.startswith("/"):
            pattern = "/" + pattern
        key = self._rule_key(rule_type, pattern)
        now = time.time()
        with self._lock:
            rule = GoneRule(
                pattern=pattern,
                rule_type=rule_type,
                reason=reason,
                hits=0,
                status="SIMULATED" if self.dry_run else "ACTIVE",
                created_at=now,
                last_hit_at=now,
            )
            self.rules[key] = rule
            if self.storage:
                self.storage.save_gone_rule(rule)
        if not self.dry_run:
            self.sync_webserver_conf()
        return rule

    def remove_rule(self, rule_type: str, pattern: str) -> bool:
        key = self._rule_key(rule_type, pattern)
        with self._lock:
            if key not in self.rules:
                return False
            del self.rules[key]
            if self.storage:
                self.storage.delete_gone_rule(rule_type, pattern)
        if not self.dry_run:
            self.sync_webserver_conf()
        return True

    def get_rules_list(self) -> List[GoneRule]:
        with self._lock:
            return sorted(self.rules.values(), key=lambda r: r.last_hit_at, reverse=True)

    def generate_apache_snippet(self) -> str:
        """Render an Apache 2.4 mod_rewrite snippet returning 410 Gone."""
        lines = [
            "# UtilSec Auto-410 Gone Rules (managed by UtilSec Sentinel)",
            "<IfModule mod_rewrite.c>",
            "    RewriteEngine On",
        ]
        with self._lock:
            rules = list(self.rules.values())

        for rule in rules:
            if rule.rule_type == "query_param":
                param = re.escape(rule.pattern)
                lines.append(f"    # {rule.reason}")
                lines.append(f"    RewriteCond %{{QUERY_STRING}} (^|&){param}= [NC]")
                lines.append("    RewriteRule ^ - [G,L]")
            elif rule.rule_type == "prefix":
                prefix = re.escape(rule.pattern.rstrip("/"))
                lines.append(f"    # {rule.reason}")
                lines.append(f"    RewriteCond %{{REQUEST_URI}} ^{prefix}(/|$) [NC]")
                lines.append("    RewriteRule ^ - [G,L]")
            else:
                exact = re.escape(rule.pattern)
                lines.append(f"    # {rule.reason}")
                lines.append(f"    RewriteCond %{{REQUEST_URI}} ^{exact}$ [NC]")
                lines.append("    RewriteRule ^ - [G,L]")

        lines.append("</IfModule>")
        return "\n".join(lines) + "\n"

    def generate_nginx_snippet(self) -> str:
        """Render an Nginx snippet returning 410 Gone for matching rules."""
        lines = [
            "# UtilSec Auto-410 Gone Rules (managed by UtilSec Sentinel)",
        ]
        with self._lock:
            rules = list(self.rules.values())

        for rule in rules:
            if rule.rule_type == "query_param":
                param = re.sub(r"[^A-Za-z0-9_]", "", rule.pattern)
                if not param:
                    continue
                lines.append(f"# {rule.reason}")
                lines.append(f'if ($arg_{param} != "") {{')
                lines.append("    return 410;")
                lines.append("}")
            elif rule.rule_type == "prefix":
                prefix = re.escape(rule.pattern.rstrip("/"))
                lines.append(f"# {rule.reason}")
                lines.append(f"location ~* ^{prefix}(/|$) {{")
                lines.append("    return 410;")
                lines.append("}")
            else:
                lines.append(f"# {rule.reason}")
                lines.append(f"location = {rule.pattern} {{")
                lines.append("    return 410;")
                lines.append("}")

        return "\n".join(lines) + "\n"

    def sync_nginx_conf(self) -> Tuple[bool, str]:
        """Write Nginx 410 snippet, validate with nginx -t, and reload nginx."""
        if self.dry_run:
            self.last_sync_status = "Simulado (dry-run)"
            return True, self.last_sync_status

        conf_path = getattr(self.config, "auto_410_nginx_conf", "/etc/nginx/snippets/utilsec-410-gone.conf")
        conf_dir = os.path.dirname(conf_path)
        snippet = self.generate_nginx_snippet()
        backup_path = f"{conf_path}.bak"
        had_existing = os.path.exists(conf_path)

        try:
            if conf_dir and not os.path.exists(conf_dir):
                os.makedirs(conf_dir, exist_ok=True)
            if had_existing:
                shutil.copy2(conf_path, backup_path)
            with open(conf_path, "w", encoding="utf-8") as fh:
                fh.write(snippet)

            test_res = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=10)
            if test_res.returncode != 0:
                if had_existing and os.path.exists(backup_path):
                    shutil.copy2(backup_path, conf_path)
                err = test_res.stderr.strip() or test_res.stdout.strip()
                self.last_sync_status = f"Error nginx -t: {err}"
                return False, self.last_sync_status

            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True, timeout=10)
            if os.path.exists(backup_path):
                os.remove(backup_path)
            self.last_sync_status = f"Nginx activo en {conf_path}"
            return True, self.last_sync_status
        except Exception as exc:
            if had_existing and os.path.exists(backup_path):
                try:
                    shutil.copy2(backup_path, conf_path)
                except OSError:
                    pass
            self.last_sync_status = f"Error Nginx: {exc}"
            return False, self.last_sync_status

    def sync_webserver_conf(self) -> Tuple[bool, str]:
        """Sync 410 rules to whichever web servers (Apache / Nginx) are installed."""
        if self.dry_run:
            self.last_sync_status = "Simulado (dry-run)"
            return True, self.last_sync_status

        results: List[str] = []
        all_ok = True

        if os.path.isdir("/etc/apache2"):
            ok, msg = self.sync_apache_conf()
            all_ok = all_ok and ok
            results.append(f"Apache: {msg}")

        if os.path.isdir("/etc/nginx"):
            ok, msg = self.sync_nginx_conf()
            all_ok = all_ok and ok
            results.append(f"Nginx: {msg}")

        if not results:
            ok, msg = self.sync_apache_conf()
            return ok, msg

        self.last_sync_status = " | ".join(results)
        return all_ok, self.last_sync_status

    def sync_apache_conf(self) -> Tuple[bool, str]:
        """Write Apache 410 config, validate with apache2ctl configtest, and reload apache2."""
        if self.dry_run:
            self.last_sync_status = "Simulado (dry-run)"
            return True, self.last_sync_status

        conf_path = getattr(self.config, "auto_410_apache_conf", "/etc/apache2/conf-available/utilsec-410-gone.conf")
        conf_dir = os.path.dirname(conf_path)
        snippet = self.generate_apache_snippet()
        backup_path = f"{conf_path}.bak"
        had_existing = os.path.exists(conf_path)

        try:
            if conf_dir and not os.path.exists(conf_dir):
                os.makedirs(conf_dir, exist_ok=True)
            if had_existing:
                shutil.copy2(conf_path, backup_path)
            with open(conf_path, "w", encoding="utf-8") as fh:
                fh.write(snippet)

            if "/etc/apache2/conf-available" in conf_path:
                conf_name = os.path.basename(conf_path).removesuffix(".conf")
                subprocess.run(["a2enconf", conf_name], capture_output=True, text=True)

            test_res = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True, timeout=10)
            if test_res.returncode != 0:
                if had_existing and os.path.exists(backup_path):
                    shutil.copy2(backup_path, conf_path)
                self.last_sync_status = f"Error configtest: {test_res.stderr.strip()}"
                return False, self.last_sync_status

            subprocess.run(["systemctl", "reload", "apache2"], capture_output=True, text=True, timeout=10)
            if os.path.exists(backup_path):
                os.remove(backup_path)
            self.last_sync_status = f"Activo en {conf_path}"
            return True, self.last_sync_status
        except Exception as exc:
            if had_existing and os.path.exists(backup_path):
                try:
                    shutil.copy2(backup_path, conf_path)
                except OSError:
                    pass
            self.last_sync_status = f"Error Apache: {exc}"
            return False, self.last_sync_status
