"""Attack detection engine evaluating rules, heuristics, and 404 rate-limiting."""

import collections
from datetime import datetime
import re
import time
from typing import Deque, Dict, List, Optional, Tuple

from core.config import ConfigManager
from core.models import AttackEvent, Rule
from core.geoip import GeoIPLookup
from core.behavioral import EarlyStageReconEngine, ReconEvaluationResult

# Rate-limit bookkeeping is bounded on purpose: a scanner rotating through
# millions of source addresses would otherwise grow these dicts without limit.
# Entries used to be pruned only when the very same IP came back, so every
# single-hit probe left a permanent dict entry behind.
HISTORY_SWEEP_INTERVAL = 30.0
HISTORY_MAX_TRACKED_IPS = 100_000


class AttackDetector:
    """Detects malicious requests using string patterns, regex heuristics, and rate limiting."""

    def __init__(self, config: ConfigManager, geoip: Optional[GeoIPLookup] = None):
        self.config = config
        self.geoip = geoip or GeoIPLookup()
        self.compiled_rules: List[Tuple[Rule, Optional[re.Pattern]]] = []
        self._compile_rules()

        # Behavioral & Early-Stage Reconnaissance Engine
        self.behavioral_enabled = getattr(config, "behavioral_defense_enabled", True)
        self.recon_engine = EarlyStageReconEngine(config=config)

        # Sliding windows for rate limiting: IP -> deque of timestamps
        self.ip_404_history: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
        self.ip_403_history: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
        self.total_analyzed = 0
        self.total_404s = 0
        self.total_403s = 0
        self.total_410s = 0
        self.total_attacks_detected = 0
        self.started_at: datetime = datetime.now()
        self._last_history_sweep = time.time()

    def _sweep_histories(self, now: float) -> None:
        """Evict rate-limit entries whose window aged out, then enforce a cap.

        Must be called from the request path only once every
        ``HISTORY_SWEEP_INTERVAL`` seconds: it is O(tracked IPs).
        """
        self._last_history_sweep = now
        cutoff = now - self.config.window_seconds
        for store in (self.ip_403_history, self.ip_404_history):
            for stale_ip in [ip for ip, hits in store.items() if not hits or hits[-1] < cutoff]:
                del store[stale_ip]

            excess = len(store) - HISTORY_MAX_TRACKED_IPS
            if excess <= 0:
                continue
            # Least recently active IPs first.
            for stale_ip, _ in sorted(store.items(), key=lambda kv: kv[1][-1])[:excess]:
                del store[stale_ip]

    def _compile_rules(self) -> None:
        """Compile regex rules for ultra-fast matching."""
        self.compiled_rules = []
        for r in self.config.rules:
            if not r.enabled:
                continue
            if r.is_regex:
                try:
                    c = re.compile(r.pattern, re.IGNORECASE)
                    self.compiled_rules.append((r, c))
                except re.error:
                    pass
            else:
                self.compiled_rules.append((r, None))

    def reload_rules(self) -> None:
        self.config.load()
        self._compile_rules()
        self.behavioral_enabled = getattr(self.config, "behavioral_defense_enabled", True)
        self.recon_engine = EarlyStageReconEngine(config=self.config)

    def reset_counters(self) -> None:
        """Reset all internal statistics counters."""
        self.total_analyzed = 0
        self.total_404s = 0
        self.total_403s = 0
        self.total_410s = 0
        self.total_attacks_detected = 0
        self.started_at = datetime.now()
        self.ip_404_history.clear()
        self.ip_403_history.clear()
        self.recon_engine.reset()

    def analyze_request(
        self,
        ip: str,
        method: str,
        url: str,
        status_code: int,
        raw_line: str = "",
        source_log: str = "",
        is_banned: bool = False,
    ) -> Tuple[Optional[AttackEvent], bool, str]:
        """
        Analyzes an HTTP request.
        Returns: (event, should_ban, ban_reason)
        """
        self.total_analyzed += 1

        if status_code == 404:
            self.total_404s += 1
        elif status_code == 403:
            self.total_403s += 1
        elif status_code == 410:
            self.total_410s += 1

        # Check whitelist first
        if self.config.is_ip_whitelisted(ip):
            return None, False, ""

        now = time.time()
        if now - self._last_history_sweep >= HISTORY_SWEEP_INTERVAL:
            self._sweep_histories(now)

        # Check if path is in ignored paths list
        is_ignored_path = self.config.is_path_ignored(url)

        # Identify known crawlers early so 404s / residual SEO spam become 410 candidates instead of IP bans
        crawler_signatures = [
            "googlebot", "bingbot", "yandexbot", "ahrefsbot", "mj12bot",
            "petalbot", "semrushbot", "slurp", "duckduckbot", "baiduspider",
            "facebookexternalhit", "twitterbot", "linkedinbot", "applebot", "crawler", "spider",
        ]
        raw_lower = raw_line.lower()
        is_crawler = any(bot in raw_lower for bot in crawler_signatures)

        # Record already-mitigated HTTP 410 Gone responses
        if status_code == 410:
            event = AttackEvent(
                ip=ip,
                method=method,
                url=url,
                status_code=status_code,
                matched_rule="HTTP 410 Gone Served",
                category="gone_served",
                raw_line=raw_line,
                source_log=source_log,
                country=self.geoip.get_country(ip),
            )
            return event, False, ""

        # 1. Match against configured rules and AI heuristics
        for rule, comp_regex in self.compiled_rules:
            matched = False
            if comp_regex:
                if comp_regex.search(url):
                    matched = True
            else:
                if rule.pattern.lower() in url.lower():
                    matched = True

            if matched:
                if is_crawler and (status_code == 404 or not rule.critical or "spam" in rule.name.lower()):
                    event = AttackEvent(
                        ip=ip,
                        method=method,
                        url=url,
                        status_code=status_code,
                        matched_rule=f"Bot 404 ({rule.name})",
                        category="bot_404",
                        raw_line=raw_line,
                        source_log=source_log,
                        country=self.geoip.get_country(ip),
                    )
                    return event, False, ""

                rule.hits += 1
                self.total_attacks_detected += 1
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=rule.name,
                    category=rule.category,
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                # If rule is critical, host is already banned, or status is 404/403/500, ban immediately!
                if rule.critical or is_banned or status_code in (404, 403):
                    return event, True, f"Attack Signature: {rule.name}"
                return event, False, ""

        # 1b. If the host is already known to be banned, any probe/error is a confirmed repeat attack!
        # Legitimate paths are exempt so normal application traffic does not refresh the ban.
        if is_banned and status_code in (400, 401, 403, 404, 405, 500) and not is_ignored_path:
            self.total_attacks_detected += 1
            event = AttackEvent(
                ip=ip,
                method=method,
                url=url,
                status_code=status_code,
                matched_rule=f"Banned Host Activity ({status_code})",
                category="repeat_attack",
                raw_line=raw_line,
                source_log=source_log,
                    country=self.geoip.get_country(ip),
            )
            return event, True, f"Repeat Attack from Banned IP ({status_code})"

        # Check if the request comes from a known legitimate crawler
        # We do this by checking the User-Agent in the raw log line.
        # Spiders frequently generate 404s/403s during normal crawling.
        # They will still be caught by the critical exploit rules above.
        is_crawler = False
        crawler_signatures = [
            "googlebot", "bingbot", "yandexbot", "ahrefsbot", "mj12bot", 
            "petalbot", "semrushbot", "slurp", "duckduckbot", "baiduspider", 
            "facebookexternalhit", "twitterbot", "linkedinbot", "applebot", "crawler", "spider"
        ]
        raw_lower = raw_line.lower()
        if any(bot in raw_lower for bot in crawler_signatures):
            is_crawler = True

        # 1c. Proactive Early-Stage Reconnaissance & Behavioral Evaluation
        recon_res = None
        if self.behavioral_enabled and not is_crawler and not is_ignored_path:
            recon_res = self.recon_engine.process_request(
                ip=ip,
                method=method,
                url=url,
                status_code=status_code,
                raw_line=raw_line,
                now=now,
            )
            if recon_res.should_ban_preventively:
                self.total_attacks_detected += 1
                primary_reason = recon_res.reasons[0] if recon_res.reasons else "Suspicion Score exceeded"
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=f"Early Recon Mitigation: {primary_reason}",
                    category=recon_res.category,
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                ban_reason = f"Proactive Recon Mitigation (Score: {recon_res.suspicion_score:.1f}) - {'; '.join(recon_res.reasons)}"
                return event, True, ban_reason

        # 2. HTTP 403 Forbidden Access Handling (Default: Instant ban on 1st attempt!)
        if status_code == 403 and not is_crawler and not is_ignored_path:
            history = self.ip_403_history[ip]
            cutoff = now - self.config.window_seconds
            while history and history[0] < cutoff:
                history.popleft()
            history.append(now)

            count = len(history)
            if count >= self.config.threshold_403:
                self.total_attacks_detected += 1
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule="HTTP 403 Forbidden Access",
                    category="forbidden",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                reason = f"HTTP 403 Forbidden ({count} hit{'s' if count > 1 else ''})"
                history.clear()
                return event, True, reason
            else:
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=f"HTTP 403 Probe ({count}/{self.config.threshold_403})",
                    category="probe",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                return event, False, ""

        # Check if the URL requested is a static asset (to avoid false 404s for fallback-routed images)
        is_static_asset = False
        url_lower = url.lower()
        if any(ext in url_lower for ext in [".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".css", ".js", ".svg", ".woff", ".ttf"]):
            is_static_asset = True

        # 3. HTTP 404 Not Found Rate Limiting (Default: Strict threshold of 2 attempts)
        if status_code == 404 and not is_crawler and not is_static_asset and not is_ignored_path:
            history = self.ip_404_history[ip]
            cutoff = now - self.config.window_seconds
            while history and history[0] < cutoff:
                history.popleft()
            history.append(now)

            count = len(history)
            if count >= self.config.threshold_404:
                self.total_attacks_detected += 1
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule="HTTP 404 Scanner Rate-Limit",
                    category="rate_limit",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                reason = f"Exceeded 404 limit: {count} hits in {self.config.window_seconds}s"
                history.clear()
                return event, True, reason
            else:
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=f"HTTP 404 Probe ({count}/{self.config.threshold_404})",
                    category="probe",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                return event, False, ""

        # Non-rule crawler 404 on non-static, non-ignored URLs -> candidate for 410 Gone
        if status_code == 404 and is_crawler and not is_static_asset and not is_ignored_path:
            event = AttackEvent(
                ip=ip,
                method=method,
                url=url,
                status_code=status_code,
                matched_rule="Bot 404 (Nonexistent URL)",
                category="bot_404",
                raw_line=raw_line,
                source_log=source_log,
                country=self.geoip.get_country(ip),
            )
            return event, False, ""

        # 4. Proactive Forensic & Early Recon Events (for non-404/403 requests)
        if recon_res and recon_res.is_suspicious:
            if recon_res.parameter_anomalies:
                first_ano = recon_res.parameter_anomalies[0]
                reason = first_ano.anomaly_reasons[0] if first_ano.anomaly_reasons else "Obfuscated payload"
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=f"Structural Anomaly: {reason} in '{first_ano.param_name}'",
                    category="structural_anomaly",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                return event, False, ""
            elif recon_res.journey_anomaly:
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule=f"User Journey Anomaly: {recon_res.journey_anomaly}",
                    category="journey_anomaly",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                return event, False, ""
            elif self.recon_engine.sliding_tracker.is_sensitive_probe(url):
                event = AttackEvent(
                    ip=ip,
                    method=method,
                    url=url,
                    status_code=status_code,
                    matched_rule="Sensitive File Recon Probe",
                    category="probe",
                    raw_line=raw_line,
                    source_log=source_log,
                    country=self.geoip.get_country(ip),
                )
                return event, False, ""

        return None, False, ""

