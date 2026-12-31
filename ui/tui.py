"""Terminal User Interface (TUI) for UtilSec Sentinel using standard curses."""

import curses
from datetime import datetime
import os
import sys
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from core.analytics import AttackAnalytics
from core.config import ConfigManager
from core.detector import AttackDetector
from core.firewall import FirewallManager
from core.models import AttackEvent, BanRecord
from core.storage import StorageManager
from core.watcher import LogWatcher, LogWatcherManager


class SentinelTUI:
    """Full-featured interactive curses dashboard for Sentinel with multi-screen monitoring."""

    def __init__(
        self,
        config: ConfigManager,
        detector: AttackDetector,
        firewall: FirewallManager,
        watcher: Optional[LogWatcher] = None,
        watcher_manager: Optional[LogWatcherManager] = None,
        storage: Optional[Any] = None,
        gone_manager: Optional[Any] = None,
    ):
        self.config = config
        self.detector = detector
        self.firewall = firewall
        self.watcher = watcher
        self.watcher_manager = watcher_manager
        self.storage = storage
        self.gone_manager = gone_manager

        # Backwards compatibility: if only watcher is provided, wrap in manager
        if not self.watcher_manager and self.watcher:
            self.watcher_manager = LogWatcherManager(on_request=lambda *args: None)
            self.watcher_manager.watchers[self.watcher.name] = self.watcher

        self.running = True
        self.paused = False
        self.view_mode = "split"  # "split", "bans", "stream"
        self.focused_pane = "bans"  # "bans" or "stream" in split mode
        self.stream_scroll_offset = 0
        self.recent_attacks: Deque[AttackEvent] = deque(maxlen=2000)
        self.screen_attacks: Dict[str, Deque[AttackEvent]] = {}
        self.active_screen_idx = 0
        self._showing_stats = False
        self._analytics_lock = __import__("threading").Lock()
        self._stats_data = None
        self._stats_loading = False
        self._last_stats_update = 0.0
        self._stats_update_interval = 4.0

        # Pre-load recent events from database so stream is never empty
        if self.storage:
            try:
                for ev in self.storage.load_recent_events(limit=500):
                    self.recent_attacks.append(ev)
                    if ev.source_log:
                        if ev.source_log not in self.screen_attacks:
                            self.screen_attacks[ev.source_log] = deque(maxlen=2000)
                        self.screen_attacks[ev.source_log].append(ev)
            except Exception:
                pass

        self.status_msg = "Ready. Monitoring logs..."
        self.status_msg_time = time.time()
        self._last_config_check_time = time.time()

        # Table navigation
        self.selected_idx = 0
        self.scroll_offset = 0

        # Colors
        self.C_DEFAULT = 1
        self.C_HEADER = 2
        self.C_ALERT = 3
        self.C_WARN = 4
        self.C_SUCCESS = 5
        self.C_INFO = 6
        self.C_MUTED = 7

    def get_screens(self) -> List[Dict[str, Any]]:
        """Returns the list of screens: Screen 0 is GLOBAL, followed by individual log screens."""
        screens = [{"id": "global", "name": "GLOBAL", "watcher": None}]
        if self.watcher_manager:
            for name, w in self.watcher_manager.watchers.items():
                screens.append({"id": name, "name": name, "watcher": w, "path": w.log_path})
        elif self.watcher:
            screens.append({"id": self.watcher.name, "name": self.watcher.name, "watcher": self.watcher, "path": self.watcher.log_path})
        return screens

    def add_attack_event(self, event: AttackEvent) -> None:
        if not self.paused:
            self.recent_attacks.appendleft(event)
            if event.source_log:
                if event.source_log not in self.screen_attacks:
                    self.screen_attacks[event.source_log] = deque(maxlen=2000)
                self.screen_attacks[event.source_log].appendleft(event)
            # If inspecting past history, keep view position steady
            if self.stream_scroll_offset > 0:
                self.stream_scroll_offset += 1

    def set_status(self, msg: str) -> None:
        self.status_msg = msg
        self.status_msg_time = time.time()

    def start(self) -> None:
        """Initializes curses and runs the event loop."""
        if not os.environ.get("TERM") or os.environ.get("TERM") == "dumb":
            os.environ["TERM"] = "xterm-256color"

        try:
            curses.wrapper(self._main_loop)
        except KeyboardInterrupt:
            pass

    def _init_colors(self) -> None:
        if not curses.has_colors():
            return
        curses.start_color()
        bg = -1
        try:
            curses.use_default_colors()
        except Exception:
            bg = curses.COLOR_BLACK

        try:
            curses.init_pair(self.C_DEFAULT, curses.COLOR_WHITE, bg)
            curses.init_pair(self.C_HEADER, curses.COLOR_BLACK, curses.COLOR_CYAN)
            curses.init_pair(self.C_ALERT, curses.COLOR_RED, bg)
            curses.init_pair(self.C_WARN, curses.COLOR_YELLOW, bg)
            curses.init_pair(self.C_SUCCESS, curses.COLOR_GREEN, bg)
            curses.init_pair(self.C_INFO, curses.COLOR_CYAN, bg)
            curses.init_pair(self.C_MUTED, curses.COLOR_BLUE, bg)
        except Exception:
            pass

    def _main_loop(self, stdscr) -> None:
        try:
            try:
                curses.curs_set(0)
            except curses.error:
                pass
        except curses.error:
            pass  # Some terminals don't support hiding the cursor
            
        stdscr.timeout(100)  # 100ms refresh rate
        
        try:
            self._init_colors()
        except curses.error:
            pass  # Fallback if terminal colors fail to init

        while self.running:
            try:
                # Periodic check for external config changes
                now = time.time()
                if now - self._last_config_check_time >= 1.5:
                    self._last_config_check_time = now
                    if self.config.check_and_reload_if_modified():
                        self.detector.reload_rules()
                        if hasattr(self.firewall, "whitelist_networks"):
                            self.firewall.whitelist_networks = list(self.config.whitelist_networks)
                        self.set_status("🔄 [CONFIG] config.json modificado externamente: recargado en caliente.")

                max_y, max_x = stdscr.getmaxyx()
                if max_y < 16 or max_x < 70:
                    self._draw_too_small(stdscr, max_y, max_x)
                    key = stdscr.getch()
                    if key in (ord("q"), ord("Q")):
                        break
                    continue

                if self._showing_stats:
                    self._update_stats_async()
                    self._draw_stats_screen(stdscr, max_y, max_x)
                else:
                    self._draw_dashboard(stdscr, max_y, max_x)
                key = stdscr.getch()
                if key != -1:
                    self._handle_key(stdscr, key)

            except curses.error:
                # A layout did not fit the current terminal size: tell the user
                # instead of leaving the screen half drawn or aborting the UI.
                try:
                    max_y, max_x = stdscr.getmaxyx()
                    self._draw_too_small(stdscr, max_y, max_x)
                except curses.error:
                    pass

    def _draw_too_small(self, stdscr, max_y: int, max_x: int) -> None:
        """Minimal, allocation-free hint shown when the terminal is too small."""
        try:
            stdscr.erase()
            lines = [
                "Terminal too small.",
                f"Size: {max_x}x{max_y} - minimum is 70x16.",
                "Resize the window and press any key.",
                "[Q]uit",
            ]
            for i, line in enumerate(lines[: max(0, max_y)]):
                try:
                    stdscr.addstr(i, 0, line[: max(0, max_x - 1)], curses.color_pair(self.C_WARN))
                except curses.error:
                    break
            stdscr.refresh()
        except curses.error:
            pass

    def _draw_dashboard(self, stdscr, max_y: int, max_x: int) -> None:
        if max_y < 16 or max_x < 70:
            self._draw_too_small(stdscr, max_y, max_x)
            return

        stdscr.erase()

        screens = self.get_screens()
        if self.active_screen_idx >= len(screens):
            self.active_screen_idx = max(0, len(screens) - 1)

        current_screen = screens[self.active_screen_idx]
        is_global = (self.active_screen_idx == 0)

        # 1. Header (Line 0)
        mode_str = f"[SIMULATION]" if self.firewall.dry_run else f"[LIVE: {self.firewall.active_backend.upper()}]"
        mode_color = self.C_WARN if self.firewall.dry_run else self.C_ALERT
        title = " UTILSEC SENTINEL "

        if is_global:
            total_lps = (
                self.watcher_manager.total_lines_per_sec
                if self.watcher_manager
                else (self.watcher.lines_per_sec if self.watcher else 0.0)
            )
            total_logs = len(self.watcher_manager.watchers) if self.watcher_manager else 1
            speed_str = f"{total_lps:.1f} l/s (total) | {total_logs} logs active"
        else:
            w = current_screen.get("watcher")
            w_lps = w.lines_per_sec if w else 0.0
            log_fname = os.path.basename(w.log_path) if w else current_screen["name"]
            speed_str = f"{w_lps:.1f} l/s | {log_fname}"

        stdscr.attron(curses.color_pair(self.C_HEADER) | curses.A_BOLD)
        stdscr.addstr(0, 0, " " * (max_x - 1))
        stdscr.addstr(0, 2, title)
        stdscr.attroff(curses.color_pair(self.C_HEADER) | curses.A_BOLD)

        stdscr.addstr(0, len(title) + 4, mode_str, curses.color_pair(mode_color) | curses.A_BOLD)
        if len(speed_str) < max_x - (len(title) + len(mode_str) + 6):
            stdscr.addstr(0, max_x - len(speed_str) - 2, speed_str, curses.color_pair(self.C_DEFAULT))

        # 2. Screens Tabs Bar (Line 1 - GNU screen / tmux style)
        stdscr.addstr(1, 0, " " * (max_x - 1))
        tab_x = 1
        for idx, scr in enumerate(screens):
            is_active = (idx == self.active_screen_idx)
            star = "*" if is_active else ""
            tab_label = f" [{idx}: {scr['name']}{star}] "
            if tab_x + len(tab_label) >= max_x - 15:
                stdscr.addstr(1, tab_x, ".. ", curses.color_pair(self.C_MUTED))
                tab_x += 3
                break

            if is_active:
                stdscr.addstr(1, tab_x, tab_label, curses.color_pair(self.C_INFO) | curses.A_REVERSE | curses.A_BOLD)
            else:
                stdscr.addstr(1, tab_x, tab_label, curses.color_pair(self.C_DEFAULT))
            tab_x += len(tab_label) + 1

        add_btn = "[+] Add Log"
        if max_x - len(add_btn) - 2 > tab_x:
            stdscr.addstr(1, max_x - len(add_btn) - 2, add_btn, curses.color_pair(self.C_SUCCESS) | curses.A_BOLD)

        # 3. Stat Cards / File Path Line (Line 2)
        bans_list = self.firewall.get_active_bans_list()
        active_bans_count = len(bans_list)
        total_attacks = self.detector.total_attacks_detected
        total_404s = self.detector.total_404s
        total_scanned = self.detector.total_analyzed

        total_410s = getattr(self.detector, "total_410s", 0)
        gone_count = len(self.gone_manager.rules) if self.gone_manager else 0

        if is_global:
            log_names = [s["name"] for s in screens if s["id"] != "global"]
            names_summary = ", ".join(log_names)
            if len(names_summary) > 24:
                names_summary = names_summary[:21] + ".."
            stats_line = (
                f" [GLOBAL BANS: {active_bans_count}]  "
                f" [ATTACKS: {total_attacks}]  "
                f" [410: {gone_count} ({total_410s} hits)]  "
                f" [SCANNED: {total_scanned:,}]  "
                f" [LOGS ({len(log_names)}): {names_summary or 'None'}]  "
                f" [PAUSED: {'YES' if self.paused else 'NO'}]"
            )
            stdscr.addstr(2, 1, stats_line[: max_x - 2], curses.color_pair(self.C_INFO) | curses.A_BOLD)
        else:
            w = current_screen.get("watcher")
            w_lines = w.lines_processed if w else 0
            w_attacks = len(self.screen_attacks.get(current_screen["id"], []))
            full_path = w.log_path if w else current_screen.get("path", current_screen["name"])

            # Prominently display the exact log file path in Yellow/Bold
            file_tag = f" 📄 FILE: {full_path} "
            stats_rest = (
                f"  [SPEED: {w_lps:.1f} l/s]  "
                f"[LINES: {w_lines:,}]  "
                f"[ATTACKS: {w_attacks}]  "
                f"[BANS: {active_bans_count}]"
            )

            # Draw FILE tag first so it's always visible
            stdscr.addstr(2, 1, file_tag[: max_x - 2], curses.color_pair(self.C_WARN) | curses.A_BOLD)
            tag_len = len(file_tag) + 1
            if tag_len < max_x - 2:
                stdscr.addstr(2, tag_len, stats_rest[: max_x - tag_len - 1], curses.color_pair(self.C_INFO))

        # Separator (Line 3)
        stdscr.addstr(3, 0, "─" * (max_x - 1), curses.color_pair(self.C_MUTED))

        # 4. Main Area (Lines 4 to max_y - 4)
        table_h = max(1, max_y - 9)

        # For bans-only mode, use full height (no stream panel)
        if self.view_mode == "bans":
            bans_available_h = max(1, max_y - 7)  # lines 4-5 header + data down to line before help bar
        else:
            bans_available_h = table_h - 1

        # Mode indicator in title bar
        view_label = f"[VIEW: {self.view_mode.upper()}]"
        stdscr.addstr(4, max_x - len(view_label) - 2, view_label, curses.color_pair(self.C_INFO) | curses.A_BOLD)

        if self.view_mode in ("split", "bans"):
            split_x = max(35, int(max_x * 0.52)) if self.view_mode == "split" else max_x - 1

            # Left Header: Banned IPs
            is_bans_active = (self.view_mode == "bans") or (self.view_mode == "split" and self.focused_pane == "bans")
            banned_title = " BANNED SUBNETS / ATTACKERS "
            banned_attr = (curses.color_pair(self.C_ALERT) | curses.A_BOLD) if is_bans_active else (curses.color_pair(self.C_MUTED) | curses.A_BOLD)
            stdscr.addstr(4, 2, banned_title, banned_attr)
            
            # Dynamic widths
            reason_w = max(20, split_x - 48)
            ip_w = max(18, min(24, split_x // 5))  # Give IP a bit more space if wide
            
            tbl_hdr = f"  {'TARGET/SUBNET':<{ip_w+4}} {'REASON/RULE':<{reason_w}} {'HITS':<5} {'TTL':<7} {'STATUS':<7}"
            stdscr.addstr(5, 1, tbl_hdr[: split_x - 1], curses.color_pair(self.C_DEFAULT) | curses.A_UNDERLINE)

            # Draw Banned IPs Table
            if not bans_list:
                stdscr.addstr(7, 4, "No active bans yet.", curses.color_pair(self.C_MUTED))
            else:
                if self.selected_idx >= len(bans_list):
                    self.selected_idx = max(0, len(bans_list) - 1)

                # Available rows for ban entries (header at line 5, so start at line 6)
                ban_content_h = bans_available_h - 1  # reserve 1 row for header within bans_available_h
                if self.selected_idx < self.scroll_offset:
                    self.scroll_offset = self.selected_idx
                elif self.selected_idx >= self.scroll_offset + ban_content_h:
                    self.scroll_offset = self.selected_idx - ban_content_h + 1

                visible_bans = bans_list[self.scroll_offset : self.scroll_offset + ban_content_h]
                for row_i, ban in enumerate(visible_bans):
                    abs_i = self.scroll_offset + row_i
                    y = 6 + row_i
                    is_sel = abs_i == self.selected_idx

                    rem = f"{ban.remaining_seconds}s" if ban.ban_duration > 0 else "PERM"
                    reason_w = max(20, split_x - 48)
                    ip_w = max(18, min(24, split_x // 5))
                    
                    rule_disp = ban.reason
                    if len(rule_disp) > reason_w:
                        rule_disp = rule_disp[:reason_w-2] + ".."
                    
                    c_code = getattr(ban, "country", "??")
                    display_ip = f"[{c_code}] {ban.ip}"
                    line_str = f" {display_ip:<{ip_w+4}} {rule_disp:<{reason_w}} {ban.attack_count:<5} {rem:<7} {ban.status:<7}"
                    line_str = line_str[: split_x - 1].ljust(split_x - 1)

                    attr = curses.A_REVERSE if is_sel else curses.A_NORMAL
                    # If the ban target is actually in the whitelist, highlight in green
                    try:
                        is_whitelisted_ban = self.config.is_ip_whitelisted(ban.ip)
                    except Exception:
                        is_whitelisted_ban = False

                    if is_whitelisted_ban:
                        color = self.C_SUCCESS
                    else:
                        color = self.C_ALERT if ban.status == "BANNED" else self.C_WARN
                    if is_sel:
                        stdscr.addstr(y, 1, line_str, curses.color_pair(color) | attr | curses.A_BOLD)
                    else:
                        stdscr.addstr(y, 1, line_str, curses.color_pair(color) | attr)

                # Scroll indicator
                if len(bans_list) > ban_content_h:
                    page_num = (self.scroll_offset // ban_content_h) + 1
                    total_pages = (len(bans_list) + ban_content_h - 1) // ban_content_h
                    scroll_info = f"  [{self.selected_idx + 1}/{len(bans_list)}] Page {page_num}/{total_pages}"
                    footer_y = 6 + ban_content_h
                    if footer_y < max_y - 3:
                        stdscr.addstr(footer_y, 1, scroll_info[:split_x - 1], curses.color_pair(self.C_MUTED))

        if self.view_mode in ("split", "stream"):
            start_x = (split_x + 2) if self.view_mode == "split" else 2
            stream_w = (max_x - split_x - 4) if self.view_mode == "split" else (max_x - 4)

            # Draw vertical separator if split
            if self.view_mode == "split":
                sep_color = curses.color_pair(self.C_WARN) if self.focused_pane == "stream" else curses.color_pair(self.C_MUTED)
                for y in range(4, max_y - 3):
                    stdscr.addstr(y, split_x, "│", sep_color)

            # The right pane can be arbitrarily narrow (small terminal, long
            # rule names). Never build a format specifier from a negative
            # width: f"{x:<-5}" raises ValueError and kills the whole UI.
            if stream_w <= 0:
                stream_w = 0

            if is_global:
                all_attacks = list(self.recent_attacks)
            else:
                all_attacks = list(self.screen_attacks.get(current_screen["id"], []))

            total_stream_events = len(all_attacks)
            max_stream_scroll = max(0, total_stream_events - table_h)
            if self.stream_scroll_offset > max_stream_scroll:
                self.stream_scroll_offset = max_stream_scroll

            # Stream Header showing current monitored log name and scroll state
            if stream_w:
                if self.stream_scroll_offset > 0:
                    tag_long = f" [📜 +{self.stream_scroll_offset}/{total_stream_events} | End: En Vivo]"
                    tag_med = f" [📜 +{self.stream_scroll_offset}/{total_stream_events}]"
                    tag_short = f" [📜 +{self.stream_scroll_offset}]"
                else:
                    tag_long = " [● LIVE]"
                    tag_med = " [● LIVE]"
                    tag_short = " [LIVE]"

                if is_global:
                    name_full = " LIVE ATTACK STREAM [GLOBAL]"
                    name_mid = " ATTACK STREAM"
                    name_short = " STREAM"
                else:
                    log_disp = os.path.basename(w.log_path) if w else current_screen["name"]
                    name_full = f" LIVE ATTACK STREAM ── [{log_disp}]"
                    name_mid = f" ATTACKS ── [{log_disp}]"
                    name_short = f" [{log_disp}]"

                # Reserve room for [VIEW: ...] badge on right edge
                title_avail = max(0, max_x - len(view_label) - 3 - start_x)
                stream_title = ""
                for n, t in [
                    (name_full, tag_long),
                    (name_mid, tag_long),
                    (name_mid, tag_med),
                    (name_short, tag_med),
                    (name_short, tag_short),
                    ("", tag_short),
                ]:
                    cand = f"{n}{t}".strip()
                    if len(cand) <= title_avail:
                        stream_title = cand
                        break
                if not stream_title:
                    stream_title = f"{name_short}{tag_short}".strip()[:title_avail]

                is_stream_active = (self.view_mode == "stream") or (self.view_mode == "split" and self.focused_pane == "stream")
                title_color = (curses.color_pair(self.C_WARN) | curses.A_BOLD) if is_stream_active else (curses.color_pair(self.C_INFO) | curses.A_BOLD)
                stdscr.addstr(4, start_x, stream_title, title_color)

            attacks_to_show = all_attacks[self.stream_scroll_offset : self.stream_scroll_offset + table_h]

            if not attacks_to_show:
                empty_msg = (
                    "Waiting for attack events in logs..."
                    if is_global
                    else f"Waiting for attack events in {current_screen['name']}..."
                )
                if stream_w:
                    try:
                        stdscr.addstr(7, start_x, empty_msg[:stream_w], curses.color_pair(self.C_MUTED))
                    except curses.error:
                        pass
            else:
                for row_i, ev in enumerate(attacks_to_show):
                    y = 6 + row_i
                    t_str = ev.timestamp.strftime("%H:%M:%S")
                    src_tag = f"[{ev.source_log}] " if is_global and ev.source_log and ev.source_log != "default" else ""
                    c_code = getattr(ev, "country", "??")
                    txt = f"{t_str} {src_tag}[{c_code}] {ev.ip} {ev.method} {ev.url}"
                    tag = f"({ev.matched_rule})"
                    if stream_w <= 0:
                        continue
                    if len(txt) + len(tag) + 2 > stream_w:
                        keep = stream_w - len(tag) - 3
                        if keep >= 10:
                            txt = txt[:keep] + ".."
                        else:
                            # Not enough room for the rule tag: drop it.
                            tag = ""
                            txt = txt[: max(0, stream_w - 2)]
                    if tag and len(txt) + len(tag) + 1 <= stream_w:
                        pad = " " * (stream_w - len(tag) - len(txt))
                        disp = (txt + pad + tag)[:stream_w]
                    else:
                        disp = txt[:stream_w]
                    if ev.category == "gone_served":
                        color = self.C_SUCCESS
                    elif ev.category == "bot_404":
                        color = self.C_INFO
                    elif ev.category == "gone_promoted":
                        color = self.C_WARN
                    elif ev.category in (
                        "credentials", "webshell", "traversal", "exploit",
                        "forbidden", "rate_limit", "repeat_attack", "heuristic", "user"
                    ):
                        color = self.C_ALERT
                    else:
                        color = self.C_WARN
                    # If the attacker IP is whitelisted, show in green so operator can spot overblocking
                    try:
                        # Normalize IP to strip ports or brackets (e.g. '1.2.3.4:54321' -> '1.2.3.4')
                        from core.utils import normalize_ip

                        n_ip = normalize_ip(ev.ip) or ev.ip
                        is_whitelisted = self.config.is_ip_whitelisted(n_ip)
                    except Exception:
                        is_whitelisted = False

                    if is_whitelisted:
                        stdscr.addstr(y, start_x, disp, curses.color_pair(self.C_SUCCESS))
                    else:
                        stdscr.addstr(y, start_x, disp, curses.color_pair(color))

        # Separator before status bar
        stdscr.addstr(max_y - 3, 0, "─" * (max_x - 1), curses.color_pair(self.C_MUTED))


        # Status Line (Line max_y - 2)
        selected_ban = bans_list[self.selected_idx] if (bans_list and 0 <= self.selected_idx < len(bans_list)) else None
        if selected_ban and selected_ban.status == "ERROR":
            err_detail = selected_ban.error_message or "Fallo en cortafuegos (revisar sudo / iptables)"
            stdscr.addstr(max_y - 2, 1, f"⚠️ ERROR en {selected_ban.ip}: {err_detail} [Enter: detalles]"[: max_x - 2], curses.color_pair(self.C_WARN) | curses.A_BOLD)
        else:
            stdscr.addstr(max_y - 2, 1, f"STATUS: {self.status_msg}"[: max_x - 2], curses.color_pair(self.C_INFO))

        # Hotkeys Bar (Line max_y - 1)
        help_bar = "[Q]uit [0-9]Scr [Tab/S]Panel [V]iew [PgUp/PgDn]Scroll [M]ode [C]onfig [W]AF [G]410 [B]an [u]nban [Enter]Detalle [A]Rule [D]el [E]stats [P]ause [I]Info"
        stdscr.addstr(max_y - 1, 0, help_bar[: max_x - 1], curses.color_pair(self.C_HEADER) | curses.A_BOLD)

        # Watermark / branding in bottom-right corner
        if max_x > 50:
            watermark = "UtilSec by Sientia Labs"
            wm_x = max_x - len(watermark) - 1
            if wm_x > 30:
                stdscr.addstr(max_y - 1, wm_x, watermark, curses.color_pair(self.C_MUTED))

        stdscr.refresh()

    def _browse_file(self, stdscr, initial_dir: Optional[str] = None) -> Optional[str]:
        """Interactive modal file browser for selecting log files in curses."""
        # Determine starting directory
        current_dir = None
        if initial_dir and os.path.isdir(initial_dir):
            current_dir = os.path.abspath(initial_dir)
        elif self.watcher_manager and self.watcher_manager.watchers:
            first_w = next(iter(self.watcher_manager.watchers.values()), None)
            if first_w and os.path.isdir(os.path.dirname(first_w.log_path)):
                current_dir = os.path.dirname(os.path.abspath(first_w.log_path))
        if not current_dir:
            if os.path.isdir("/var/log"):
                current_dir = "/var/log"
            else:
                current_dir = os.getcwd()

        def _format_size(size_bytes: int) -> str:
            if size_bytes < 1024:
                return f"{size_bytes} B"
            elif size_bytes < 1024 * 1024:
                return f"{size_bytes / 1024:.1f} KB"
            elif size_bytes < 1024 * 1024 * 1024:
                return f"{size_bytes / (1024 * 1024):.1f} MB"
            else:
                return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"

        def _scan_dir(path: str, filter_str: str) -> Tuple[List[Tuple[str, bool, int]], Optional[str]]:
            try:
                raw_entries = os.scandir(path)
                dirs = []
                files = []
                for e in raw_entries:
                    try:
                        name = e.name
                        if name.startswith(".") and name != "..":
                            continue
                        if filter_str and filter_str.lower() not in name.lower():
                            continue
                        if e.is_dir(follow_symlinks=True):
                            dirs.append((name, True, 0))
                        else:
                            try:
                                size = e.stat().st_size
                            except Exception:
                                size = 0
                            files.append((name, False, size))
                    except (PermissionError, FileNotFoundError):
                        continue
                dirs.sort(key=lambda x: x[0].lower())
                files.sort(key=lambda x: x[0].lower())
                parent_entry = []
                parent_dir = os.path.dirname(os.path.abspath(path))
                if parent_dir != os.path.abspath(path):
                    parent_entry = [("..", True, 0)]
                return parent_entry + dirs + files, None
            except PermissionError:
                return [], "Permission Denied: Unable to read directory"
            except Exception as ex:
                return [], str(ex)

        filter_text = ""
        selected_idx = 0
        scroll_offset = 0
        status_err = ""

        stdscr.timeout(-1)  # blocking input for modal
        try:
            curses.curs_set(0)
        except curses.error:
            pass

        while True:
            max_y, max_x = stdscr.getmaxyx()
            if max_y < 16 or max_x < 65:
                stdscr.timeout(100)
                return None

            entries, scan_err = _scan_dir(current_dir, filter_text)
            if scan_err:
                status_err = scan_err

            if selected_idx >= len(entries):
                selected_idx = max(0, len(entries) - 1)

            win_h = max(14, min(22, max_y - 2))
            win_w = max(58, min(80, max_x - 4))
            win_y = max(0, (max_y - win_h) // 2)
            win_x = max(0, (max_x - win_w) // 2)
            content_h = win_h - 7

            if selected_idx < scroll_offset:
                scroll_offset = selected_idx
            elif selected_idx >= scroll_offset + content_h:
                scroll_offset = selected_idx - content_h + 1

            # Fill modal background
            for r in range(win_h):
                stdscr.addstr(win_y + r, win_x, " " * (win_w - 1), curses.color_pair(self.C_DEFAULT))

            # Top border + Title
            border_top = "┌" + ("─" * (win_w - 3)) + "┐"
            stdscr.addstr(win_y, win_x, border_top[: win_w - 1], curses.color_pair(self.C_INFO))
            title = " SELECT LOG FILE (FILE BROWSER) "
            if len(title) < win_w - 4:
                stdscr.addstr(
                    win_y,
                    win_x + (win_w - len(title)) // 2,
                    title,
                    curses.color_pair(self.C_HEADER) | curses.A_BOLD,
                )

            # Line 1: Current Directory Path
            path_display = f" Path: {current_dir}"
            if len(path_display) > win_w - 4:
                path_display = " Path: .." + path_display[-(win_w - 10):]
            stdscr.addstr(win_y + 1, win_x, "│", curses.color_pair(self.C_INFO))
            stdscr.addstr(win_y + 1, win_x + 1, path_display[: win_w - 3], curses.color_pair(self.C_WARN) | curses.A_BOLD)
            stdscr.addstr(win_y + 1, win_x + win_w - 2, "│", curses.color_pair(self.C_INFO))

            # Line 2: Filter input
            filter_disp = f" Filter: [{filter_text}]"
            stdscr.addstr(win_y + 2, win_x, "│", curses.color_pair(self.C_INFO))
            stdscr.addstr(win_y + 2, win_x + 1, filter_disp[: win_w - 3], curses.color_pair(self.C_DEFAULT))
            tip = "(Type to filter, Tab auto)"
            if len(filter_disp) + len(tip) + 4 < win_w:
                stdscr.addstr(win_y + 2, win_x + win_w - len(tip) - 3, tip, curses.color_pair(self.C_MUTED))
            stdscr.addstr(win_y + 2, win_x + win_w - 2, "│", curses.color_pair(self.C_INFO))

            # Line 3: Separator
            border_sep = "├" + ("─" * (win_w - 3)) + "┤"
            stdscr.addstr(win_y + 3, win_x, border_sep[: win_w - 1], curses.color_pair(self.C_INFO))

            # Lines 4 to 4 + content_h: Directory entries
            visible_entries = entries[scroll_offset : scroll_offset + content_h]
            for row_i in range(content_h):
                curr_y = win_y + 4 + row_i
                stdscr.addstr(curr_y, win_x, "│", curses.color_pair(self.C_INFO))
                stdscr.addstr(curr_y, win_x + win_w - 2, "│", curses.color_pair(self.C_INFO))

                if row_i < len(visible_entries):
                    abs_i = scroll_offset + row_i
                    name, is_dir, size = visible_entries[row_i]
                    is_sel = (abs_i == selected_idx)

                    if is_dir:
                        icon = "📁 "
                        disp_name = ".. (Up one level)" if name == ".." else f"{name}/"
                        size_str = "<DIR>"
                        entry_color = self.C_INFO
                    else:
                        icon = "📄 "
                        disp_name = name
                        size_str = _format_size(size)
                        entry_color = (
                            self.C_SUCCESS
                            if any(name.endswith(s) for s in (".log", "_log", ".txt"))
                            else self.C_DEFAULT
                        )

                    avail_w = win_w - 4
                    name_max = max(10, avail_w - len(size_str) - 6)
                    if len(disp_name) > name_max:
                        disp_name = disp_name[: name_max - 2] + ".."
                    row_text = f" {icon}{disp_name:<{name_max}}  {size_str:>8} "
                    row_text = row_text[:avail_w].ljust(avail_w)

                    attr = curses.A_REVERSE if is_sel else curses.A_NORMAL
                    if is_sel:
                        stdscr.addstr(curr_y, win_x + 1, row_text, curses.color_pair(entry_color) | attr | curses.A_BOLD)
                    else:
                        stdscr.addstr(curr_y, win_x + 1, row_text, curses.color_pair(entry_color) | attr)

            # Line win_h - 3: Separator
            stdscr.addstr(win_y + win_h - 3, win_x, border_sep[: win_w - 1], curses.color_pair(self.C_INFO))

            # Line win_h - 2: Status / Selection preview
            stdscr.addstr(win_y + win_h - 2, win_x, "│", curses.color_pair(self.C_INFO))
            stdscr.addstr(win_y + win_h - 2, win_x + win_w - 2, "│", curses.color_pair(self.C_INFO))
            if status_err:
                err_msg = f" ! {status_err}"
                stdscr.addstr(win_y + win_h - 2, win_x + 1, err_msg[: win_w - 3], curses.color_pair(self.C_ALERT) | curses.A_BOLD)
            elif entries and 0 <= selected_idx < len(entries):
                sel_item = entries[selected_idx]
                if sel_item[1]:
                    sel_msg = f" Folder: {sel_item[0]}"
                else:
                    sel_msg = f" Target: {os.path.join(current_dir, sel_item[0])}"
                stdscr.addstr(win_y + win_h - 2, win_x + 1, sel_msg[: win_w - 3], curses.color_pair(self.C_MUTED))

            # Line win_h - 1: Bottom Help Bar
            help_text = "[↑/↓] Move [Enter] Pick [←/BS] Up [Tab] Auto [G] Path [Esc] Cancel"
            border_bot = "└" + ("─" * (win_w - 3)) + "┘"
            stdscr.addstr(win_y + win_h - 1, win_x, border_bot[: win_w - 1], curses.color_pair(self.C_INFO))
            if len(help_text) < win_w - 4:
                stdscr.addstr(
                    win_y + win_h - 1,
                    win_x + (win_w - len(help_text)) // 2,
                    help_text,
                    curses.color_pair(self.C_HEADER) | curses.A_BOLD,
                )

            stdscr.refresh()

            # Handle Keypress
            ch = stdscr.getch()
            if ch in (27,):  # Escape
                stdscr.timeout(100)
                return None

            elif ch == curses.KEY_UP:
                if selected_idx > 0:
                    selected_idx -= 1
                status_err = ""

            elif ch == curses.KEY_DOWN:
                if selected_idx < len(entries) - 1:
                    selected_idx += 1
                status_err = ""

            elif ch in (curses.KEY_PPAGE,):
                selected_idx = max(0, selected_idx - content_h)
                status_err = ""

            elif ch in (curses.KEY_NPAGE,):
                selected_idx = min(max(0, len(entries) - 1), selected_idx + content_h)
                status_err = ""

            elif ch in (curses.KEY_ENTER, 10, 13):
                status_err = ""
                if entries and 0 <= selected_idx < len(entries):
                    name, is_dir, _ = entries[selected_idx]
                    if is_dir:
                        if name == "..":
                            current_dir = os.path.dirname(os.path.abspath(current_dir))
                        else:
                            current_dir = os.path.abspath(os.path.join(current_dir, name))
                        filter_text = ""
                        selected_idx = 0
                        scroll_offset = 0
                    else:
                        chosen = os.path.abspath(os.path.join(current_dir, name))
                        stdscr.timeout(100)
                        return chosen

            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                status_err = ""
                if filter_text:
                    filter_text = filter_text[:-1]
                    selected_idx = 0
                    scroll_offset = 0
                else:
                    parent = os.path.dirname(os.path.abspath(current_dir))
                    if parent != os.path.abspath(current_dir):
                        current_dir = parent
                        selected_idx = 0
                        scroll_offset = 0

            elif ch == curses.KEY_LEFT:
                status_err = ""
                parent = os.path.dirname(os.path.abspath(current_dir))
                if parent != os.path.abspath(current_dir):
                    current_dir = parent
                    filter_text = ""
                    selected_idx = 0
                    scroll_offset = 0

            elif ch == ord("\t"):
                # Tab autocomplete
                candidates = [name for name, _, _ in entries if name != ".."]
                if candidates:
                    if len(candidates) == 1:
                        c_name = candidates[0]
                        c_isdir = entries[[e[0] for e in entries].index(c_name)][1]
                        if c_isdir:
                            current_dir = os.path.abspath(os.path.join(current_dir, c_name))
                            filter_text = ""
                            selected_idx = 0
                            scroll_offset = 0
                        else:
                            filter_text = c_name
                    else:
                        common = os.path.commonprefix(candidates)
                        if len(common) > len(filter_text):
                            filter_text = common

            elif ch in (ord("g"), ord("G")):
                # Direct path prompt
                manual = self._prompt_input(stdscr, "Enter manual file or directory path: ")
                if manual:
                    manual = os.path.expanduser(manual.strip())
                    if os.path.isfile(manual):
                        stdscr.timeout(100)
                        return os.path.abspath(manual)
                    elif os.path.isdir(manual):
                        current_dir = os.path.abspath(manual)
                        filter_text = ""
                        selected_idx = 0
                        scroll_offset = 0
                        status_err = ""
                    else:
                        status_err = f"Path not found: {manual}"

            elif 32 <= ch <= 126:
                filter_text += chr(ch)
                selected_idx = 0
                scroll_offset = 0
                status_err = ""

    def _handle_key(self, stdscr, key: int) -> None:
        screens = self.get_screens()

        if key in (ord("q"), ord("Q")):
            if hasattr(self, "_showing_stats") and self._showing_stats:
                self._showing_stats = False
                self.set_status("Panel de estadísticas cerrado.")
                return
            self.running = False

        elif ord("0") <= key <= ord("9"):
            # Direct screen jump (0 = Global, 1..N = log screens)
            idx = key - ord("0")
            if idx < len(screens):
                self.active_screen_idx = idx
                self.stream_scroll_offset = 0
                self.set_status(f"Switched to screen {idx}: {screens[idx]['name']}")
            else:
                self.set_status(f"Screen {idx} does not exist (max: {len(screens) - 1})")

        elif key in (ord("]"), ord("n"), ord("N"), curses.KEY_RIGHT):
            # Next screen
            if screens:
                self.active_screen_idx = (self.active_screen_idx + 1) % len(screens)
                self.stream_scroll_offset = 0
                self.set_status(f"Switched to screen {self.active_screen_idx}: {screens[self.active_screen_idx]['name']}")

        elif key in (ord("["), curses.KEY_LEFT):
            # Previous screen
            if screens:
                self.active_screen_idx = (self.active_screen_idx - 1) % len(screens)
                self.stream_scroll_offset = 0
                self.set_status(f"Switched to screen {self.active_screen_idx}: {screens[self.active_screen_idx]['name']}")

        elif key in (ord("+"), ord("o"), ord("O")):
            # Dynamically add log file using the interactive file browser
            selected_path = self._browse_file(stdscr)
            if selected_path:
                default_alias = os.path.basename(selected_path)
                alias = self._prompt_input(stdscr, f"Screen alias (default: {default_alias}): ")
                alias = alias.strip() if alias else default_alias
                if not alias:
                    alias = default_alias

                if self.watcher_manager and alias in self.watcher_manager.watchers:
                    self.set_status(f"Screen '{alias}' is already being monitored.")
                else:
                    if self.watcher_manager:
                        self.watcher_manager.add_watcher(name=alias, path=selected_path, auto_start=True)
                    self.config.add_log_file(alias, selected_path, persist=True)
                    new_screens = self.get_screens()
                    for idx, scr in enumerate(new_screens):
                        if scr["name"] == alias:
                            self.active_screen_idx = idx
                            break
                    self.set_status(f"Added and switched to: {alias} ({selected_path})")
            else:
                self.set_status("Log file selection cancelled.")

        elif key in (ord("-"), ord("x"), ord("X")):
            # Close current screen (disallowed on screen 0)
            if self.active_screen_idx == 0:
                self.set_status("Cannot close Screen 0 (GLOBAL).")
            elif self.active_screen_idx < len(screens):
                cur_name = screens[self.active_screen_idx]["name"]
                confirm = self._prompt_input(stdscr, f"Close screen '{cur_name}'? (y/N): ")
                if confirm.lower() in ("y", "yes"):
                    if self.watcher_manager:
                        self.watcher_manager.remove_watcher(cur_name)
                    self.config.remove_log_file(cur_name, persist=True)
                    self.active_screen_idx = 0
                    self.set_status(f"Closed screen '{cur_name}'. Switched to GLOBAL.")

        elif key in (ord("s"), ord("S")):
            # Toggle focus between bans panel and stream panel in split mode
            if self.view_mode == "split":
                self.focused_pane = "stream" if self.focused_pane == "bans" else "bans"
                self.set_status(f"Panel enfocado: {self.focused_pane.upper()} (Usa flechas ↑/↓ para navegar)")
            elif self.view_mode == "bans":
                self.view_mode = "stream"
                self.focused_pane = "stream"
                self.set_status("Cambiado a modo STREAM")
            else:
                self.view_mode = "bans"
                self.focused_pane = "bans"
                self.set_status("Cambiado a modo BANS")

        elif key == ord("\t"):
            # Tab switches focus between BANS and STREAM in split mode, or cycles back to split from single-panel
            if self.view_mode == "split":
                self.focused_pane = "stream" if self.focused_pane == "bans" else "bans"
                self.set_status(f"Panel enfocado: {self.focused_pane.upper()}")
            else:
                self.view_mode = "split"
                self.focused_pane = "bans"
                self.set_status(f"Modo de vista: {self.view_mode.upper()}")

        elif key in (ord("v"), ord("V")):
            # Cycle view mode
            if self.view_mode == "split":
                self.view_mode = "bans"
                self.focused_pane = "bans"
            elif self.view_mode == "bans":
                self.view_mode = "stream"
                self.focused_pane = "stream"
            else:
                self.view_mode = "split"
                self.focused_pane = "bans"
            self.set_status(f"Modo de vista: {self.view_mode.upper()}")

        elif key in (ord("e"), ord("E")):
            # Toggle statistics screen
            if hasattr(self, '_showing_stats') and self._showing_stats:
                self._showing_stats = False
                self.set_status("Panel de estadísticas cerrado.")
            else:
                self._showing_stats = True
                self._update_stats_async(force=True)
                self.set_status("Abriendo panel de estadísticas...")

        elif key in (ord("r"), ord("R")):
            if hasattr(self, '_showing_stats') and self._showing_stats:
                self._update_stats_async(force=True)
                self.set_status("Actualizando estadísticas...")

        elif key in (ord("z"), ord("Z")):
            if hasattr(self, '_showing_stats') and self._showing_stats:
                if self.storage:
                    self.storage.reset_stats()
                if hasattr(self, "detector"):
                    self.detector.reset_counters()
                if hasattr(self, "recent_attacks"):
                    self.recent_attacks.clear()
                if hasattr(self, "screen_attacks"):
                    for dq in self.screen_attacks.values():
                        dq.clear()
                with self._analytics_lock:
                    self._stats_data = None
                self._update_stats_async(force=True)
                self.set_status("Estadísticas reseteadas (a cero).")

        elif key == 27 or key == 255:
            # ESC key - close stats screen
            if hasattr(self, '_showing_stats') and self._showing_stats:
                self._showing_stats = False
                self.set_status("Panel de estadísticas cerrado.")

        elif key in (curses.KEY_UP, ord("k")):
            if self.view_mode == "stream" or (self.view_mode == "split" and self.focused_pane == "stream"):
                if self.stream_scroll_offset > 0:
                    self.stream_scroll_offset -= 1
                    if self.stream_scroll_offset == 0:
                        self.set_status("Stream: EN VIVO (Live)")
                    else:
                        self.set_status(f"Stream: +{self.stream_scroll_offset} eventos")
            else:
                if self.selected_idx > 0:
                    self.selected_idx -= 1

        elif key in (curses.KEY_DOWN, ord("j")):
            if self.view_mode == "stream" or (self.view_mode == "split" and self.focused_pane == "stream"):
                is_global = (self.active_screen_idx == 0)
                screens = self.get_screens()
                current_screen = screens[self.active_screen_idx] if self.active_screen_idx < len(screens) else screens[0]
                all_attacks = self.recent_attacks if is_global else self.screen_attacks.get(current_screen["id"], [])
                max_y, _ = stdscr.getmaxyx()
                table_h = max(1, max_y - 9)
                max_scroll = max(0, len(all_attacks) - table_h)
                if self.stream_scroll_offset < max_scroll:
                    self.stream_scroll_offset += 1
                    self.set_status(f"Stream: +{self.stream_scroll_offset} eventos (hacia más antiguos) [End: En Vivo]")
            else:
                bans_count = len(self.firewall.get_active_bans_list())
                if self.selected_idx < bans_count - 1:
                    self.selected_idx += 1

        elif key in (curses.KEY_NPAGE,):  # Page Down: scroll down into older attacks
            is_global = (self.active_screen_idx == 0)
            screens = self.get_screens()
            current_screen = screens[self.active_screen_idx] if self.active_screen_idx < len(screens) else screens[0]
            all_attacks = self.recent_attacks if is_global else self.screen_attacks.get(current_screen["id"], [])
            max_y, _ = stdscr.getmaxyx()
            table_h = max(1, max_y - 9)
            step = max(1, table_h // 2)
            max_scroll = max(0, len(all_attacks) - table_h)
            self.stream_scroll_offset = min(max_scroll, self.stream_scroll_offset + step)
            self.set_status(f"Stream: +{self.stream_scroll_offset}/{max_scroll} eventos [End: Volver a En Vivo]")

        elif key in (curses.KEY_PPAGE,):  # Page Up: scroll up towards newer attacks / live
            max_y, _ = stdscr.getmaxyx()
            table_h = max(1, max_y - 9)
            step = max(1, table_h // 2)
            self.stream_scroll_offset = max(0, self.stream_scroll_offset - step)
            if self.stream_scroll_offset == 0:
                self.set_status("Stream: EN VIVO (Live)")
            else:
                self.set_status(f"Stream: +{self.stream_scroll_offset} eventos [End: Volver a En Vivo]")

        elif key in (curses.KEY_HOME,):  # Home: jump to oldest events in memory
            is_global = (self.active_screen_idx == 0)
            screens = self.get_screens()
            current_screen = screens[self.active_screen_idx] if self.active_screen_idx < len(screens) else screens[0]
            all_attacks = self.recent_attacks if is_global else self.screen_attacks.get(current_screen["id"], [])
            max_y, _ = stdscr.getmaxyx()
            table_h = max(1, max_y - 9)
            self.stream_scroll_offset = max(0, len(all_attacks) - table_h)
            self.set_status(f"Stream: Inicio del historial (+{self.stream_scroll_offset} eventos) [End: En Vivo]")

        elif key in (curses.KEY_END,):  # End: jump directly to live head
            self.stream_scroll_offset = 0
            self.set_status("Stream: EN VIVO (Live)")

        elif key in (curses.KEY_ENTER, 10, 13):
            bans = self.firewall.get_active_bans_list()
            if bans and 0 <= self.selected_idx < len(bans):
                self._show_ban_detail_modal(stdscr, bans[self.selected_idx])

        elif key == ord("u"):
            # Prompt for IP to unban, defaulting to the selected one
            bans = self.firewall.get_active_bans_list()
            default_ip = ""
            if bans and 0 <= self.selected_idx < len(bans):
                default_ip = bans[self.selected_idx].ip
                
            prompt_str = f"Enter IP/Subnet to UNBAN [Default: {default_ip}]: " if default_ip else "Enter IP/Subnet to UNBAN: "
            inp = self._prompt_input(stdscr, prompt_str)
            
            target_ip = inp.strip() if inp and inp.strip() else default_ip
            
            if target_ip:
                success = self.firewall.unban_anywhere(target_ip)
                if success:
                    self.set_status(f"Unbanned IP/Subnet: {target_ip}")
                else:
                    self.set_status(f"Could not find or unban: {target_ip}")
            else:
                self.set_status("Unban cancelled.")

        elif key == ord("U"):
            # External rules panel: show fail2ban/manual rules and allow unban
            self._show_external_rules_panel(stdscr)

        elif key in (ord("b"), ord("B")):
            # Manual ban modal
            inp = self._prompt_input(stdscr, "Enter IP or Subnet to BAN (e.g. 1.2.3.4 or 1.2.3.0/24): ")
            if inp:
                target = self.config.get_ban_target(inp)
                if not target:
                    # Not a valid IP/CIDR: refuse instead of forwarding raw text
                    self.set_status(f"⚠️ '{inp[:40]}' is not a valid IP or CIDR network.")
                else:
                    banned = self.firewall.ban_ip(
                        ip=target,
                        reason="Manual Ban via TUI",
                        matched_pattern="manual",
                        duration=self.config.default_ban_duration,
                        config=self.config,
                    )
                    if banned:
                        self.set_status(f"Manually banned target: {target}")
                    else:
                        self.set_status(f"⚠️ Target {target} is whitelisted! Ban refused.")

        elif key in (ord("a"), ord("A")):
            # Add custom attack rule
            pattern = self._prompt_input(stdscr, "Enter attack string/path to block (e.g. /my-admin): ")
            if pattern:
                added = self.config.add_user_pattern(pattern)
                if added:
                    self.detector.reload_rules()
                    self.set_status(f"Added and saved rule: {pattern}")
                else:
                    self.set_status(f"Rule already exists: {pattern}")

        elif key in (ord("d"), ord("D")):
            # Remove custom attack rule
            user_patterns = self.config.raw_config.get("user_patterns", [])
            if not user_patterns:
                self.set_status("No user-defined rules to remove.")
                return

            max_y, max_x = stdscr.getmaxyx()
            if max_y < 12 or max_x < 50:
                self.set_status("Screen too small for rule list.")
                return

            selected_idx = 0
            scroll_offset = 0

            while True:
                stdscr.timeout(200)
                max_y, max_x = stdscr.getmaxyx()
                if max_y < 12 or max_x < 50:
                    self.set_status("Screen too small for rule list.")
                    break

                modal_h = min(len(user_patterns) + 8, max_y - 4)
                modal_y = max(0, (max_y - modal_h) // 2)
                modal_x = max(0, (max_x - 50) // 2)

                # Clear modal area
                for r in range(max_y):
                    stdscr.addstr(r, 0, " " * (max_x - 1))

                stdscr.addstr(modal_y, modal_x, " REMOVE USER RULE ", curses.color_pair(self.C_ALERT) | curses.A_BOLD)
                stdscr.addstr(modal_y + 1, modal_x, "─" * 48, curses.color_pair(self.C_ALERT))

                display_count = min(len(user_patterns), modal_h - 5)
                if display_count < 1:
                    display_count = 1

                if selected_idx < scroll_offset:
                    scroll_offset = selected_idx
                elif selected_idx >= scroll_offset + display_count:
                    scroll_offset = selected_idx - display_count + 1

                for i in range(display_count):
                    list_idx = scroll_offset + i
                    if list_idx >= len(user_patterns):
                        break
                    y = modal_y + 2 + i
                    idx_str = f"  {list_idx + 1:>3}. "
                    line = f"{idx_str}{user_patterns[list_idx]}"[:max_x - modal_x - 2]
                    if list_idx == selected_idx:
                        stdscr.addstr(y, modal_x, line[:max_x - modal_x - 1], curses.color_pair(self.C_ALERT) | curses.A_REVERSE | curses.A_BOLD)
                    else:
                        stdscr.addstr(y, modal_x, line[:max_x - modal_x - 1], curses.color_pair(self.C_DEFAULT))

                footer_y = modal_y + display_count + 2
                if footer_y < max_y - 1:
                    stdscr.addstr(footer_y, modal_x, " [Enter] Remove   [Esc] Cancel ", curses.color_pair(self.C_WARN))

                stdscr.refresh()

                key = stdscr.getch()
                if key in (curses.KEY_UP, ord("k")):
                    selected_idx = max(0, selected_idx - 1)
                elif key in (curses.KEY_DOWN, ord("j")):
                    selected_idx = min(len(user_patterns) - 1, selected_idx + 1)
                elif key in (curses.KEY_ENTER, 10, 13):
                    chosen = user_patterns[selected_idx]
                    removed = self.config.remove_user_pattern(chosen)
                    if removed:
                        self.detector.reload_rules()
                        user_patterns = self.config.raw_config.get("user_patterns", [])
                        self.set_status(f"Removed rule: {chosen}")
                        break
                    else:
                        self.set_status(f"Failed to remove: {chosen}")
                elif key in (27, ord("q")):
                    break

            stdscr.timeout(100)

        elif key in (ord("m"), ord("M")):
            # Toggle dry-run / live mode
            is_dry, status_msg = self.firewall.toggle_dry_run()
            self.set_status(status_msg)

        elif key in (ord("p"), ord("P")):
            self.paused = not self.paused
            self.set_status("Stream PAUSED" if self.paused else "Stream RESUMED")

        elif key in (ord("c"), ord("C")):
            # Show live configuration manager modal
            self._show_config_modal(stdscr)

        elif key in (ord("l"), ord("L")):
            # Clear expired / unbanned records from memory
            removed = self.firewall.clear_expired()
            self.set_status(f"Cleaned {removed} expired record(s) from display.")

        elif key in (ord('w'), ord('W')):
            self._show_waf_modal(stdscr)

        elif key in (ord('g'), ord('G')):
            self._show_410_modal(stdscr)

        elif key in (ord("i"), ord("I")):
            # Show copyright / about modal
            self._show_about_modal(stdscr)

    def _show_ban_detail_modal(self, stdscr, ban: BanRecord) -> None:
        """Display detailed modal for a specific banned/errored IP or subnet."""
        max_y, max_x = stdscr.getmaxyx()
        if max_y < 14 or max_x < 55:
            self.set_status("Screen too small for detail modal.")
            return

        modal_w = min(78, max_x - 4)
        modal_h = min(17, max_y - 4)
        modal_y = max(1, (max_y - modal_h) // 2)
        modal_x = max(1, (max_x - modal_w) // 2)

        while True:
            # Clear modal area
            for r in range(modal_y, modal_y + modal_h):
                stdscr.addstr(r, modal_x, " " * modal_w, curses.color_pair(self.C_MUTED))

            # Header
            header_title = f" DETALLES DE BLOQUEO: {ban.ip} "
            header_color = self.C_WARN if ban.status == "ERROR" else self.C_ALERT
            stdscr.addstr(modal_y, modal_x + 2, header_title[:modal_w - 4], curses.color_pair(header_color) | curses.A_BOLD)
            stdscr.addstr(modal_y + 1, modal_x + 1, "─" * (modal_w - 2), curses.color_pair(self.C_MUTED))

            # Format info lines
            c_code = getattr(ban, "country", "??")
            rem = f"{ban.remaining_seconds}s" if ban.ban_duration > 0 else "PERMANENTE"
            banned_time = datetime.fromtimestamp(ban.banned_at).strftime("%d/%m/%Y %H:%M:%S")

            lines = [
                f"  Objetivo/Subred:   {ban.ip} [{c_code}]",
                f"  Estado actual:     {ban.status} (Backend: {ban.backend})",
                f"  Motivo / Regla:    {ban.reason}",
                f"  Patrón detectado:  {ban.matched_pattern}",
                f"  Ataques / Hits:    {ban.attack_count}",
                f"  Fecha de baneo:    {banned_time} (TTL restante: {rem})",
            ]
            if ban.last_url:
                lines.append(f"  Última URL:        {ban.last_url[:modal_w - 24]}")

            curr_y = modal_y + 2
            for line in lines:
                if curr_y < modal_y + modal_h - 4:
                    stdscr.addstr(curr_y, modal_x + 1, line[:modal_w - 2], curses.color_pair(self.C_DEFAULT))
                    curr_y += 1

            # If ERROR, show explanation and error message
            if ban.status == "ERROR":
                curr_y += 1
                if curr_y < modal_y + modal_h - 3:
                    err_label = f"  ⚠️ ERROR CORTAFUEGOS: {ban.error_message or 'Fallo al ejecutar iptables/nft/ufw'}"
                    stdscr.addstr(curr_y, modal_x + 1, err_label[:modal_w - 2], curses.color_pair(self.C_ALERT) | curses.A_BOLD)
                    curr_y += 1
                if curr_y < modal_y + modal_h - 2:
                    note = "  Nota: Regla NO activa en el kernel (las peticiones siguen entrando)."
                    stdscr.addstr(curr_y, modal_x + 1, note[:modal_w - 2], curses.color_pair(self.C_WARN))
                    curr_y += 1

            # Footer
            footer_y = modal_y + modal_h - 2
            help_str = " [R] Reintentar bloqueo   [U] Desbanear   [Esc/Enter] Cerrar "
            stdscr.addstr(footer_y, modal_x + 2, help_str[:modal_w - 4], curses.color_pair(self.C_HEADER) | curses.A_BOLD)

            stdscr.refresh()
            k = stdscr.getch()
            if k in (27, 10, 13, ord("q"), ord("Q")):
                break
            elif k in (ord("r"), ord("R")):
                # Retry ban
                self.firewall.ban_ip(
                    ip=ban.ip,
                    reason=ban.reason,
                    matched_pattern=ban.matched_pattern,
                    duration=ban.ban_duration,
                    config=self.config,
                )
                if ban.status != "ERROR":
                    self.set_status(f"Bloqueo reintentado con éxito para {ban.ip}")
                else:
                    self.set_status(f"⚠️ Reintento falló para {ban.ip}: {ban.error_message}")
                break
            elif k in (ord("u"), ord("U")):
                self.firewall.unban_anywhere(ban.ip)
                self.set_status(f"Desbaneado: {ban.ip}")
                break

    def _show_about_modal(self, stdscr) -> None:
        """Display copyright / about information modal."""
        max_y, max_x = stdscr.getmaxyx()
        if max_y < 12 or max_x < 50:
            self.set_status("Screen too small for info panel.")
            return

        # Store current state
        prev_running = self.running
        prev_status = self.status_msg

        # Draw overlay background
        for r in range(max_y):
            stdscr.addstr(r, 0, " " * (max_x - 1), curses.color_pair(self.C_MUTED))

        # Title
        title = " ABOUT UTILSEC SENTINEL "
        border_line = "─" * (len(title) + 2)
        stdscr.addstr(max_y // 2 - 6, 0, " " * (max_x - 1))
        stdscr.addstr(max_y // 2 - 6, (max_x - len(title)) // 2, f" {title} ", curses.color_pair(self.C_HEADER) | curses.A_BOLD)
        stdscr.addstr(max_y // 2 - 5, (max_x - len(border_line)) // 2, border_line, curses.color_pair(self.C_INFO))

        lines = [
            "",
            "  UtilSec Sentinel - Real-time Web Security Monitor",
            "  & Automatic Firewall Ban Tool",
            "",
            "  Developed by Sientia Open Source Labs",
            "  https://github.com/pbenav",
            "",
            "  Licensed under GNU Affero General Public License v3.0 (AGPL-3.0)",
            "  Copyright (C) 2025-2026 Sientia Open Source Labs",
            "",
            "  This is free software: you are free to change and redistribute it",
            "  under the terms of the AGPL-3.0 license.",
            "",
            "  Support open source development:",
            "  Patreon:  https://www.patreon.com/cw/sientia",
            "  Buy Me:   https://buymeacoffee.com/sientia",
            "",
            "  Press [Esc] or [I] to close",
        ]

        start_y = max_y // 2 - 4
        for i, line in enumerate(lines):
            y = start_y + i
            if 0 <= y < max_y - 1:
                x = (max_x - len(line)) // 2
                if x < 1:
                    x = 1
                if len(line) > max_x - 2:
                    line = line[: max_x - 4] + ".."
                attr = curses.color_pair(self.C_DEFAULT)
                if "Sientia Open Source Labs" in line:
                    attr = curses.color_pair(self.C_SUCCESS) | curses.A_BOLD
                elif "AGPL-3.0" in line:
                    attr = curses.color_pair(self.C_WARN) | curses.A_BOLD
                elif "Patreon" in line or "Buy Me" in line:
                    attr = curses.color_pair(self.C_INFO)
                stdscr.addstr(y, x, line, attr)

        stdscr.refresh()

        # Wait for escape or 'i' to close
        while True:
            ch = stdscr.getch()
            if ch in (27, ord("i"), ord("I")):
                break

        # Restore state
        self.status_msg = prev_status
        self.running = prev_running

    def _show_unban_modal(self, stdscr) -> None:
        """Display interactive modal to unban an IP from the firewall ban list."""
        max_y, max_x = stdscr.getmaxyx()
        if max_y < 12 or max_x < 50:
            self.set_status("Screen too small for unban panel.")
            return

        prev_running = self.running
        prev_status = self.status_msg
        bans = self.firewall.get_active_bans_list()
        selected_idx = 0
        scroll_offset = 0

        while True:
            stdscr.erase()
            stdscr.bkgd(' ', curses.color_pair(self.C_DEFAULT))

            # Calculate modal dimensions
            modal_h = min(len(bans) + 10, max_y - 4)
            modal_w = min(80, max_x - 4)
            start_y = (max_y - modal_h) // 2
            start_x = (max_x - modal_w) // 2

            # Draw modal background
            for r in range(modal_h):
                for c in range(modal_w):
                    if 0 <= start_y + r < max_y and 0 <= start_x + c < max_x:
                        stdscr.addch(start_y + r, start_x + c, ' ', curses.color_pair(self.C_MUTED))

            # Title
            title = " UNBAN FROM FIREWALL "
            border_line = "─" * len(title)
            stdscr.addstr(start_y, start_x + (len(border_line) - len(title)) // 2,
                          f" {title} ", curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            stdscr.addstr(start_y + 1, start_x + (len(border_line) - len(border_line)) // 2,
                          border_line, curses.color_pair(self.C_INFO))

            # Column widths
            col_ip = 23
            col_reason = 30
            col_status = 8
            col_hits = 5

            # Column headers
            hdr_row = start_y + 3
            stdscr.addstr(hdr_row, start_x + 1, 
                          f"  {'#':>4} {'IP/NET':<{col_ip}} {'REASON':<{col_reason}} {'HITS':>{col_hits}}  {'STATUS':<{col_status}}",
                          curses.color_pair(self.C_INFO) | curses.A_UNDERLINE)
            
            # Instructions
            instr_y = start_y + 4
            stdscr.addstr(instr_y, start_x + 2, "↑/↓ Navigate  Enter Unban  [Esc] Cancel  [M] Manual",
                          curses.color_pair(self.C_MUTED))

            # List bans with scroll
            list_start_y = start_y + 6
            display_count = min(len(bans), modal_h - 9)
            
            # Adjust scroll offset to keep selected item visible
            if selected_idx < scroll_offset:
                scroll_offset = selected_idx
            elif selected_idx >= scroll_offset + display_count:
                scroll_offset = selected_idx - display_count + 1

            for i in range(display_count):
                list_idx = scroll_offset + i
                if list_idx < len(bans):
                    ban = bans[list_idx]
                    reason_disp = ban.reason[:col_reason]
                    if len(ban.reason) > col_reason:
                        reason_disp += ".."
                    c_code = getattr(ban, 'country', '??')
                    disp_ip = f"[{c_code}] {ban.ip}"
                    line = f"  {list_idx + 1:>4}. {disp_ip:<{col_ip}} {reason_disp:<{col_reason}} {ban.attack_count:>{col_hits}}  {ban.status:<{col_status}}"
                    if len(line) > modal_w - 2:
                        line = line[:modal_w - 4] + ".."
                    y = list_start_y + i
                    if 0 <= y < max_y - 1:
                        # Use the same alignment for selected and unselected lines.
                        # Previously the selected line was padded with extra spaces
                        # which visually moved it to the right. Render the exact
                        # line content and use attributes (reverse/bold) to highlight.
                        if list_idx == selected_idx:
                            attr = curses.A_REVERSE | curses.A_BOLD
                            color = self.C_WARN
                        else:
                            attr = curses.A_NORMAL
                            color = self.C_DEFAULT

                        stdscr.addstr(y, start_x + 1, line, curses.color_pair(color) | attr)

            # Show scroll indicator
            if len(bans) > display_count:
                scroll_info = f"  [{selected_idx + 1}/{len(bans)}] Page {scroll_offset // display_count + 1}"
                stdscr.addstr(list_start_y + display_count, start_x + 1, scroll_info,
                              curses.color_pair(self.C_MUTED))

            # If no bans, show message
            if not bans:
                msg = "  No active bans in firewall"
                stdscr.addstr(list_start_y, start_x + 2, msg, curses.color_pair(self.C_MUTED))

            # Manual input hint
            hint_y = list_start_y + display_count + 1
            if hint_y < max_y - 1:
                stdscr.addstr(hint_y, start_x + 2, "[M] Enter IP manually to unban",
                              curses.color_pair(self.C_INFO))

            stdscr.refresh()

            # Wait for key
            stdscr.nodelay(False)
            ch = stdscr.getch()
            stdscr.nodelay(True)

            if ch == 27:
                # Escape — cancel
                break
            elif ch == curses.KEY_UP:
                if selected_idx > 0:
                    selected_idx -= 1
            elif ch == curses.KEY_DOWN:
                if selected_idx < len(bans) - 1:
                    selected_idx += 1
            elif ch == curses.KEY_PPAGE:
                # Page Up
                selected_idx = max(0, selected_idx - display_count)
            elif ch == curses.KEY_NPAGE:
                # Page Down
                selected_idx = min(len(bans) - 1, selected_idx + display_count)
            elif ch == curses.KEY_HOME:
                selected_idx = 0
            elif ch == curses.KEY_END:
                selected_idx = len(bans) - 1
            elif ch in (10, 13, curses.KEY_ENTER):
                # Enter — unban selected IP
                if bans:
                    target_ip = bans[selected_idx].ip
                    self.firewall.unban_ip(target_ip, manual=True)
                    self.status_msg = f"Unbanned: {target_ip}"
                    bans = self.firewall.get_active_bans_list()
                    if selected_idx >= len(bans):
                        selected_idx = max(0, len(bans) - 1)
                    continue
            elif ch in (ord("m"), ord("M")):
                # Manual input mode
                stdscr.nodelay(False)
                stdscr.erase()
                stdscr.bkgd(' ', curses.color_pair(self.C_DEFAULT))

                manual_title = " MANUAL UNBAN "
                manual_border = "─" * len(manual_title)
                stdscr.addstr(start_y, start_x + (len(manual_border) - len(manual_title)) // 2,
                              f" {manual_title} ", curses.color_pair(self.C_WARN) | curses.A_BOLD)
                stdscr.addstr(start_y + 1, start_x + (len(manual_border) - len(manual_border)) // 2,
                              manual_border, curses.color_pair(self.C_INFO))

                prompt_line = "  Enter IP or Subnet to UNBAN (e.g. 1.2.3.4 or 1.2.3.0/24):"
                stdscr.addstr(start_y + 3, start_x + 1, prompt_line, curses.color_pair(self.C_INFO))
                stdscr.addstr(start_y + 4, start_x + 1, "  " + "_" * 40, curses.color_pair(self.C_MUTED))
                stdscr.refresh()

                # Read input
                input_val = ""
                cursor_y = start_y + 4
                cursor_x = start_x + 3
                while True:
                    stdscr.nodelay(False)
                    ch = stdscr.getch()
                    stdscr.nodelay(True)

                    if ch in (27, 10, 13, curses.KEY_ENTER):
                        # Escape or Enter to confirm
                        break
                    elif ch in (curses.KEY_BACKSPACE, 127, 8):
                        if input_val:
                            input_val = input_val[:-1]
                    elif 32 <= ch <= 126:
                        input_val += chr(ch)

                    # Update display
                    stdscr.addstr(cursor_y, cursor_x, input_val.ljust(40)[:40] + " ",
                                  curses.color_pair(self.C_SUCCESS) | curses.A_BOLD)
                    stdscr.refresh()

                if input_val:
                    result = self.firewall.unban_ip(input_val, manual=True)
                    if result:
                        self.status_msg = f"Unbanned: {input_val}"
                    else:
                        self.status_msg = f"No active ban found for: {input_val}"
                    break

        # Restore state
        self.status_msg = prev_status
        self.running = prev_running

    def _show_external_rules_panel(self, stdscr) -> None:
        """Display external firewall rules (fail2ban, manual) not managed by UtilSec.
        
        Shows rules that were created by fail2ban or manual iptables/ufw commands.
        Allows unban via fail2ban-client for fail2ban rules, or direct iptables/ufw delete.
        """
        max_y, max_x = stdscr.getmaxyx()
        if max_y < 12 or max_x < 70:
            self.set_status("Screen too small for external rules panel.")
            return

        prev_running = self.running
        prev_status = self.status_msg

        # Get external firewall rules (fail2ban, manual) plus diagnostics
        fw_rules, diagnostics = self.firewall.scan_external_rules_debug()
        selected_idx = 0
        scroll_offset = 0

        while True:
            stdscr.erase()
            stdscr.bkgd(' ', curses.color_pair(self.C_DEFAULT))

            # Calculate modal dimensions
            modal_h = min(len(fw_rules) + 10, max_y - 4)
            modal_w = min(80, max_x - 4)
            start_y = (max_y - modal_h) // 2
            start_x = (max_x - modal_w) // 2

            # Draw modal background
            for r in range(modal_h):
                for c in range(modal_w):
                    if 0 <= start_y + r < max_y and 0 <= start_x + c < max_x:
                        stdscr.addch(start_y + r, start_x + c, ' ', curses.color_pair(self.C_MUTED))

            # Title
            title = " EXTERNAL FIREWALL RULES "
            border_line = "─" * len(title)
            stdscr.addstr(start_y, start_x + (len(border_line) - len(title)) // 2,
                          f" {title} ", curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            stdscr.addstr(start_y + 1, start_x + (len(border_line) - len(border_line)) // 2,
                          border_line, curses.color_pair(self.C_INFO))

            # Column widths
            col_ip = 23
            col_source = 12
            col_reason = 28
            col_rule = 5

            # Column headers
            hdr_row = start_y + 3
            stdscr.addstr(hdr_row, start_x + 1,
                          f"  {'#':>4} {'IP/NET':<{col_ip}} {'SOURCE':<{col_source}} {'REASON':<{col_reason}} {'RULE':>{col_rule}}",
                          curses.color_pair(self.C_INFO) | curses.A_UNDERLINE)

            # Instructions
            instr_y = start_y + 4
            stdscr.addstr(instr_y, start_x + 2,
                          "↑/↓ Navigate  Enter Unban  [Esc] Cancel  [F]ail2ban  [I]ptables  [S]earch",
                          curses.color_pair(self.C_MUTED))

            # List rules with scroll
            list_start_y = start_y + 6
            display_count = min(len(fw_rules), modal_h - 9)

            # Adjust scroll offset
            if selected_idx < scroll_offset:
                scroll_offset = selected_idx
            elif selected_idx >= scroll_offset + display_count:
                scroll_offset = selected_idx - display_count + 1

            for i in range(display_count):
                list_idx = scroll_offset + i
                if list_idx < len(fw_rules):
                    rule = fw_rules[list_idx]
                    source_disp = rule.source.upper()[:col_source]
                    reason_disp = rule.reason[:col_reason]
                    if len(rule.reason) > col_reason:
                        reason_disp += ".."
                    line = f"  {list_idx + 1:>4}. {rule.ip:<{col_ip}} {source_disp:<{col_source}} {reason_disp:<{col_reason}} {rule.rule_num:>{col_rule}}"
                    if len(line) > modal_w - 2:
                        line = line[:modal_w - 4] + ".."
                    y = list_start_y + i
                    if 0 <= y < max_y - 1:
                        if list_idx == selected_idx:
                            stdscr.addstr(y, start_x + 1, f" {line} ",
                                          curses.color_pair(self.C_WARN) | curses.A_BOLD)
                        else:
                            stdscr.addstr(y, start_x + 1, line, curses.color_pair(self.C_DEFAULT))

            # Show scroll indicator
            if len(fw_rules) > display_count:
                scroll_info = f"  [{selected_idx + 1}/{len(fw_rules)}] Page {scroll_offset // display_count + 1}"
                stdscr.addstr(list_start_y + display_count, start_x + 1, scroll_info,
                              curses.color_pair(self.C_MUTED))

            # If no rules, show message
            if not fw_rules:
                msg = "  No external firewall rules detected"
                stdscr.addstr(list_start_y, start_x + 2, msg, curses.color_pair(self.C_MUTED))
                # Show diagnostics lines below if any
                dx = 0
                for d in diagnostics[: (modal_h - 10) ]:
                    if list_start_y + 2 + dx < start_y + modal_h - 2:
                        stdscr.addstr(list_start_y + 2 + dx, start_x + 2, f"! {d}", curses.color_pair(self.C_WARN))
                        dx += 1

            # Status hint
            hint_y = list_start_y + display_count + 1
            if hint_y < max_y - 1:
                stdscr.addstr(hint_y, start_x + 2,
                              f"Rules detected: {len(fw_rules)} (fail2ban/manual only)",
                              curses.color_pair(self.C_INFO))
                # If there are diagnostics but rules exist, show a compact notice
                if diagnostics:
                    diag_msg = diagnostics[0][: (modal_w - 6)]
                    stdscr.addstr(hint_y + 1, start_x + 2, f"! {diag_msg}", curses.color_pair(self.C_WARN))

            stdscr.refresh()

            # Wait for key
            stdscr.nodelay(False)
            ch = stdscr.getch()
            stdscr.nodelay(True)

            if ch == 27:
                # Escape — cancel
                break
            elif ch == curses.KEY_UP:
                if selected_idx > 0:
                    selected_idx -= 1
            elif ch == curses.KEY_DOWN:
                if selected_idx < len(fw_rules) - 1:
                    selected_idx += 1
            elif ch == curses.KEY_PPAGE:
                selected_idx = max(0, selected_idx - display_count)
            elif ch == curses.KEY_NPAGE:
                selected_idx = min(len(fw_rules) - 1, selected_idx + display_count)
            elif ch == curses.KEY_HOME:
                selected_idx = 0
            elif ch == curses.KEY_END:
                selected_idx = len(fw_rules) - 1
            elif ch in (10, 13, curses.KEY_ENTER):
                # Enter — unban selected rule
                if fw_rules:
                    rule = fw_rules[selected_idx]
                    success = False

                    if rule.source == "fail2ban":
                        success = self.firewall.unban_fail2ban(rule.ip, rule.jail_name)
                        if success:
                            self.status_msg = f"Unbanned {rule.ip} from fail2ban jail {rule.jail_name}"
                        else:
                            self.status_msg = f"Failed to unban {rule.ip} from fail2ban"
                    elif rule.source == "manual":
                        success = self.firewall.unban_manual_rule(rule.ip, rule.rule_num, rule.backend)
                        if success:
                            self.status_msg = f"Removed manual rule {rule.rule_num} for {rule.ip}"
                        else:
                            self.status_msg = f"Failed to remove manual rule for {rule.ip}"

                    # Refresh the list
                    fw_rules = self.firewall.get_firewall_rules()
                    if selected_idx >= len(fw_rules):
                        selected_idx = max(0, len(fw_rules) - 1)
                    continue
            elif ch in (ord("f"), ord("F")):
                # Force fail2ban unban for selected rule
                if fw_rules:
                    rule = fw_rules[selected_idx]
                    jail_name = self._prompt_input(stdscr, f"Enter fail2ban jail name for {rule.ip}: ")
                    if jail_name:
                        success = self.firewall.unban_fail2ban(rule.ip, jail_name.strip())
                        if success:
                            self.status_msg = f"Unbanned {rule.ip} from jail {jail_name.strip()}"
                        else:
                            self.status_msg = f"Failed to unban {rule.ip} from jail {jail_name.strip()}"
                        # Refresh
                        fw_rules = self.firewall.get_firewall_rules()
            elif ch in (ord("i"), ord("I")):
                # Force iptables/ufw delete for selected rule
                if fw_rules:
                    rule = fw_rules[selected_idx]
                    success = self.firewall.unban_manual_rule(rule.ip, rule.rule_num, rule.backend)
                    if success:
                        self.status_msg = f"Removed rule {rule.rule_num} ({rule.backend}) for {rule.ip}"
                    else:
                        self.status_msg = f"Failed to remove rule for {rule.ip}"
                    # Refresh
                    fw_rules = self.firewall.get_firewall_rules()
                elif ch in (ord("s"), ord("S")):
                    # Search & unban by IP or subnet (operator input)
                    inp = self._prompt_input(stdscr, "Enter IP or Subnet to search/unban (e.g. 1.2.3.4 or 1.2.3.0/24): ")
                    if inp:
                        ok = self.firewall.unban_anywhere(inp.strip())
                        if ok:
                            self.status_msg = f"Attempted removal of rules matching: {inp.strip()}"
                        else:
                            self.status_msg = f"No matching external rules found for: {inp.strip()}"
                        fw_rules = self.firewall.get_firewall_rules()

        # Restore state
        self.status_msg = prev_status
        self.running = prev_running

    def _prompt_input(self, stdscr, prompt: str, default_text: str = "") -> str:
        """Displays an inline input prompt in the status bar."""
        max_y, max_x = stdscr.getmaxyx()
        curses.echo()
        try:
            curses.curs_set(1)
        except curses.error:
            pass

        stdscr.attron(curses.color_pair(self.C_WARN) | curses.A_BOLD)
        stdscr.addstr(max_y - 2, 0, " " * (max_x - 1))
        stdscr.addstr(max_y - 2, 1, prompt)
        stdscr.attroff(curses.color_pair(self.C_WARN) | curses.A_BOLD)
        stdscr.refresh()

        buf = list(default_text) if default_text else []
        start_x = len(prompt) + 1
        buf_idx = len(buf)
        stdscr.timeout(-1)  # blocking for input

        def _redraw():
            # Clear line from start_x to end
            stdscr.addstr(max_y - 2, start_x, " " * (max_x - start_x - 1))
            # Draw buffer
            text = "".join(buf)
            stdscr.addstr(max_y - 2, start_x, text[:max_x - start_x - 1])
            # Move cursor
            stdscr.move(max_y - 2, start_x + buf_idx)
            stdscr.refresh()
            
        _redraw()

        while True:
            ch = stdscr.getch()
            if ch in (curses.KEY_ENTER, 10, 13):
                break
            elif ch == 27:  # ESC
                buf.clear()
                break
            elif ch in (curses.KEY_LEFT,):
                if buf_idx > 0:
                    buf_idx -= 1
                    _redraw()
            elif ch in (curses.KEY_RIGHT,):
                if buf_idx < len(buf):
                    buf_idx += 1
                    _redraw()
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                if buf_idx > 0:
                    buf.pop(buf_idx - 1)
                    buf_idx -= 1
                    _redraw()
            elif ch == curses.KEY_DC: # Delete key
                if buf_idx < len(buf):
                    buf.pop(buf_idx)
                    _redraw()
            elif 32 <= ch <= 126 and len(buf) < max_x - start_x - 2:
                buf.insert(buf_idx, chr(ch))
                buf_idx += 1
                _redraw()

        curses.noecho()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.timeout(100)
        return "".join(buf).strip()

    def _update_stats_async(self, force: bool = False) -> None:
        """Updates statistics in background thread without blocking TUI."""
        now = time.time()
        if not force:
            if self._stats_loading:
                return
            if now - getattr(self, "_last_stats_update", 0.0) < getattr(self, "_stats_update_interval", 4.0):
                return

        if self._stats_loading or self._analytics_lock.locked():
            return

        self._last_stats_update = now

        def _fetch():
            with self._analytics_lock:
                self._stats_loading = True
            try:
                analytics = AttackAnalytics(
                    detector=self.detector,
                    recent_attacks=self.recent_attacks,
                    screen_attacks=self.screen_attacks,
                    storage=self.storage,
                    geoip_lookup=getattr(self.detector, "geoip", None),
                )
                stats = analytics.get_all_stats()
                with self._analytics_lock:
                    self._stats_data = stats
                    self._stats_loading = False
            except Exception as e:
                with self._analytics_lock:
                    self._stats_loading = False
                    self._stats_data = {"error": str(e), "empty": True}

        import threading
        t = threading.Thread(target=_fetch, daemon=True)
        t.start()

    def _draw_stats_screen(self, stdscr, max_y: int, max_x: int) -> None:
        """Draws the dedicated statistics screen with responsive layout."""
        if max_y < 16 or max_x < 70:
            self._draw_too_small(stdscr, max_y, max_x)
            return

        stdscr.erase()

        # Header
        title = " UTILSEC SENTINEL - ESTADÍSTICAS "
        mode_str = "[SIMULACIÓN]" if self.firewall.dry_run else f"[EN VIVO: {self.firewall.active_backend.upper()}]"
        mode_color = self.C_WARN if self.firewall.dry_run else self.C_ALERT

        stdscr.attron(curses.color_pair(self.C_HEADER) | curses.A_BOLD)
        stdscr.addstr(0, 0, " " * (max_x - 1))
        stdscr.addstr(0, 2, title)
        stdscr.attroff(curses.color_pair(self.C_HEADER) | curses.A_BOLD)

        with self._analytics_lock:
            data = self._stats_data
            is_loading = self._stats_loading

        status_tag = " [ACTUALIZANDO...] " if is_loading else ""
        header_right = f"{status_tag}{mode_str}"
        if max_x - len(header_right) - 2 > len(title) + 3:
            if is_loading:
                tag_x = max_x - len(header_right) - 2
                stdscr.addstr(0, tag_x, status_tag, curses.color_pair(self.C_INFO) | curses.A_BOLD)
                stdscr.addstr(0, tag_x + len(status_tag), mode_str, curses.color_pair(mode_color) | curses.A_BOLD)
            else:
                stdscr.addstr(0, max_x - len(mode_str) - 2, mode_str, curses.color_pair(mode_color) | curses.A_BOLD)

        # Separator
        stdscr.addstr(1, 0, "─" * (max_x - 1), curses.color_pair(self.C_MUTED))

        # Help bar
        help_text = " [ESC/E] Volver al panel principal   [R] Actualizar   [Z] Resetear estadísticas "
        stdscr.addstr(max_y - 2, 0, " " * (max_x - 1), curses.color_pair(self.C_MUTED))
        stdscr.addstr(max_y - 2, 2, help_text[: max_x - 4], curses.color_pair(self.C_MUTED) | curses.A_BOLD)

        # First load check
        if data is None and is_loading:
            stdscr.addstr(3, 2, " Cargando estadísticas por primera vez...", curses.color_pair(self.C_INFO) | curses.A_BOLD)
            stdscr.refresh()
            return

        if data is None:
            stdscr.addstr(3, 2, " Sin datos disponibles. Pulse [R] o [E] para cargar.", curses.color_pair(self.C_WARN))
            stdscr.refresh()
            return

        if "error" in data:
            stdscr.addstr(3, 2, f" Error al cargar estadísticas: {data['error']}", curses.color_pair(self.C_ALERT))
            stdscr.refresh()
            return

        # Choose responsive layout
        if max_x >= 80:
            self._draw_stats_2col(stdscr, data, max_y, max_x)
        else:
            self._draw_stats_1col(stdscr, data, max_y, max_x)

        stdscr.refresh()

    def _draw_stats_2col(self, stdscr, data: dict, max_y: int, max_x: int) -> None:
        """Draws a responsive 2-column statistics view."""
        start_y = 2
        end_y = max_y - 3
        avail_h = end_y - start_y + 1
        if avail_h < 6:
            return

        col1_x = 1
        col1_w = (max_x - 3) // 2
        col2_x = col1_x + col1_w + 1
        col2_w = max_x - col2_x - 1

        overall = data.get("overall", {})
        total_analyzed = overall.get("total_analyzed", 0)
        total_attacks = overall.get("total_attacks", overall.get("total_attacks_detected", 0))
        session_attacks = overall.get("session_attacks", 0)
        total_probes = overall.get("total_probes", 0)
        attack_rate = overall.get("attack_rate", 0.0)
        total_404 = overall.get("total_404s", 0)
        total_403 = overall.get("total_403s", 0)
        total_410 = overall.get("total_410s", 0)
        gone_rules_count = len(self.gone_manager.rules) if self.gone_manager else 0
        active_bans = overall.get("active_bans", 0)
        total_banned = overall.get("total_banned", 0)
        unique_ips = overall.get("unique_ips", 0)

        # ----------------- Columna 1 (Izquierda) -----------------
        # 1. Resumen General
        started_at = overall.get("started_at")
        since_str = ""
        if started_at:
            if isinstance(started_at, datetime):
                s_date = started_at.strftime("%d/%m/%Y %H:%M:%S")
                elapsed = int(time.time() - started_at.timestamp())
                if elapsed < 60:
                    dur = f"{elapsed}s"
                elif elapsed < 3600:
                    dur = f"{elapsed // 60}m"
                elif elapsed < 86400:
                    dur = f"{elapsed // 3600}h {(elapsed % 3600) // 60}m"
                else:
                    dur = f"{elapsed // 86400}d {(elapsed % 86400) // 3600}h"
                since_str = f"  Contabilizando desde:  {s_date} (hace {dur})"
            else:
                since_str = f"  Contabilizando desde:  {started_at}"

        box1_h = min(9 if since_str else 8, max(6, avail_h * 2 // 5))
        stdscr.addstr(start_y, col1_x, "── RESUMEN GENERAL " + "─" * max(0, col1_w - 19), curses.color_pair(self.C_INFO) | curses.A_BOLD)
        stat_rows = [
            f"  Peticiones analizadas: {total_analyzed:,}",
            f"  Ataques (histórico):    {total_attacks:,} (Sesión: {session_attacks:,})",
            f"  Sondeos (no banean):    {total_probes:,}",
            f"  Tasa de ataque:        {attack_rate:.1f}%",
            f"  Errores HTTP 404/403:  {total_404:,} / {total_403:,}",
            f"  410 Gone (Reglas/Hits): {gone_rules_count:,} / {total_410:,}",
            f"  IPs bloqueadas:        {active_bans:,} activas (Total: {total_banned:,})",
            f"  IPs atacantes únicas:  {unique_ips:,}",
        ]
        if since_str:
            stat_rows.append(since_str)

        for i, text in enumerate(stat_rows[: box1_h - 1]):
            color = self.C_ALERT if "Ataques" in text and total_attacks > 0 else self.C_DEFAULT
            if "Tasa" in text and attack_rate > 10.0:
                color = self.C_WARN
            elif "Contabilizando" in text:
                color = self.C_INFO
            stdscr.addstr(start_y + 1 + i, col1_x, text[:col1_w], color)

        # 2. Categorías de Ataque
        cat_y = start_y + box1_h
        cat_avail_h = end_y - cat_y + 1
        if cat_avail_h >= 3:
            stdscr.addstr(cat_y, col1_x, "── CATEGORÍAS DE ATAQUE " + "─" * max(0, col1_w - 24), curses.color_pair(self.C_INFO) | curses.A_BOLD)
            categories = data.get("categories", [])
            if not categories:
                stdscr.addstr(cat_y + 1, col1_x + 2, "Sin ataques registrados aún.", curses.color_pair(self.C_MUTED))
            else:
                cat_colors = {
                    "credentials": self.C_ALERT,
                    "webshell": self.C_ALERT,
                    "traversal": self.C_ALERT,
                    "rate_limit": self.C_WARN,
                    "heuristic": self.C_WARN,
                    "user": self.C_WARN,
                    "forbidden": self.C_ALERT,
                    "probe": self.C_DEFAULT,
                    "exploit": self.C_ALERT,
                    "repeat_attack": self.C_ALERT,
                }
                max_items = cat_avail_h - 1
                for i, (cat, count, pct) in enumerate(categories[:max_items]):
                    row_y = cat_y + 1 + i
                    if row_y > end_y:
                        break
                    cat_label = cat.replace("_", " ").title()
                    pct_str = f"{pct:.1f}%"
                    bar_space = max(2, col1_w - 30)
                    bar_len = max(1, int(pct * bar_space / 100)) if pct > 0 else 0
                    bar = "█" * bar_len
                    color = cat_colors.get(cat.lower(), self.C_DEFAULT)
                    line = f"  {cat_label:<14s} {count:>6d}  {pct_str:>6s}  {bar}"
                    stdscr.addstr(row_y, col1_x, line[:col1_w], color)

        # ----------------- Columna 2 (Derecha) -----------------
        # Dynamic height distribution for right column
        h_ips = max(4, min(8, avail_h * 2 // 5))
        h_rules = max(4, min(6, (avail_h - h_ips) // 2))

        # 3. Top IPs Atacantes
        ip_y = start_y
        stdscr.addstr(ip_y, col2_x, "── TOP IPs ATACANTES " + "─" * max(0, col2_w - 21), curses.color_pair(self.C_INFO) | curses.A_BOLD)
        top_ips = data.get("top_ips", [])
        if not top_ips:
            stdscr.addstr(ip_y + 1, col2_x + 2, "Sin IPs atacantes registradas.", curses.color_pair(self.C_MUTED))
        else:
            for i, (ip, count, pct) in enumerate(top_ips[: h_ips - 1]):
                row_y = ip_y + 1 + i
                if row_y >= ip_y + h_ips or row_y > end_y:
                    break
                pct_str = f"{pct:.1f}%"
                line = f"  {ip:<18s} {count:>6d}  {pct_str:>6s}"
                stdscr.addstr(row_y, col2_x, line[:col2_w], self.C_ALERT)

        # 4. Top Reglas Activadas
        rule_y = ip_y + h_ips
        if end_y - rule_y >= 3:
            stdscr.addstr(rule_y, col2_x, "── TOP REGLAS ACTIVAS " + "─" * max(0, col2_w - 22), curses.color_pair(self.C_INFO) | curses.A_BOLD)
            top_rules = data.get("top_rules", [])
            if not top_rules:
                stdscr.addstr(rule_y + 1, col2_x + 2, "Sin reglas activadas.", curses.color_pair(self.C_MUTED))
            else:
                for i, (rule, count, pct) in enumerate(top_rules[: h_rules - 1]):
                    row_y = rule_y + 1 + i
                    if row_y >= rule_y + h_rules or row_y > end_y:
                        break
                    pct_str = f"{pct:.1f}%"
                    rule_w = max(10, col2_w - 18)
                    rule_display = (rule[: rule_w - 2] + "..") if len(rule) > rule_w else rule
                    line = f"  {rule_display:<{rule_w}s} {count:>5d} {pct_str:>5s}"
                    stdscr.addstr(row_y, col2_x, line[:col2_w], self.C_SUCCESS)

        # 5. Geolocalización por País
        geo_y = rule_y + h_rules
        if end_y - geo_y >= 3:
            stdscr.addstr(geo_y, col2_x, "── GEOLOCALIZACIÓN " + "─" * max(0, col2_w - 19), curses.color_pair(self.C_INFO) | curses.A_BOLD)
            geo = data.get("geolocation", [])
            if not geo:
                stdscr.addstr(geo_y + 1, col2_x + 2, "Sin datos de geolocalización.", curses.color_pair(self.C_MUTED))
            else:
                for i, (country, count, pct, ips) in enumerate(geo):
                    row_y = geo_y + 1 + i
                    if row_y > end_y:
                        break
                    pct_str = f"{pct:.1f}%"
                    ip_count = len(ips) if ips else 0
                    c_tag = "Otros" if country == "XX" else country
                    line = f"  {c_tag:<6s} {count:>6d}  {pct_str:>6s}  {ip_count} IPs"
                    stdscr.addstr(row_y, col2_x, line[:col2_w], self.C_WARN)



    def _menu_select(self, stdscr, title: str, options: list) -> str:
        idx = 0
        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            stdscr.addstr(2, 4, title, curses.color_pair(self.C_INFO) | curses.A_BOLD)
            
            for i, opt in enumerate(options):
                if i == idx:
                    stdscr.addstr(4 + i, 6, f"> {opt[1]}", curses.color_pair(self.C_SUCCESS) | curses.A_REVERSE)
                else:
                    stdscr.addstr(4 + i, 6, f"  {opt[1]}", curses.color_pair(self.C_DEFAULT))
                    
            stdscr.addstr(max_y - 3, 4, "Usa ARRIBA/ABAJO y pulsa ENTER", curses.color_pair(self.C_MUTED))
            stdscr.refresh()
            
            k = stdscr.getch()
            if k in (curses.KEY_UP, ord('k')) and idx > 0:
                idx -= 1
            elif k in (curses.KEY_DOWN, ord('j')) and idx < len(options) - 1:
                idx += 1
            elif k in (curses.KEY_ENTER, 10, 13):
                return options[idx][0]
            elif k == 27: # ESC
                return None

    def _show_waf_rule_wizard(self, stdscr) -> str:
        # Step 1: Variable
        var = self._menu_select(stdscr, "1. ¿Qué parte de la petición quieres inspeccionar?", [
            ("REQUEST_URI", "La URL completa (ej: /index.php?id=1)"),
            ("ARGS", "Cualquier parámetro GET/POST (ej: id=1)"),
            ("REQUEST_HEADERS", "Las cabeceras HTTP (User-Agent, etc)"),
            ("REQUEST_BODY", "El cuerpo de la petición (Payloads)")
        ])
        if not var: return None
        
        # Step 2: Operator
        op = self._menu_select(stdscr, "2. ¿Cómo quieres buscar el texto malicioso?", [
            ("@contains", "Texto exacto contenido (Recomendado)"),
            ("@rx", "Expresión Regular (Regex)"),
            ("@pm", "Múltiples palabras exactas separadas por espacio"),
            ("@beginsWith", "Empieza exactamente por...")
        ])
        if not op: return None
        
        # Step 3: Match String
        stdscr.erase()
        val = self._prompt_input(stdscr, f"3. Escribe el patrón/texto a buscar para {op} (ej: virus): ")
        if not val: return None
        
        # Step 4: Action
        action = self._menu_select(stdscr, "4. ¿Qué debe hacer el WAF si lo encuentra?", [
            ("drop", "DROP: Cerrar conexión TCP silenciosamente (Recomendado)"),
            ("deny,status:403", "DENY: Devolver error HTTP 403 Forbidden"),
            ("deny,status:444", "DENY: Cerrar conexión Nginx (444)")
        ])
        if not action: return None
        
        # Step 5: Message
        stdscr.erase()
        msg = self._prompt_input(stdscr, "5. Breve mensaje de log (ej: Intento de XSS): ")
        if not msg: msg = "Regla WAF Personalizada UtilSec"
        
        import random
        rule_id = random.randint(10000, 99999)
        rule_str = f"SecRule {var} \"{op} {val}\" \"id:{rule_id},phase:1,{action},msg:'UtilSec: {msg}'\""
        return rule_str


    def _show_waf_help_modal(self, stdscr):
        lines = [
            ("--- 1. VARIABLES (¿Dónde buscamos?) ---", self.C_HEADER),
            ("REQUEST_URI      : La URL completa (ej: /wp-admin).", self.C_DEFAULT),
            ("ARGS             : Todos los parámetros GET y POST (magia pura contra XSS/SQLi).", self.C_DEFAULT),
            ("REQUEST_HEADERS  : Cabeceras HTTP. Útil con :User-Agent para bloquear bots.", self.C_DEFAULT),
            ("REQUEST_BODY     : Cuerpo de la petición (requiere usar phase:2).", self.C_DEFAULT),
            ("REMOTE_ADDR      : La IP del cliente.", self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("--- 2. OPERADORES (¿Cómo buscamos?) ---", self.C_HEADER),
            ("@contains <txt>  : Busca un texto exacto. Muy rápido, consume 0 CPU.", self.C_DEFAULT),
            ("@pm <t1> <t2>    : Parallel Match. Busca múltiples palabras a la vez (ej: diccionarios).", self.C_DEFAULT),
            ("@rx <regex>      : Expresiones regulares. Muy potente, pero consume más CPU.", self.C_DEFAULT),
            ("@streq <txt>     : El texto debe coincidir exactamente de principio a fin.", self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("--- 3. ACCIONES (Siempre van juntas, ej: id:1,phase:1,drop) ---", self.C_HEADER),
            ("id:<numero>      : OBLIGATORIO. Identificador único de la regla (ej: 10001).", self.C_DEFAULT),
            ("phase:1 / 2      : 1 (Cabeceras, rapidísimo). 2 (Cuerpo/POST).", self.C_DEFAULT),
            ("drop             : Corta la conexión TCP al instante. El atacante no recibe nada.", self.C_DEFAULT),
            ("deny,status:403  : Bloquea y devuelve un error 403 HTTP estándar.", self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("--- EJEMPLOS PRÁCTICOS ---", self.C_HEADER),
            ("1. Bloquear Bots y Escáneres:", self.C_INFO),
            ('SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(nikto|sqlmap|masscan|zgrab|nmap)" "id:10002,phase:1,drop,msg:\'Bot bloqueado\'"', self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("2. Bloquear LFI / Path Traversal:", self.C_INFO),
            ('SecRule REQUEST_URI|ARGS "@pm /etc/passwd /etc/shadow /proc/self/environ" "id:10003,phase:1,drop,msg:\'Intento LFI\'"', self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("3. Sellar paneles de administración:", self.C_INFO),
            ('SecRule REQUEST_URI "@pm /wp-login.php /xmlrpc.php /pma" "id:10004,phase:1,drop,msg:\'Acceso denegado\'"', self.C_DEFAULT),
            ("", self.C_DEFAULT),
            ("4. Bloquear Inyecciones SQL básicas:", self.C_INFO),
            ('SecRule ARGS|REQUEST_URI "@rx (?i)(union.+select|select.+from.+information_schema)" "id:10005,phase:1,drop,msg:\'SQLi\'"', self.C_DEFAULT),
            ("", self.C_DEFAULT)
        ]
        
        offset = 0
        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            
            title = " [ MANUAL Y EJEMPLOS DE REGLAS WAF ] "
            stdscr.addstr(1, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            
            visible_lines = max_y - 6
            for i in range(visible_lines):
                idx = offset + i
                if idx < len(lines):
                    text, color = lines[idx]
                    disp = text[:max_x - 4]
                    if color in (self.C_INFO, self.C_HEADER):
                        stdscr.addstr(3 + i, 2, disp, curses.color_pair(color) | curses.A_BOLD)
                    else:
                        stdscr.addstr(3 + i, 2, disp, curses.color_pair(color))
                        
            stdscr.addstr(max_y - 2, 2, " [ Usa ARRIBA/ABAJO para moverte | ESC o Q para salir ] ", curses.color_pair(self.C_WARN))
            
            stdscr.refresh()
            stdscr.timeout(-1)
            k = stdscr.getch()
            
            if k in (27, 10, 13, ord('q'), ord('Q')):
                break
            elif k in (curses.KEY_UP, ord('k')) and offset > 0:
                offset -= 1
            elif k in (curses.KEY_DOWN, ord('j')) and offset < max(0, len(lines) - visible_lines):
                offset += 1

    def _show_410_modal(self, stdscr) -> None:
        """Interactive manager for HTTP 410 Gone rules (crawler 404 & spam URL cleanup)."""
        if not self.gone_manager:
            self.set_status("Gestor 410 Gone no inicializado.")
            return

        stdscr.timeout(-1)
        selected_idx = 0

        try:
            while True:
                stdscr.erase()
                max_y, max_x = stdscr.getmaxyx()
                if max_y < 14 or max_x < 60:
                    self._draw_too_small(stdscr, max_y, max_x)
                    k = stdscr.getch()
                    if k in (ord("q"), ord("Q"), 27):
                        break
                    continue

                title = " [ HTTP 410 GONE MANAGER - LIMPIEZA DE BOTS ] "
                stdscr.addstr(1, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)

                auto_state = "ACTIVADO" if self.config.auto_410_enabled else "DESACTIVADO"
                auto_color = self.C_SUCCESS if self.config.auto_410_enabled else self.C_WARN
                mode_lbl = "SIMULADO (dry-run)" if self.gone_manager.dry_run else "EN VIVO (Apache/Nginx)"
                conf_path = getattr(self.config, "auto_410_apache_conf", "/etc/apache2/conf-available/utilsec-410-gone.conf")
                nginx_conf = getattr(self.config, "auto_410_nginx_conf", "/etc/nginx/snippets/utilsec-410-gone.conf")
                total_410 = getattr(self.detector, "total_410s", 0)

                stdscr.addstr(3, 3, f"Auto-410: ", curses.color_pair(self.C_INFO))
                stdscr.addstr(3, 13, f"{auto_state} (umbral: {self.config.auto_410_threshold} hits)", curses.color_pair(auto_color) | curses.A_BOLD)
                stdscr.addstr(3, min(max_x - 32, 48), f"Modo: {mode_lbl}"[: max_x - 49], curses.color_pair(self.C_WARN if self.gone_manager.dry_run else self.C_SUCCESS))
                stdscr.addstr(4, 3, f"Apache: {conf_path} | Nginx: {nginx_conf} | 410 hits: {total_410:,}"[: max_x - 5], curses.color_pair(self.C_MUTED))

                rules = self.gone_manager.get_rules_list()
                hdr = f"  {'TIPO':<12} {'PATRÓN':<30} {'HITS':<6} {'ESTADO':<10} {'MOTIVO'}"
                stdscr.addstr(6, 2, hdr[: max_x - 4], curses.color_pair(self.C_DEFAULT) | curses.A_UNDERLINE)

                list_h = max(1, max_y - 11)
                if not rules:
                    stdscr.addstr(8, 4, "No hay reglas 410 Gone registradas todavía. Pulsa [N] para añadir una.", curses.color_pair(self.C_MUTED))
                else:
                    selected_idx = max(0, min(selected_idx, len(rules) - 1))
                    start_i = max(0, selected_idx - list_h + 1)
                    for row_i, rule in enumerate(rules[start_i : start_i + list_h]):
                        y = 7 + row_i
                        abs_i = start_i + row_i
                        pat_disp = (rule.pattern[:28] + "..") if len(rule.pattern) > 30 else rule.pattern
                        line = f"  {rule.rule_type:<12} {pat_disp:<30} {rule.hits:<6} {rule.status:<10} {rule.reason}"
                        attr = curses.A_REVERSE if abs_i == selected_idx else curses.A_NORMAL
                        color = self.C_SUCCESS if rule.status == "ACTIVE" else (self.C_ALERT if rule.status == "ERROR" else self.C_WARN)
                        stdscr.addstr(y, 2, line[: max_x - 4], curses.color_pair(color) | attr)

                stdscr.addstr(max_y - 3, 2, "─" * max(1, max_x - 4), curses.color_pair(self.C_MUTED))
                help_line = " [N]ueva regla  [D]Borrar  [S]incronizar Web  [T]oggle Auto-410  [↑/↓]Nav  [Q/Esc]Volver"
                stdscr.addstr(max_y - 2, 2, help_line[: max_x - 4], curses.color_pair(self.C_INFO) | curses.A_BOLD)
                stdscr.refresh()

                k = stdscr.getch()
                if k in (ord("q"), ord("Q"), 27):
                    break
                elif k in (curses.KEY_UP, ord("k")) and rules:
                    selected_idx = max(0, selected_idx - 1)
                elif k in (curses.KEY_DOWN, ord("j")) and rules:
                    selected_idx = min(len(rules) - 1, selected_idx + 1)
                elif k in (ord("n"), ord("N")):
                    rtype = self._menu_select(stdscr, "Tipo de regla 410 Gone:", [
                        ("query_param", "Parámetro Query (ej: a para ?a=...)"),
                        ("prefix", "Prefijo de ruta (ej: /shops/caimacam)"),
                        ("exact", "Ruta exacta (ej: /spam-antiguo.html)"),
                    ])
                    if rtype:
                        pat = self._prompt_input(stdscr, f"Patrón ({rtype}): ")
                        if pat and pat.strip():
                            self.gone_manager.add_manual_rule(rtype, pat.strip(), "Manual 410 Rule")
                            self.set_status(f"Regla 410 añadida: {rtype}={pat.strip()}")
                elif k in (ord("d"), ord("D")) and rules:
                    target = rules[selected_idx]
                    self.gone_manager.remove_rule(target.rule_type, target.pattern)
                    self.set_status(f"Regla 410 eliminada: {target.rule_type}={target.pattern}")
                elif k in (ord("s"), ord("S")):
                    ok, msg = self.gone_manager.sync_webserver_conf()
                    self.set_status(f"Web 410 Sync: {msg}" if ok else f"Error Web 410: {msg}")
                elif k in (ord("t"), ord("T")):
                    self.config.auto_410_enabled = not self.config.auto_410_enabled
                    self.config.raw_config["auto_410_enabled"] = self.config.auto_410_enabled
                    self.config.save()
                    self.set_status(f"Auto-410 {'ACTIVADO' if self.config.auto_410_enabled else 'DESACTIVADO'}")
        finally:
            stdscr.timeout(100)

    def _show_waf_modal(self, stdscr):
        from core.waf import waf_mgr
        stdscr.erase()
        max_y, max_x = stdscr.getmaxyx()
        
        is_installed = waf_mgr.is_modsec_installed()
        rules = waf_mgr.get_custom_rules()
        
        while True:
            stdscr.erase()
            title = " [ MODSECURITY WAF MANAGER ] "
            stdscr.addstr(2, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            
            status_text = "INSTALADO Y ACTIVO" if is_installed else "NO DETECTADO O INACTIVO"
            status_color = self.C_SUCCESS if is_installed else self.C_ALERT
            stdscr.addstr(4, 4, f"Estado del motor WAF (Apache): ", curses.color_pair(self.C_INFO))
            stdscr.addstr(4, 35, status_text, curses.color_pair(status_color))
            
            stdscr.addstr(6, 4, "Reglas Personalizadas (utilsec_custom.conf):", curses.color_pair(self.C_INFO) | curses.A_BOLD)
            
            if max_x > 100:
                cx = max_x - 45
                stdscr.addstr(4, cx, "┌─ CHULETA ModSecurity ────────────────┐", curses.color_pair(self.C_MUTED))
                stdscr.addstr(5, cx, "│ Variables:                           │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(6, cx, "│  REQUEST_URI (URL completa)          │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(7, cx, "│  ARGS (Parámetros GET/POST)          │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(8, cx, "│  REQUEST_HEADERS (Cabeceras HTTP)    │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(9, cx, "│ Operadores:                          │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(10, cx, "│  @contains <txt> (Texto exacto)      │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(11, cx, "│  @rx <regex> (Expresión regular)     │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(12, cx, "│  @pm <txt> <txt> (Múltiples palabras)│", curses.color_pair(self.C_MUTED))
                stdscr.addstr(13, cx, "│ Acciones (obligan id:N,phase:1):     │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(14, cx, "│  drop (Cortar TCP silencioso)        │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(15, cx, "│  deny,status:403 (Error HTTP)        │", curses.color_pair(self.C_MUTED))
                stdscr.addstr(16, cx, "└──────────────────────────────────────┘", curses.color_pair(self.C_MUTED))
                
                avail_x = cx - 15
            else:
                avail_x = max_x - 15

            if not rules:
                stdscr.addstr(8, 6, "No hay reglas WAF personalizadas cargadas.", curses.color_pair(self.C_MUTED))
            else:
                for i, r in enumerate(rules[:15]):
                    disp = (r[:avail_x] + "..") if len(r) > avail_x else r
                    stdscr.addstr(8 + i, 6, f"[{i}] {disp}", curses.color_pair(self.C_DEFAULT))
            
            stdscr.addstr(max_y - 4, 2, "────────────────────────────────────────────────────────", curses.color_pair(self.C_MUTED))
            stdscr.addstr(max_y - 3, 2, " [N]ueva | [E]ditar | [D]Borrar | [H] Ejemplos | [Q] Volver", curses.color_pair(self.C_INFO))
            
            stdscr.refresh()
            k = stdscr.getch()
            
            if k in (ord('q'), ord('Q'), 27):
                break
            elif k in (ord('n'), ord('N')):
                choice = self._menu_select(stdscr, "¿Cómo quieres crear la regla?", [
                    ("wizard", "Usar el Asistente Guiado paso a paso (Recomendado)"),
                    ("manual", "Escribir la directiva SecRule a mano")
                ])
                new_rule = None
                if choice == "wizard":
                    new_rule = self._show_waf_rule_wizard(stdscr)
                elif choice == "manual":
                    stdscr.erase()
                    new_rule = self._prompt_input(stdscr, "Escribe la directiva completa: ")
                    
                if new_rule and new_rule.startswith("SecRule"):
                    waf_mgr.add_custom_rule(new_rule)
                    rules = waf_mgr.get_custom_rules()
                    self.set_status(f"Regla WAF añadida con éxito.")
                elif new_rule:
                    self.set_status("Directiva inválida (debe empezar por SecRule)")
            elif k in (ord('h'), ord('H'), ord('?')):
                self._show_waf_help_modal(stdscr)
            elif k in (ord('e'), ord('E')):
                idx_str = self._prompt_input(stdscr, "Índice de regla a editar: ")
                if idx_str.isdigit():
                    idx = int(idx_str)
                    if 0 <= idx < len(rules):
                        stdscr.erase()
                        edited = self._prompt_input(stdscr, "Edita la regla: ", rules[idx])
                        if edited and edited.startswith("SecRule"):
                            waf_mgr.edit_custom_rule(idx, edited)
                            rules = waf_mgr.get_custom_rules()
                            self.set_status("Regla WAF editada.")
                        else:
                            self.set_status("Directiva inválida.")
                    else:
                        self.set_status("Índice incorrecto.")
            elif k in (ord('d'), ord('D')):
                idx_str = self._prompt_input(stdscr, "Índice de regla a borrar: ")
                if idx_str.isdigit():
                    idx = int(idx_str)
                    if waf_mgr.remove_custom_rule(idx):
                        rules = waf_mgr.get_custom_rules()
                        self.set_status("Regla WAF borrada")
                    else:
                        self.set_status("Índice incorrecto")

    def _draw_stats_1col(self, stdscr, data: dict, max_y: int, max_x: int) -> None:
        """Draws a responsive single-column statistics view for narrow terminals."""
        start_y = 2
        end_y = max_y - 3
        avail_h = end_y - start_y + 1
        max_w = max_x - 2

        overall = data.get("overall", {})
        total_analyzed = overall.get("total_analyzed", 0)
        total_attacks = overall.get("total_attacks", overall.get("total_attacks_detected", 0))
        session_attacks = overall.get("session_attacks", 0)
        total_probes = overall.get("total_probes", 0)
        attack_rate = overall.get("attack_rate", 0.0)
        total_404 = overall.get("total_404s", 0)
        total_403 = overall.get("total_403s", 0)

        # 1. Resumen General
        y = start_y
        stdscr.addstr(y, 1, "── RESUMEN GENERAL ──────────────────────────────────────"[:max_w], curses.color_pair(self.C_INFO) | curses.A_BOLD)
        y += 1

        started_at = overall.get("started_at")
        since_str = ""
        if started_at:
            if isinstance(started_at, datetime):
                s_date = started_at.strftime("%d/%m/%Y %H:%M:%S")
                elapsed = int(time.time() - started_at.timestamp())
                if elapsed < 60:
                    dur = f"{elapsed}s"
                elif elapsed < 3600:
                    dur = f"{elapsed // 60}m"
                elif elapsed < 86400:
                    dur = f"{elapsed // 3600}h {(elapsed % 3600) // 60}m"
                else:
                    dur = f"{elapsed // 86400}d {(elapsed % 86400) // 3600}h"
                since_str = f"  Contabilizando desde:  {s_date} ({dur})"
            else:
                since_str = f"  Contabilizando desde:  {started_at}"

        stat_lines = [
            f"  Peticiones analizadas: {total_analyzed:,}",
            f"  Ataques (histórico):    {total_attacks:,} (Sesión: {session_attacks:,})",
            f"  Sondeos (no banean):    {total_probes:,}",
            f"  Tasa de ataque:        {attack_rate:.1f}%",
            f"  Errores 404 / 403 / 410: {total_404:,} / {total_403:,} / {overall.get('total_410s', 0):,}",
            f"  Reglas 410 Gone:         {(len(self.gone_manager.rules) if self.gone_manager else 0):,}",
        ]
        if since_str:
            stat_lines.append(since_str)

        for line in stat_lines:
            if y <= end_y:
                color = self.C_ALERT if "Ataques" in line and total_attacks > 0 else self.C_DEFAULT
                if "Contabilizando" in line:
                    color = self.C_INFO
                stdscr.addstr(y, 1, line[:max_w], color)
                y += 1

        y += 1
        # 2. Categorías
        categories = data.get("categories", [])
        if categories and y <= end_y - 3:
            stdscr.addstr(y, 1, "── CATEGORÍAS DE ATAQUE ─────────────────────────────────"[:max_w], curses.color_pair(self.C_INFO) | curses.A_BOLD)
            y += 1
            for cat, count, pct in categories[: min(5, end_y - y)]:
                cat_label = cat.replace("_", " ").title()
                line = f"  {cat_label:<16s} {count:>6d}  {pct:>6.1f}%"
                stdscr.addstr(y, 1, line[:max_w], self.C_WARN)
                y += 1

        y += 1
        # 3. Top IPs
        top_ips = data.get("top_ips", [])
        if top_ips and y <= end_y - 2:
            stdscr.addstr(y, 1, "── TOP IPs ATACANTES ────────────────────────────────────"[:max_w], curses.color_pair(self.C_INFO) | curses.A_BOLD)
            y += 1
            for ip, count, pct in top_ips[: min(5, end_y - y)]:
                line = f"  {ip:<18s} {count:>6d}  {pct:>6.1f}%"
                stdscr.addstr(y, 1, line[:max_w], self.C_ALERT)
                y += 1
        y += 1
        # 4. GeoLocalizacion
        geo = data.get("geolocation", [])
        if geo and y <= end_y - 2:
            stdscr.addstr(y, 1, "── GEOLOCALIZACIÓN ──────────────────────────────────────"[:max_w], curses.color_pair(self.C_INFO) | curses.A_BOLD)
            y += 1
            for country, count, pct, ips in geo[: min(5, end_y - y)]:
                c_tag = "Otros" if country == "XX" else country
                line = f"  {c_tag:<6s} {count:>6d}  {pct:>6.1f}%"
                stdscr.addstr(y, 1, line[:max_w], self.C_WARN)
                y += 1

    def _show_config_modal(self, stdscr) -> None:
        """Display interactive live configuration manager modal."""
        prev_running = self.running
        prev_status = self.status_msg

        selected_idx = 0

        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            if max_y < 16 or max_x < 65:
                self.set_status("Pantalla demasiado pequeña para el gestor de configuración.")
                break

            title = " [ PANEL DE CONFIGURACIÓN Y HOT-RELOAD EN VIVO ] "
            stdscr.addstr(1, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)

            cfg_file = getattr(self.config, "resolved_config_path", self.config.config_path)
            file_info = f"Archivo: {cfg_file}"[:max_x - 4]
            stdscr.addstr(2, 4, file_info, curses.color_pair(self.C_MUTED))
            stdscr.addstr(3, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))

            whitelist_count = len(getattr(self.config, "whitelist_raw", []))
            ignored_count = len(getattr(self.config, "ignored_paths", []))
            mode_sub = "ACTIVO (/24)" if getattr(self.config, "ban_subnet", True) else "DESACTIVADO (IP única)"
            mode_dry = "SIMULACIÓN (Dry-Run)" if getattr(self.firewall, "dry_run", True) else f"EN VIVO ({getattr(self.firewall, 'active_backend', 'fw').upper()})"

            options = [
                ("whitelist", f"1. Whitelist de IPs y Subredes ({whitelist_count} configuradas)", "Ver, añadir o eliminar IPs/CIDRs permitidas"),
                ("ignored_paths", f"2. Ignored Paths - Rutas Exentas ({ignored_count} configuradas)", "Eximir URLs legítimas (Nextcloud, APIs) de rate-limit y baneos"),
                ("th_404", f"3. Umbral 404 (threshold_404): {self.config.threshold_404} peticiones", "Peticiones 404 en ventana para desencadenar baneo"),
                ("th_403", f"4. Umbral 403 (threshold_403): {self.config.threshold_403} peticiones", "Peticiones 403 en ventana para desencadenar baneo"),
                ("window", f"5. Ventana de Tiempo (window_seconds): {self.config.window_seconds}s", "Segundos en los que se acumulan errores 404/403"),
                ("ban_duration", f"6. Duración del Baneo (default_ban_duration): {self.config.default_ban_duration}s", "Tiempo predeterminado de bloqueo en el cortafuegos"),
                ("ban_subnet", f"7. Modo Baneo Subred (ban_subnet): {mode_sub}", "Alternar entre banear toda la subred /24 o solo la IP"),
                ("probe_threshold", f"8. Watchdog Slow Scanners (probe_ban_threshold): {getattr(self.config, 'probe_ban_threshold', 100)}", "Umbral de escaneos lentos acumulados en horizonte largo"),
                ("probe_window", f"9. Ventana Slow Scanners (probe_ban_window): {getattr(self.config, 'probe_ban_window', 86400)}s", "Ventana de tiempo para cazador de escáneres lentos"),
                ("dry_run", f"10. Modo Cortafuegos: {mode_dry}", "Alternar entre modo simulación seguro y cortafuegos real"),
                ("reload_disk", "11. 🔄 Recargar config.json desde disco", "Forzar lectura inmediata del archivo config.json"),
                ("clear_expired", "12. 🧹 Limpiar registros expirados de pantalla", "Eliminar de la vista los baneos ya expirados"),
            ]

            display_count = min(len(options), max_y - 8)
            for i in range(display_count):
                opt_key, opt_title, _ = options[i]
                y = 4 + i
                prefix = "> " if i == selected_idx else "  "
                line = f"{prefix}{opt_title}"[:max_x - 6]
                if i == selected_idx:
                    stdscr.addstr(y, 4, line, curses.color_pair(self.C_SUCCESS) | curses.A_REVERSE | curses.A_BOLD)
                else:
                    stdscr.addstr(y, 4, line, curses.color_pair(self.C_DEFAULT))

            desc_y = 4 + display_count + 1
            if desc_y < max_y - 2:
                _, _, cur_desc = options[selected_idx]
                stdscr.addstr(desc_y, 4, f"Info: {cur_desc}"[:max_x - 6], curses.color_pair(self.C_INFO))

            footer_y = max_y - 2
            stdscr.addstr(footer_y - 1, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))
            stdscr.addstr(footer_y, 4, "↑/↓ Navegar  |  [Enter] Editar/Cambiar  |  [Esc/Q] Salir al Monitor", curses.color_pair(self.C_WARN) | curses.A_BOLD)

            stdscr.refresh()
            k = stdscr.getch()

            if k in (ord('q'), ord('Q'), 27):
                break
            elif k in (curses.KEY_UP, ord('k')) and selected_idx > 0:
                selected_idx -= 1
            elif k in (curses.KEY_DOWN, ord('j')) and selected_idx < len(options) - 1:
                selected_idx += 1
            elif k in (curses.KEY_ENTER, 10, 13):
                chosen_action = options[selected_idx][0]
                self._handle_config_action(stdscr, chosen_action)

        self.running = prev_running
        self.status_msg = prev_status

    def _handle_config_action(self, stdscr, action: str) -> None:
        """Handle individual config menu item actions."""
        if action == "whitelist":
            self._show_config_whitelist_modal(stdscr)
        elif action == "ignored_paths":
            self._show_config_ignored_paths_modal(stdscr)
        elif action == "th_404":
            cur = self.config.threshold_404
            inp = self._prompt_input(stdscr, f"Nuevo umbral 404 (actual: {cur}): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("threshold_404", v, persist=True):
                        self.detector.reload_rules()
                        self.set_status(f"threshold_404 actualizado a {v}")
                    else:
                        self.set_status("Valor no válido para threshold_404 (debe ser >= 1).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "th_403":
            cur = self.config.threshold_403
            inp = self._prompt_input(stdscr, f"Nuevo umbral 403 (actual: {cur}): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("threshold_403", v, persist=True):
                        self.detector.reload_rules()
                        self.set_status(f"threshold_403 actualizado a {v}")
                    else:
                        self.set_status("Valor no válido para threshold_403 (debe ser >= 1).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "window":
            cur = self.config.window_seconds
            inp = self._prompt_input(stdscr, f"Nueva ventana en segundos (actual: {cur}): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("window_seconds", v, persist=True):
                        self.detector.reload_rules()
                        self.set_status(f"window_seconds actualizado a {v}s")
                    else:
                        self.set_status("Valor no válido para window_seconds (debe ser >= 1).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "ban_duration":
            cur = self.config.default_ban_duration
            inp = self._prompt_input(stdscr, f"Nueva duración de baneo en seg (actual: {cur}): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("default_ban_duration", v, persist=True):
                        self.set_status(f"default_ban_duration actualizado a {v}s")
                    else:
                        self.set_status("Valor no válido para default_ban_duration (debe ser >= 1).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "ban_subnet":
            new_val = not getattr(self.config, "ban_subnet", True)
            self.config.update_setting("ban_subnet", new_val, persist=True)
            if hasattr(self.firewall, "ban_subnet"):
                self.firewall.ban_subnet = new_val
            self.set_status(f"Modo baneo subred: {'ACTIVO (/24)' if new_val else 'DESACTIVADO (IP)'}")
        elif action == "probe_threshold":
            cur = getattr(self.config, "probe_ban_threshold", 100)
            inp = self._prompt_input(stdscr, f"Nuevo umbral Slow Scanner (actual: {cur}, 0 para desactivar): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("probe_ban_threshold", v, persist=True):
                        self.set_status(f"probe_ban_threshold actualizado a {v}")
                    else:
                        self.set_status("Valor no válido (debe ser >= 0).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "probe_window":
            cur = getattr(self.config, "probe_ban_window", 86400)
            inp = self._prompt_input(stdscr, f"Nueva ventana Slow Scanner en seg (actual: {cur}): ", str(cur))
            if inp:
                try:
                    v = int(inp.strip())
                    if self.config.update_setting("probe_ban_window", v, persist=True):
                        self.set_status(f"probe_ban_window actualizado a {v}s")
                    else:
                        self.set_status("Valor no válido (mínimo 60s).")
                except ValueError:
                    self.set_status("Introduce un número entero válido.")
        elif action == "dry_run":
            is_dry, status_msg = self.firewall.toggle_dry_run()
            self.config.update_setting("dry_run", is_dry, persist=True)
            self.set_status(status_msg)
        elif action == "reload_disk":
            self.config.load()
            self.detector.reload_rules()
            if hasattr(self.firewall, "whitelist_networks"):
                self.firewall.whitelist_networks = list(self.config.whitelist_networks)
            self.set_status("Configuración recargada forzosamente desde config.json.")
        elif action == "clear_expired":
            removed = self.firewall.clear_expired()
            self.set_status(f"Limpiados {removed} registro(s) expirados de pantalla.")

    def _show_config_whitelist_modal(self, stdscr) -> None:
        """Submenu to view, add, and remove whitelist IP/CIDR entries."""
        selected_idx = 0
        scroll_offset = 0

        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            if max_y < 12 or max_x < 50:
                break

            title = " [ GESTIÓN DE WHITELIST (IPs Y SUBREDES) ] "
            stdscr.addstr(1, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            stdscr.addstr(2, 2, "Las IPs/redes en whitelist nunca son bloqueadas por Sentinel."[:max_x - 4], curses.color_pair(self.C_MUTED))
            stdscr.addstr(3, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))

            items = self.config.whitelist_raw
            display_count = min(len(items), max_y - 8)
            if display_count < 1:
                display_count = 1

            if selected_idx < scroll_offset:
                scroll_offset = selected_idx
            elif selected_idx >= scroll_offset + display_count:
                scroll_offset = selected_idx - display_count + 1

            if not items:
                stdscr.addstr(5, 4, "(No hay elementos en la lista blanca)", curses.color_pair(self.C_WARN))
            else:
                for i in range(display_count):
                    list_idx = scroll_offset + i
                    if list_idx >= len(items):
                        break
                    y = 5 + i
                    item_str = items[list_idx]
                    prefix = f"  {list_idx + 1:>2}. "
                    line = f"{prefix}{item_str}"[:max_x - 6]
                    if list_idx == selected_idx:
                        stdscr.addstr(y, 4, line, curses.color_pair(self.C_SUCCESS) | curses.A_REVERSE | curses.A_BOLD)
                    else:
                        stdscr.addstr(y, 4, line, curses.color_pair(self.C_DEFAULT))

            footer_y = max_y - 2
            stdscr.addstr(footer_y - 1, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))
            stdscr.addstr(footer_y, 4, "[A] Añadir IP/Red  |  [D/Supr] Eliminar  |  [Esc/Q] Volver", curses.color_pair(self.C_WARN) | curses.A_BOLD)

            stdscr.refresh()
            k = stdscr.getch()

            if k in (ord('q'), ord('Q'), 27):
                break
            elif k in (curses.KEY_UP, ord('k')) and selected_idx > 0:
                selected_idx -= 1
            elif k in (curses.KEY_DOWN, ord('j')) and selected_idx < len(items) - 1:
                selected_idx += 1
            elif k in (ord('a'), ord('A')):
                inp = self._prompt_input(stdscr, "IP o CIDR a añadir (ej: 192.168.1.100 o 10.0.0.0/8): ")
                if inp:
                    if self.config.add_whitelist(inp.strip(), persist=True):
                        self.detector.reload_rules()
                        if hasattr(self.firewall, "whitelist_networks"):
                            self.firewall.whitelist_networks = list(self.config.whitelist_networks)
                        self.set_status(f"Añadido a whitelist: {inp.strip()}")
                    else:
                        self.set_status(f"Error: '{inp.strip()}' no es una IP/red válida o ya existe.")
            elif k in (ord('d'), ord('D'), curses.KEY_DC, 330):
                if items and 0 <= selected_idx < len(items):
                    to_remove = items[selected_idx]
                    confirm = self._prompt_input(stdscr, f"¿Eliminar '{to_remove}' de whitelist? (s/N): ")
                    if confirm.lower() in ("s", "si", "y", "yes"):
                        self.config.remove_whitelist(to_remove, persist=True)
                        self.detector.reload_rules()
                        if hasattr(self.firewall, "whitelist_networks"):
                            self.firewall.whitelist_networks = list(self.config.whitelist_networks)
                        self.set_status(f"Eliminado de whitelist: {to_remove}")
                        if selected_idx >= len(self.config.whitelist_raw):
                            selected_idx = max(0, len(self.config.whitelist_raw) - 1)

    def _show_config_ignored_paths_modal(self, stdscr) -> None:
        """Submenu to view, add, and remove ignored URL paths/prefixes."""
        selected_idx = 0
        scroll_offset = 0

        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            if max_y < 12 or max_x < 50:
                break

            title = " [ GESTIÓN DE IGNORED PATHS (RUTAS EXENTAS) ] "
            stdscr.addstr(1, max(0, (max_x - len(title)) // 2), title, curses.color_pair(self.C_HEADER) | curses.A_BOLD)
            stdscr.addstr(2, 2, "Rutas exentas de rate-limit (404/403) y bucles de baneo repetido."[:max_x - 4], curses.color_pair(self.C_MUTED))
            stdscr.addstr(3, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))

            items = getattr(self.config, "ignored_paths", [])
            display_count = min(len(items), max_y - 8)
            if display_count < 1:
                display_count = 1

            if selected_idx < scroll_offset:
                scroll_offset = selected_idx
            elif selected_idx >= scroll_offset + display_count:
                scroll_offset = selected_idx - display_count + 1

            if not items:
                stdscr.addstr(5, 4, "(No hay rutas configuradas)", curses.color_pair(self.C_WARN))
            else:
                for i in range(display_count):
                    list_idx = scroll_offset + i
                    if list_idx >= len(items):
                        break
                    y = 5 + i
                    item_str = items[list_idx]
                    prefix = f"  {list_idx + 1:>2}. "
                    line = f"{prefix}{item_str}"[:max_x - 6]
                    if list_idx == selected_idx:
                        stdscr.addstr(y, 4, line, curses.color_pair(self.C_SUCCESS) | curses.A_REVERSE | curses.A_BOLD)
                    else:
                        stdscr.addstr(y, 4, line, curses.color_pair(self.C_DEFAULT))

            footer_y = max_y - 2
            stdscr.addstr(footer_y - 1, 2, "─" * (max_x - 4), curses.color_pair(self.C_MUTED))
            stdscr.addstr(footer_y, 4, "[A] Añadir Ruta  |  [D/Supr] Eliminar  |  [Esc/Q] Volver", curses.color_pair(self.C_WARN) | curses.A_BOLD)

            stdscr.refresh()
            k = stdscr.getch()

            if k in (ord('q'), ord('Q'), 27):
                break
            elif k in (curses.KEY_UP, ord('k')) and selected_idx > 0:
                selected_idx -= 1
            elif k in (curses.KEY_DOWN, ord('j')) and selected_idx < len(items) - 1:
                selected_idx += 1
            elif k in (ord('a'), ord('A')):
                inp = self._prompt_input(stdscr, "Ruta o prefijo a eximir (ej: /ocs/v2.php o /dav/): ")
                if inp:
                    if self.config.add_ignored_path(inp.strip(), persist=True):
                        self.detector.reload_rules()
                        self.set_status(f"Añadida ruta exenta: {inp.strip()}")
                    else:
                        self.set_status(f"Ruta ya existe o no válida: {inp.strip()}")
            elif k in (ord('d'), ord('D'), curses.KEY_DC, 330):
                if items and 0 <= selected_idx < len(items):
                    to_remove = items[selected_idx]
                    confirm = self._prompt_input(stdscr, f"¿Eliminar '{to_remove}' de rutas exentas? (s/N): ")
                    if confirm.lower() in ("s", "si", "y", "yes"):
                        self.config.remove_ignored_path(to_remove, persist=True)
                        self.detector.reload_rules()
                        self.set_status(f"Eliminada ruta exenta: {to_remove}")
                        if selected_idx >= len(self.config.ignored_paths):
                            selected_idx = max(0, len(self.config.ignored_paths) - 1)


