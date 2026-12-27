"""Flet UI for Ghodrat VPN (قدرت) v2.0.0:
- Direct Windscribe WireGuard support (bypasses SNI blocks, high speed)
- Supports WireGuard .conf, VLESS / VMess / Trojan / Shadowsocks links & subscriptions
- Proxy mode (no admin, no TUN conflicts) + TUN mode + Iran (.ir) bypass
"""
from __future__ import annotations

import asyncio
import logging
import queue

import flet as ft
import psutil

from captcha import show_captcha
from config_builder import TUN_NAME
from engine import ConnectTarget, Engine, reset_network
from fetch_engine import VERSION, download_engine
import last_location
from last_location import UserSettings, load_settings, save_settings
from main import elevate, is_admin
from net_utils import best_latency_async, intercepted, public_ip_via_tunnel, tcp_ping_async
from paths import APP_TITLE, DOMAIN_CACHE, ENGINE_EXE, ICON_PATH, LOG_DIR, WG_KEYS_PATH
from secrets_store import SecretStore, StoredSecrets
import single_instance
from tray import TrayIcon
from v2ray_parser import V2RayNode, fetch_subscription, load_nodes, parse_links, save_nodes
from windscribe_api import ApiError, NetworkError, ProxyCreds, WindscribeApi, get_or_create_wg_keys

log = logging.getLogger("ui")
ACTIVE = ("connecting", "connected", "reconnecting")

TEXTS = {
    "fa": {
        "subtitle": "ورود با اکانت Windscribe یا استفاده مستقیم از کانفیگ V2Ray",
        "username": "نام کاربری",
        "password": "رمز عبور (ذخیره نمی‌شود)",
        "2fa": "کد تایید دو مرحله‌ای (اختیاری)",
        "sign_in": "ورود به Windscribe",
        "use_v2ray": "ورود با لینک کانفیگ (VLESS / VMess / Trojan)",
        "signing_in": "در حال ورود…",
        "retry_saved": "تلاش مجدد با ورود ذخیره‌شده",
        "connect": "اتصال",
        "disconnect": "قطع اتصال",
        "switch": "تغییر سرور",
        "country": "کشور",
        "best_servers": "بهترین سرورها",
        "auto_best": "بهترین سرور خودکار",
        "scan_all": "بررسی همه سرورها",
        "mode_proxy": "پروکسی سیستم (سریع، بدون تداخل)",
        "mode_tun": "تونل کامل (TUN - نیازمند ادمین)",
        "bypass_iran": "عبور مستقیم سایت‌های ایرانی (.ir)",
        "idle": "متصل نیست",
        "connecting": "در حال اتصال…",
        "connected": "متصل و ایمن",
        "reconnecting": "در حال اتصال مجدد…",
        "error": "خطا در اتصال",
        "no_reply": "پاسخ نداد",
        "captcha_title": "قطعه را در جای خالی بکشید",
        "admin_needed": "حالت TUN نیاز به دسترسی ادمین دارد. برنامه با دسترسی ادمین باز شود؟",
        "footer_proxy": "حالت پروکسی فعال است: بدون نیاز به ادمین و بدون تداخل با سایر VPNها.",
        "footer_tun": "حالت TUN فعال است: ترافیک TCP کل سیستم از تونل عبور می‌کند.",
        "tab_configs": "کانفیگ‌های من (V2Ray)",
        "tab_ws": "Windscribe",
        "add_config": "افزودن لینک / اشتراک",
        "ping_configs": "تست پینگ کانفیگ‌ها",
        "paste_hint": "لینک vless:// ، vmess:// ، trojan:// ، ss://، اشتراک https:// یا متن فایل WireGuard (.conf) را وارد کنید:",
        "import_btn": "افزودن",
        "cancel": "انصراف",
        "no_configs": "هنوز کانفیگی اضافه نکرده‌اید. روی «افزودن لینک / اشتراک» بزنید.",
    },
    "en": {
        "subtitle": "Sign in with Windscribe or use V2Ray configs directly",
        "username": "Username",
        "password": "Password (never saved)",
        "2fa": "2FA code (if enabled)",
        "sign_in": "Sign in to Windscribe",
        "use_v2ray": "Use V2Ray Configs (VLESS / VMess / Trojan)",
        "signing_in": "Signing in…",
        "retry_saved": "Try saved sign-in again",
        "connect": "Connect",
        "disconnect": "Disconnect",
        "switch": "Switch server",
        "country": "Country",
        "best_servers": "Best servers",
        "auto_best": "Auto-pick fastest",
        "scan_all": "Check all servers",
        "mode_proxy": "System Proxy (fast, no conflicts)",
        "mode_tun": "Full Tunnel (TUN - requires Admin)",
        "bypass_iran": "Bypass Iranian sites (.ir) & LAN",
        "idle": "Not connected",
        "connecting": "Connecting…",
        "connected": "Protected",
        "reconnecting": "Reconnecting…",
        "error": "Couldn’t connect",
        "no_reply": "no reply",
        "captcha_title": "Slide the piece into place",
        "admin_needed": "TUN mode requires Administrator rights. Relaunch as Admin?",
        "footer_proxy": "Proxy mode: no admin required and no TUN adapter conflicts.",
        "footer_tun": "TUN mode: all system TCP traffic is routed through the tunnel.",
        "tab_configs": "My Configs (V2Ray)",
        "tab_ws": "Windscribe",
        "add_config": "Add Link / Subscription",
        "ping_configs": "Ping Configs",
        "paste_hint": "Paste vless://, vmess://, trojan://, ss://, subscription URL, or WireGuard .conf:",
        "import_btn": "Import",
        "cancel": "Cancel",
        "no_configs": "No configs yet. Tap 'Add Link / Subscription' to import.",
    },
}

STATE_COLORS = {
    "idle": ft.Colors.OUTLINE,
    "connecting": ft.Colors.AMBER,
    "connected": ft.Colors.GREEN,
    "reconnecting": ft.Colors.AMBER,
    "error": ft.Colors.RED,
}


def fmt_speed(bps: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s"):
        if bps < 1024:
            return f"{bps:.0f} {unit}"
        bps /= 1024
    return f"{bps:.1f} GB/s"


class App:
    def __init__(self, page: ft.Page) -> None:
        self.page = page
        self.settings: UserSettings = load_settings()
        self.q: queue.Queue = queue.Queue()
        self.api = WindscribeApi(domain_cache=DOMAIN_CACHE)
        self.store = SecretStore()
        self.engine = Engine(on_event=lambda kind, msg="": self.q.put((kind, msg)))
        self.sess = self.creds = self.selected = self.active = None
        self.usable: dict = {}
        self.pings: dict = {}
        self.ping_texts: dict = {}
        self.rows: dict = {}
        self.nodes: list[V2RayNode] = load_nodes()
        self.selected_node: V2RayNode | None = self.nodes[0] if self.nodes else None
        self.node_pings: dict[str, int | None] = {}
        self.source_mode = "v2ray" if self.nodes else "windscribe"
        self.state = "idle"
        self.attempt = 0
        self.scan_task = None
        self.scan_id = 0
        self.scanning = False
        self.scanned = 0
        self.picked = False
        self.downloading = False

        page.title = APP_TITLE
        page.window.width, page.window.height = 440, 840
        page.window.resizable = page.window.maximizable = False
        page.window.prevent_close = True
        page.window.on_event = self.on_window
        page.theme = page.dark_theme = ft.Theme(color_scheme_seed="#10B981", font_family="Segoe UI")
        page.theme_mode = ft.ThemeMode.DARK if self.settings.dark_mode else ft.ThemeMode.LIGHT
        page.padding = 16
        page.horizontal_alignment = ft.CrossAxisAlignment.STRETCH
        self.build()
        self.tray = TrayIcon(lambda: self.q.put(("show", "")), lambda: self.q.put(("quit", "")))
        single_instance.watch(lambda: self.q.put(("show", "")))
        page.run_task(self.restore)
        page.run_task(self.apply_icon)
        page.run_task(self.poll)
        page.run_task(self.speed)

    def t(self, key: str) -> str:
        return TEXTS.get(self.settings.language, TEXTS["fa"]).get(key, key)

    async def apply_icon(self) -> None:
        await asyncio.sleep(1)
        if not ICON_PATH.is_file():
            return
        try:
            self.page.window.icon = str(ICON_PATH)
            self.page.update()
        except Exception:  # noqa: BLE001
            log.exception("Could not set the window icon")

    def build(self) -> None:
        field = dict(width=340, border_radius=14, filled=True)
        self.in_user = ft.TextField(label=self.t("username"), **field)
        self.in_pass = ft.TextField(
            label=self.t("password"), password=True, can_reveal_password=True, on_submit=self.sign_in, **field
        )
        self.in_2fa = ft.TextField(label=self.t("2fa"), on_submit=self.sign_in, **field)
        self.in_btn = ft.FilledButton(self.t("sign_in"), width=340, height=46, on_click=self.sign_in)
        self.v2ray_entry_btn = ft.OutlinedButton(
            self.t("use_v2ray"), icon=ft.Icons.VPN_KEY, width=340, height=46, on_click=self.enter_v2ray_mode
        )
        self.in_err = ft.Text(color=ft.Colors.ERROR, text_align=ft.TextAlign.CENTER, selectable=True)
        self.retry_btn = ft.OutlinedButton(
            self.t("retry_saved"), icon=ft.Icons.REFRESH, width=340, visible=False, on_click=self.restore
        )
        self.login_sub = ft.Text(self.t("subtitle"), color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER)
        self.login = ft.Column(
            [
                ft.Icon(ft.Icons.BOLT, size=68, color=ft.Colors.PRIMARY),
                ft.Text("قدرت | Ghodrat", size=28, weight=ft.FontWeight.BOLD),
                self.login_sub,
                self.v2ray_entry_btn,
                ft.Divider(height=8),
                self.in_user,
                self.in_pass,
                self.in_2fa,
                self.in_btn,
                self.in_err,
                self.retry_btn,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            alignment=ft.MainAxisAlignment.CENTER,
            spacing=10,
            expand=True,
            scroll=ft.ScrollMode.AUTO,
        )

        self.power_icon = ft.Icon(ft.Icons.POWER_SETTINGS_NEW, size=46)
        self.spinner = ft.ProgressRing(width=124, height=124, stroke_width=3, visible=False)
        self.core = ft.Container(
            self.power_icon,
            width=96,
            height=96,
            border_radius=48,
            alignment=ft.Alignment.CENTER,
            ink=True,
            on_click=self.toggle,
            animate=ft.Animation(300),
        )
        self.halo = ft.Container(
            self.core,
            width=124,
            height=124,
            border_radius=62,
            alignment=ft.Alignment.CENTER,
            animate=ft.Animation(300),
        )
        self.title = ft.Text(size=20, weight=ft.FontWeight.BOLD)
        self.info = ft.Text(
            size=12, color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER, max_lines=3, selectable=True
        )
        self.speed_text = ft.Text(size=13)
        self.download_btn = ft.OutlinedButton(
            "Download sing-box", icon=ft.Icons.DOWNLOAD, on_click=self.download, visible=False
        )
        self.mode_dd = ft.Dropdown(
            width=390,
            border_radius=14,
            value=self.settings.mode,
            options=[
                ft.DropdownOption(key="proxy", text=self.t("mode_proxy")),
                ft.DropdownOption(key="tun", text=self.t("mode_tun")),
            ],
            on_select=self.mode_changed,
        )
        self.bypass_sw = ft.Switch(
            label=self.t("bypass_iran"), value=self.settings.bypass_iran, on_change=self.bypass_changed
        )

        self.tab_v2ray_btn = ft.FilledButton(
            self.t("tab_configs"), expand=True, on_click=lambda _e: self.switch_source("v2ray")
        )
        self.tab_ws_btn = ft.OutlinedButton(
            self.t("tab_ws"), expand=True, on_click=lambda _e: self.switch_source("windscribe")
        )

        self.add_cfg_btn = ft.OutlinedButton(
            self.t("add_config"), icon=ft.Icons.ADD, expand=True, on_click=self.open_import_dialog
        )
        self.ping_cfg_btn = ft.OutlinedButton(
            self.t("ping_configs"), icon=ft.Icons.SPEED, expand=True, on_click=self.ping_all_nodes
        )
        self.nodes_list = ft.ListView(expand=True, spacing=6)
        self.v2ray_panel = ft.Column(
            [ft.Row([self.add_cfg_btn, self.ping_cfg_btn], spacing=8), self.nodes_list],
            expand=True,
            spacing=8,
            visible=False,
        )

        self.country = ft.Dropdown(
            label=self.t("country"),
            width=390,
            menu_height=280,
            border_radius=14,
            enable_filter=True,
            editable=True,
            on_select=self.country_changed,
        )
        self.cities = ft.ListView(expand=True, spacing=6)
        self.best_btn = ft.OutlinedButton(
            self.t("best_servers"), icon=ft.Icons.SPEED, expand=True, on_click=self.show_ranking
        )
        self.auto_btn = ft.OutlinedButton(
            self.t("auto_best"), icon=ft.Icons.AUTO_AWESOME, expand=True, on_click=self.auto_pick_fastest
        )
        self.ws_panel = ft.Column(
            [self.country, ft.Row([self.best_btn, self.auto_btn], spacing=8), self.cities],
            expand=True,
            spacing=6,
            visible=True,
        )

        self.button = ft.FilledButton(self.t("connect"), width=390, height=46, on_click=self.toggle)
        self.footer_txt = ft.Text(
            self.t("footer_proxy" if self.settings.mode == "proxy" else "footer_tun"),
            size=11,
            color=ft.Colors.OUTLINE,
            text_align=ft.TextAlign.CENTER,
        )

        self.profile_name = ft.Text(size=22, weight=ft.FontWeight.BOLD)
        self.profile_plan = ft.Text(size=16)
        self.profile_data = ft.Text(size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self.profile = ft.Column(
            [
                ft.Row(
                    [
                        ft.IconButton(ft.Icons.ARROW_BACK, on_click=lambda _e: self.screen(self.main)),
                        ft.Text("Profile / پروفایل", size=20, weight=ft.FontWeight.BOLD),
                    ]
                ),
                ft.Icon(ft.Icons.ACCOUNT_CIRCLE, size=92, color=ft.Colors.PRIMARY),
                self.profile_name,
                self.profile_plan,
                self.profile_data,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=10,
            expand=True,
            visible=False,
        )

        self.main = ft.Column(
            [
                ft.Row(
                    [
                        ft.Text("قدرت v2.0", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.PRIMARY),
                        ft.Container(expand=True),
                        ft.IconButton(ft.Icons.TRANSLATE, tooltip="FA / EN", on_click=self.toggle_lang),
                        ft.IconButton(ft.Icons.PERSON_OUTLINE, tooltip="Profile", on_click=self.show_profile),
                        ft.IconButton(ft.Icons.RESTART_ALT, tooltip="Reset network", on_click=self.reset),
                        ft.IconButton(ft.Icons.DARK_MODE_OUTLINED, tooltip="Theme", on_click=self.theme),
                        ft.IconButton(ft.Icons.LOGOUT, tooltip="Sign out", on_click=self.sign_out),
                    ]
                ),
                ft.Stack([self.halo, self.spinner], width=124, height=124),
                self.title,
                self.info,
                self.download_btn,
                self.speed_text,
                self.mode_dd,
                self.bypass_sw,
                ft.Row([self.tab_v2ray_btn, self.tab_ws_btn], spacing=8),
                self.v2ray_panel,
                self.ws_panel,
                self.button,
                self.footer_txt,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=6,
            expand=True,
            visible=False,
        )

        self.scan_text = ft.Text(size=12, color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER)
        self.scan_bar = ft.ProgressBar(width=390)
        self.scan_btn = ft.FilledButton(
            self.t("scan_all"), icon=ft.Icons.REFRESH, width=390, height=46, on_click=self.start_scan
        )
        self.ranked = ft.ListView(expand=True, spacing=6)
        self.ranking = ft.Column(
            [
                ft.Row(
                    [
                        ft.IconButton(ft.Icons.ARROW_BACK, on_click=lambda _e: self.screen(self.main)),
                        ft.Text(self.t("best_servers"), size=20, weight=ft.FontWeight.BOLD),
                    ]
                ),
                self.scan_text,
                self.scan_bar,
                self.ranked,
                self.scan_btn,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=8,
            expand=True,
            visible=False,
        )

        self.busy = ft.Container(ft.ProgressRing(), alignment=ft.Alignment.CENTER, expand=True)
        self.page.add(self.busy, self.login, self.main, self.ranking, self.profile)
        self.login.visible = False
        self.set_state("idle")

    def enter_v2ray_mode(self, _e=None) -> None:
        self.switch_source("v2ray")
        self.screen(self.main)

    def switch_source(self, mode: str) -> None:
        if mode == "windscribe" and not self.sess:
            self.screen(self.login)
            return
        self.source_mode = mode
        self.v2ray_panel.visible = mode == "v2ray"
        self.ws_panel.visible = mode == "windscribe"
        if mode == "v2ray":
            self.render_nodes()
        self.refresh_button()
        self.page.update()

    def render_nodes(self) -> None:
        if not self.nodes:
            self.nodes_list.controls = [
                ft.Container(
                    ft.Text(self.t("no_configs"), color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER),
                    padding=20,
                    alignment=ft.Alignment.CENTER,
                )
            ]
            self.page.update()
            return
        items = []
        for n in self.nodes:
            ping = self.node_pings.get(n.id)
            ping_str = f"{ping} ms" if ping else (self.t("no_reply") if n.id in self.node_pings else "")
            is_sel = self.selected_node is not None and self.selected_node.id == n.id
            items.append(
                ft.Container(
                    ft.Row(
                        [
                            ft.Column(
                                [
                                    ft.Text(n.name, weight=ft.FontWeight.W_500, max_lines=1),
                                    ft.Text(f"{n.protocol.upper()} • {n.server}:{n.port}", size=11, color=ft.Colors.OUTLINE),
                                ],
                                expand=True,
                                spacing=2,
                            ),
                            ft.Text(ping_str, size=12),
                            ft.IconButton(
                                ft.Icons.DELETE_OUTLINE,
                                icon_size=18,
                                on_click=lambda _e, nid=n.id: self.delete_node(nid),
                            ),
                        ]
                    ),
                    padding=10,
                    border_radius=12,
                    bgcolor=ft.Colors.PRIMARY_CONTAINER if is_sel else ft.Colors.SURFACE_CONTAINER,
                    ink=True,
                    on_click=lambda _e, node=n: self.select_node(node),
                )
            )
        self.nodes_list.controls = items
        self.refresh_button()
        self.page.update()

    def select_node(self, node: V2RayNode) -> None:
        self.selected_node = node
        self.render_nodes()

    def delete_node(self, node_id: str) -> None:
        self.nodes = [n for n in self.nodes if n.id != node_id]
        save_nodes(self.nodes)
        if self.selected_node and self.selected_node.id == node_id:
            self.selected_node = self.nodes[0] if self.nodes else None
        self.render_nodes()

    def open_import_dialog(self, _e=None) -> None:
        inp = ft.TextField(
            label=self.t("paste_hint"),
            multiline=True,
            min_lines=3,
            max_lines=6,
            width=340,
            border_radius=12,
        )
        err = ft.Text(color=ft.Colors.ERROR, size=12)

        async def do_import(_e=None) -> None:
            raw = (inp.value or "").strip()
            if not raw:
                return
            try:
                if raw.lower().startswith(("http://", "https://")):
                    added = await asyncio.to_thread(fetch_subscription, raw, 12.0, len(self.nodes))
                else:
                    added = parse_links(raw, start_idx=len(self.nodes))
                if not added:
                    err.value = "لینک معتبری پیدا نشد / No valid links found."
                    err.update()
                    return
                self.nodes.extend(added)
                save_nodes(self.nodes)
                if not self.selected_node:
                    self.selected_node = self.nodes[0]
                self.page.pop_dialog()
                self.render_nodes()
            except Exception as ex:  # noqa: BLE001
                err.value = str(ex)
                err.update()

        self.page.show_dialog(
            ft.AlertDialog(
                modal=True,
                title=ft.Text(self.t("add_config"), size=16),
                content=ft.Column([inp, err], tight=True, spacing=8),
                actions=[
                    ft.TextButton(self.t("cancel"), on_click=lambda _e: self.page.pop_dialog()),
                    ft.FilledButton(self.t("import_btn"), on_click=lambda _e: self.page.run_task(do_import)),
                ],
            )
        )

    async def ping_all_nodes(self, _e=None) -> None:
        if not self.nodes:
            return
        self.node_pings = {}
        for n in self.nodes:
            ms = await tcp_ping_async(n.server, n.port)
            self.node_pings[n.id] = ms
        self.nodes.sort(key=lambda n: self.node_pings.get(n.id) or float("inf"))
        if self.nodes and self.node_pings.get(self.nodes[0].id):
            self.selected_node = self.nodes[0]
        save_nodes(self.nodes)
        self.render_nodes()

    def toggle_lang(self, _e=None) -> None:
        self.settings.language = "en" if self.settings.language == "fa" else "fa"
        save_settings(self.settings)
        self.in_user.label = self.t("username")
        self.in_pass.label = self.t("password")
        self.in_2fa.label = self.t("2fa")
        self.in_btn.content = self.t("sign_in")
        self.v2ray_entry_btn.content = self.t("use_v2ray")
        self.login_sub.value = self.t("subtitle")
        self.country.label = self.t("country")
        self.best_btn.content = self.t("best_servers")
        self.auto_btn.content = self.t("auto_best")
        self.scan_btn.content = self.t("scan_all")
        self.tab_v2ray_btn.content = self.t("tab_configs")
        self.tab_ws_btn.content = self.t("tab_ws")
        self.add_cfg_btn.content = self.t("add_config")
        self.ping_cfg_btn.content = self.t("ping_configs")
        self.bypass_sw.label = self.t("bypass_iran")
        self.mode_dd.options = [
            ft.DropdownOption(key="proxy", text=self.t("mode_proxy")),
            ft.DropdownOption(key="tun", text=self.t("mode_tun")),
        ]
        self.footer_txt.value = self.t("footer_proxy" if self.settings.mode == "proxy" else "footer_tun")
        self.render_nodes()
        self.set_state(self.state, self.info.value or "")

    def mode_changed(self, _e=None) -> None:
        val = self.mode_dd.value or "proxy"
        if val == "tun" and not is_admin():
            self.info.value = self.t("admin_needed")
            self.settings.mode = "tun"
            save_settings(self.settings)
            elevate()
            return
        self.settings.mode = val
        save_settings(self.settings)
        self.footer_txt.value = self.t("footer_proxy" if val == "proxy" else "footer_tun")
        self.page.update()

    def bypass_changed(self, _e=None) -> None:
        self.settings.bypass_iran = bool(self.bypass_sw.value)
        save_settings(self.settings)

    def screen(self, which) -> None:
        for c in (self.busy, self.login, self.main, self.ranking, self.profile):
            c.visible = c is which
        self.page.update()

    def login_error(self, text: str) -> None:
        self.in_btn.disabled, self.in_btn.content = False, self.t("sign_in")
        self.in_err.value = text
        self.screen(self.login)

    async def sign_in(self, _e=None) -> None:
        user, pw = (self.in_user.value or "").strip(), self.in_pass.value or ""
        if self.in_btn.disabled:
            return
        if not user or not pw:
            return self.login_error("Enter username and password.")
        code = (self.in_2fa.value or "").strip() or None
        self.in_btn.disabled, self.in_btn.content, self.in_err.value = True, self.t("signing_in"), ""
        self.page.update()
        try:
            tok = await asyncio.to_thread(self.api.request_auth_token, user, pw)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        if not tok.captcha:
            return await self.finish(user, pw, tok.token, None, None, None, code)
        show_captcha(
            self.page,
            tok.captcha,
            lambda sol, xs, ys: self.page.run_task(self.finish, user, pw, tok.token, sol, xs, ys, code),
            lambda: self.login_error("Sign-in cancelled."),
            title=self.t("captcha_title"),
        )

    async def finish(self, user, pw, token, solution, xs, ys, code) -> None:
        def work():
            sess = self.api.create_session(user, pw, token, solution, xs, ys, code)
            if not sess.session_auth_hash:
                raise ApiError("Sign-in returned no session.")
            creds = self.api.get_server_credentials(sess.session_auth_hash)
            self.store.save(StoredSecrets(sess.username or user, sess.session_auth_hash, creds.username, creds.password))
            return sess, creds, self.api.get_mobile_server_list(sess)

        try:
            result = await asyncio.to_thread(work)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        self.signed_in(*result)

    async def restore(self, _e=None) -> None:
        def work():
            stored = self.store.load()
            if not stored:
                return None
            sess = self.api.get_session(stored.session_auth_hash)
            try:
                creds = self.api.get_server_credentials(stored.session_auth_hash)
            except ApiError:
                creds = ProxyCreds(stored.proxy_username, stored.proxy_password)
            return sess, creds, self.api.get_mobile_server_list(sess)

        self.retry_btn.visible = False
        if self.nodes:
            self.switch_source("v2ray")
            self.screen(self.main)
            return
        self.screen(self.busy)
        for delay in (3, 5, None):
            try:
                result = await asyncio.to_thread(work)
                break
            except NetworkError as e:
                log.warning("Could not restore session: %s", e)
                if delay is None:
                    self.retry_btn.visible = True
                    return self.login_error("Can’t reach Windscribe. You can still use V2Ray configs.")
                await asyncio.sleep(delay)
            except Exception as e:  # noqa: BLE001
                log.exception("Could not restore session")
                self.retry_btn.visible = True
                return self.login_error(f"Could not restore your session: {e}")
        if result:
            self.signed_in(*result)
        else:
            self.screen(self.login)

    def signed_in(self, sess, creds, locations) -> None:
        self.sess, self.creds = sess, creds
        self.in_btn.disabled, self.in_btn.content, self.in_pass.value = False, self.t("sign_in"), ""
        self.usable = {}
        for loc in locations:
            dcs = [d for d in loc.datacenters if sess.is_premium or not d.pro_only]
            if dcs and (sess.is_premium or not loc.premium_only):
                self.usable[loc.name] = dcs
        data = (
            "unlimited data"
            if sess.unlimited
            else f"{sess.traffic_used / 1e9:.2f} of {sess.traffic_max / 1e9:.0f} GB"
        )
        self.profile_name.value = sess.username
        self.profile_plan.value = "Pro" if sess.is_premium else "Free"
        self.profile_data.value = data[0].upper() + data[1:]
        self.country.options = [ft.DropdownOption(key=n, text=n) for n in self.usable]
        self.pings = {}
        self.switch_source("windscribe")
        self.screen(self.main)
        if self.usable:
            self.select_last_location()
            self.start_scan()
        else:
            self.set_state("error", "No servers available for this account.")

    def select_last_location(self) -> None:
        saved = last_location.load()
        country, dc_id = saved if saved else (None, None)
        known = country in self.usable
        us_default = next((c for c in self.usable if "united states" in c.lower() or c.strip().upper() == "US"), None)
        self.country.value = country if known else (us_default or next(iter(self.usable)))
        self.country_changed()
        dc = next((d for d in self.usable[self.country.value] if d.id == dc_id), None)
        if known and dc:
            self.picked = True
            self.select(dc)

    def show_profile(self, _e=None) -> None:
        self.screen(self.profile)

    async def sign_out(self, _e=None) -> None:
        sess, self.sess = self.sess, None
        self.attempt += 1
        self.stop_scan()
        self.set_state("idle")
        self.screen(self.login)
        self.store.clear()
        try:
            await asyncio.to_thread(self.engine.stop)
            if sess:
                await asyncio.to_thread(self.api.delete_session, sess.session_auth_hash)
        except Exception:  # noqa: BLE001
            log.exception("Sign-out cleanup failed")

    def country_changed(self, _e=None) -> None:
        dcs = self.usable.get(self.country.value, [])
        self.rows, self.ping_texts = {}, {}
        for d in dcs:
            self.ping_texts[d.id] = ft.Text(self.ping_label(d.id), size=12)
            self.rows[d.id] = ft.Container(
                ft.Row([ft.Text(d.display_name, expand=True), self.ping_texts[d.id]]),
                data=d,
                padding=12,
                border_radius=12,
                ink=True,
                on_click=self.pick,
            )
        self.picked, self.selected = False, None
        self.sort_cities()
        self.select(self.selected or (dcs[0] if dcs else None))

    def sort_cities(self) -> None:
        dcs = sorted(self.usable.get(self.country.value, []), key=lambda d: self.pings.get(d.id) or float("inf"))
        self.cities.controls = [self.rows[d.id] for d in dcs if d.id in self.rows]
        if dcs and self.pings.get(dcs[0].id) and not self.picked and self.state not in ACTIVE:
            self.select(dcs[0])

    def pick(self, e) -> None:
        self.picked = True
        self.select(e.control.data)

    def select(self, dc) -> None:
        self.selected = dc
        for i, row in self.rows.items():
            row.bgcolor = ft.Colors.PRIMARY_CONTAINER if dc and i == dc.id else ft.Colors.SURFACE_CONTAINER
        self.refresh_button()
        self.page.update()

    def auto_pick_fastest(self, _e=None) -> None:
        found = [
            (self.pings[d.id], country, d)
            for country, dcs in self.usable.items()
            for d in dcs
            if self.pings.get(d.id)
        ]
        if not found:
            self.info.value = "Still scanning servers… wait a moment."
            self.page.update()
            return
        ms, country, dc = min(found, key=lambda item: item[0])
        self.country.value = country
        self.country_changed()
        self.picked = True
        self.select(dc)
        self.info.value = f"{country}, {dc.display_name} ({ms} ms)"
        self.page.update()

    def ping_label(self, dc_id) -> str:
        if dc_id not in self.pings:
            return ""
        ms = self.pings[dc_id]
        return f"{ms} ms" if ms else self.t("no_reply")

    def start_scan(self, _e=None) -> None:
        if self.state in ACTIVE:
            return
        self.stop_scan()
        self.scanning, self.scanned, self.pings = True, 0, {}
        intercepted.clear()
        for text in self.ping_texts.values():
            text.value = ""
        self.scan_task = self.page.run_task(self.scan, self.scan_id)
        self.render_ranking()

    def stop_scan(self) -> None:
        self.scan_id += 1
        self.scanning = False
        if self.scan_task and not self.scan_task.done():
            self.scan_task.cancel()

    async def scan(self, scan_id: int) -> None:
        dcs = [d for group in self.usable.values() for d in group]
        limit = asyncio.Semaphore(8)

        async def one(d):
            async with limit:
                try:
                    if d.wg_nodes and self.settings.ws_protocol == "wireguard":
                        ms = await tcp_ping_async(d.wg_nodes[0].endpoint_ip, 443)
                    else:
                        ms = await best_latency_async(d.tunnel_hostnames)
                except Exception:  # noqa: BLE001
                    ms = None
            if scan_id != self.scan_id:
                return
            self.pings[d.id] = ms
            self.scanned += 1
            if d.id in self.ping_texts:
                self.ping_texts[d.id].value = self.ping_label(d.id)

        work = asyncio.gather(*(one(d) for d in dcs))
        work.add_done_callback(lambda f: f.cancelled() or f.exception())
        try:
            while not work.done():
                await asyncio.wait([work], timeout=0.5)
                if scan_id == self.scan_id:
                    self.scanning = not work.done()
                    self.sort_cities()
                    self.render_ranking()
        finally:
            work.cancel()

    def render_ranking(self) -> None:
        found = [
            (self.pings[d.id], country, d)
            for country, dcs in self.usable.items()
            for d in dcs
            if self.pings.get(d.id)
        ]
        found.sort(key=lambda item: item[0])
        rows = [
            self.ranked_row(f"{n}. {country}, {d.display_name}", f"{ms} ms", (country, d))
            for n, (ms, country, d) in enumerate(found, 1)
        ]
        rows += [
            self.ranked_row(f"{country}, {d.display_name}", self.t("no_reply"), (country, d))
            for country, dcs in self.usable.items()
            for d in dcs
            if d.id in self.pings and not self.pings[d.id]
        ]
        self.ranked.controls = rows
        total = sum(len(dcs) for dcs in self.usable.values())
        active = self.state in ACTIVE
        if active:
            self.scan_text.value = "Disconnect to check servers."
        elif self.scanning:
            self.scan_text.value = f"Checking servers: {self.scanned} / {total}"
        else:
            self.scan_text.value = f"{len(found)} / {total} servers replied."
        self.scan_bar.visible = self.scanning
        self.scan_bar.value = self.scanned / total if total else 0
        self.scan_btn.disabled = self.scanning or active
        self.page.update()

    def ranked_row(self, name: str, ping: str, target) -> ft.Container:
        return ft.Container(
            ft.Row([ft.Text(name, expand=True), ft.Text(ping, size=12)]),
            data=target,
            padding=12,
            border_radius=12,
            ink=True,
            on_click=self.pick_ranked,
            bgcolor=ft.Colors.SURFACE_CONTAINER,
        )

    def show_ranking(self, _e=None) -> None:
        self.screen(self.ranking)
        self.render_ranking()

    def pick_ranked(self, e) -> None:
        country, dc = e.control.data
        self.country.value = country
        self.country_changed()
        self.picked = True
        self.select(dc)
        self.screen(self.main)

    def label(self) -> str:
        if self.source_mode == "v2ray" and self.selected_node:
            return self.selected_node.name
        if self.selected:
            return f"{self.country.value}, {self.selected.display_name}"
        return ""

    def switching(self) -> bool:
        return self.state == "connected" and bool(self.label()) and self.label() != self.active

    async def toggle(self, _e=None) -> None:
        if self.state in ACTIVE and not self.switching():
            self.attempt += 1
            self.set_state("idle")
            await asyncio.to_thread(self.engine.stop)
            return
        if self.downloading:
            return
        if self.source_mode == "v2ray" and not self.selected_node:
            self.open_import_dialog()
            return
        if self.source_mode == "windscribe" and not self.selected:
            return
        if self.settings.mode == "tun" and not is_admin():
            self.set_state("error", self.t("admin_needed"))
            elevate()
            return

        self.attempt += 1
        mine, label = self.attempt, self.label()
        self.active = label
        self.set_state("connecting", label)
        self.stop_scan()

        if self.source_mode == "v2ray":
            assert self.selected_node is not None
            target = ConnectTarget(
                label=label,
                hostnames=[],
                creds=None,
                mode=self.settings.mode,
                bypass_iran=self.settings.bypass_iran,
                v2ray_outbound=self.selected_node.outbound,
            )
            country, dc_id = None, None
        else:
            assert self.selected is not None
            country, dc_id = self.country.value, self.selected.id
            if self.settings.ws_protocol == "wireguard" and self.selected.wg_nodes and self.sess:
                try:
                    target = await asyncio.to_thread(self._build_ws_wireguard_target, self.selected, label)
                except Exception as wg_err:  # noqa: BLE001
                    log.warning("WireGuard init/connect failed, falling back to HTTPS proxy: %s", wg_err)
                    if not self.selected.tunnel_hostnames or not self.creds:
                        self.set_state("error", str(wg_err))
                        return
                    target = ConnectTarget(
                        label=label,
                        hostnames=self.selected.tunnel_hostnames,
                        creds=self.creds,
                        mode=self.settings.mode,
                        bypass_iran=self.settings.bypass_iran,
                    )
            else:
                target = ConnectTarget(
                    label=label,
                    hostnames=self.selected.tunnel_hostnames,
                    creds=self.creds,
                    mode=self.settings.mode,
                    bypass_iran=self.settings.bypass_iran,
                )

        try:
            await asyncio.to_thread(self.engine.start, target)
            if mine != self.attempt:
                if self.state == "idle":
                    await asyncio.to_thread(self.engine.stop)
                return
            ip = await asyncio.to_thread(public_ip_via_tunnel)
            if mine == self.attempt:
                if country is not None and dc_id is not None:
                    last_location.save(country, dc_id)
                self.set_state("connected", f"{label}\nIP: {ip}")
        except Exception as e:  # noqa: BLE001
            log.exception("Connection failed")
            if mine == self.attempt:
                await asyncio.to_thread(self.engine.stop)
                if ENGINE_EXE.is_file():
                    self.set_state("error", f"{e}\nLogs: {LOG_DIR}")
                else:
                    self.set_state("error", "sing-box engine is not installed.")

    def _build_ws_wireguard_target(self, dc, label: str) -> ConnectTarget:
        assert self.sess is not None
        priv, pub, dev = get_or_create_wg_keys(ENGINE_EXE, WG_KEYS_PATH)
        init_res = self.api.wg_init(self.sess.session_auth_hash, pub, dev)
        node = dc.wg_nodes[0]
        conn_res = self.api.wg_connect(self.sess.session_auth_hash, pub, node.hostname, dev)
        peer: dict = {
            "address": node.endpoint_ip,
            "port": 443,
            "public_key": node.wg_pubkey,
            "persistent_keepalive_interval": 25,
            "allowed_ips": list(init_res.allowed_ips),
        }
        if init_res.preshared_key:
            peer["pre_shared_key"] = init_res.preshared_key
        local_addrs = [a.strip() for a in conn_res.address.split(",") if a.strip()]
        v4_only = [a for a in local_addrs if ":" not in a] or local_addrs[:1]
        return ConnectTarget(
            label=label,
            hostnames=[],
            creds=None,
            mode=self.settings.mode,
            bypass_iran=self.settings.bypass_iran,
            wireguard_endpoint={
                "type": "wireguard",
                "tag": "proxy",
                "address": v4_only,
                "private_key": priv,
                "mtu": 1380,
                "peers": [peer],
            },
        )

    async def download(self, _e=None) -> None:
        if self.downloading:
            return
        self.downloading, mine = True, self.attempt
        self.download_btn.disabled = True
        self.set_state("error", f"Downloading sing-box {VERSION}…")
        try:
            await asyncio.to_thread(download_engine, progress=lambda pct: self.q.put(("progress", pct)))
        except Exception as e:  # noqa: BLE001
            log.exception("Engine download failed")
            if mine == self.attempt:
                self.set_state("error", f"Download failed: {e}")
            return
        finally:
            self.downloading = self.download_btn.disabled = False
            self.page.update()
        if mine == self.attempt:
            await self.toggle()

    async def reset(self, _e=None) -> None:
        self.attempt += 1
        self.set_state("idle", "Resetting network…")
        await asyncio.to_thread(self.engine.stop)
        await asyncio.to_thread(reset_network)
        self.set_state("idle", "Network reset")

    def refresh_button(self) -> None:
        self.button.content = (
            self.t("switch")
            if self.switching()
            else self.t("disconnect")
            if self.state in ACTIVE
            else self.t("connect")
        )

    def set_state(self, state: str, info: str = "") -> None:
        self.state = state
        color = STATE_COLORS[state]
        self.title.value, self.title.color, self.info.value = self.t(state), color, info
        self.core.bgcolor = ft.Colors.with_opacity(0.25, color)
        self.halo.bgcolor = ft.Colors.with_opacity(0.10, color)
        self.power_icon.color = color
        self.spinner.visible = state in ("connecting", "reconnecting")
        self.download_btn.visible = state == "error" and not ENGINE_EXE.is_file()
        if state != "connected":
            self.speed_text.value = ""
        self.refresh_button()
        self.page.update()

    def theme(self, _e=None) -> None:
        dark = self.page.theme_mode == ft.ThemeMode.DARK
        self.settings.dark_mode = not dark
        save_settings(self.settings)
        self.page.theme_mode = ft.ThemeMode.LIGHT if dark else ft.ThemeMode.DARK
        self.page.update()

    def on_window(self, e) -> None:
        if e.type == ft.WindowEventType.CLOSE:
            self.q.put(("quit", ""))

    async def poll(self) -> None:
        while True:
            await asyncio.sleep(0.2)
            while not self.q.empty():
                kind, msg = self.q.get()
                if kind == "show":
                    self.page.window.visible = True
                    self.page.update()
                    await self.page.window.to_front()
                elif kind == "quit":
                    await asyncio.to_thread(self.engine.stop)
                    self.tray.stop()
                    await self.page.window.destroy()
                    return
                elif kind == "progress":
                    if self.downloading and self.state == "error":
                        self.info.value = f"Downloading sing-box {VERSION}… {msg}%"
                        self.info.update()
                elif kind == "reconnecting":
                    self.set_state("reconnecting", msg)
                elif kind == "restored":
                    self.set_state("connected", self.active or "")
                elif kind == "lost":
                    self.set_state("error", f"Engine stopped.\n{msg}")

    async def speed(self) -> None:
        last = None
        while True:
            await asyncio.sleep(1)
            if self.settings.mode == "tun":
                io = psutil.net_io_counters(pernic=True).get(TUN_NAME)
            else:
                io = psutil.net_io_counters()
            if self.state == "connected" and io and last:
                self.speed_text.value = (
                    f"↓ {fmt_speed(io.bytes_recv - last.bytes_recv)}    "
                    f"↑ {fmt_speed(io.bytes_sent - last.bytes_sent)}"
                )
                self.speed_text.update()
            last = io


def app(page: ft.Page) -> None:
    App(page)
