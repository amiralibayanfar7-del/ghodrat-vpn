"""Flet UI for Ghodrat VPN (قدرت) v2.1.0:
- Nature-inspired layered mountain & aurora background with frosted-glass cards
- Supports VLESS / VMess / Trojan / Shadowsocks / WireGuard links & subscriptions
- Supports Windscribe WireGuard & HTTPS proxy accounts
- Proxy mode (no admin, no TUN conflicts) + TUN mode + Iran (.ir) bypass
"""
from __future__ import annotations

import asyncio
import logging
import queue

import flet as ft
import psutil

from config_builder import TUN_NAME
from engine import ConnectTarget, Engine, reset_network
from fetch_engine import VERSION, download_engine
from last_location import UserSettings, load_settings, save_settings
from main import elevate, is_admin
from net_utils import probe_v2ray_nodes, public_ip_via_tunnel, tcp_ping_async
from paths import APP_TITLE, DOMAIN_CACHE, ENGINE_EXE, ICON_PATH, LOG_DIR
from secrets_store import SecretStore
import single_instance
from tray import TrayIcon
from ui_texts import ACTIVE, STATE_COLORS, TEXTS, fmt_speed
from ui_theme import render_nature_background
from ui_ws import WsMixin
from v2ray_parser import V2RayNode, fetch_subscription, load_nodes, parse_links, save_nodes
from windscribe_api import WindscribeApi

log = logging.getLogger("ui")


class App(WsMixin):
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
        page.padding = 0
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

    def _is_dark(self) -> bool:
        return self.page.theme_mode == ft.ThemeMode.DARK

    def _glass_bg(self) -> str:
        return (
            ft.Colors.with_opacity(0.54, "#061A18")
            if self._is_dark()
            else ft.Colors.with_opacity(0.72, "#F2FBF7")
        )

    def _glass_border(self) -> ft.Border:
        return ft.Border.all(
            1,
            ft.Colors.with_opacity(0.20, "#6EE7B7" if self._is_dark() else "#059669"),
        )

    def _node_bg(self, selected: bool) -> str:
        if selected:
            return ft.Colors.with_opacity(0.30 if self._is_dark() else 0.24, "#10B981")
        return (
            ft.Colors.with_opacity(0.42, "#0B2421")
            if self._is_dark()
            else ft.Colors.with_opacity(0.62, "#FFFFFF")
        )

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
        self.login_card = ft.Container(
            ft.Column(
                [
                    ft.Icon(ft.Icons.BOLT, size=62, color=ft.Colors.PRIMARY),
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
                tight=True,
                scroll=ft.ScrollMode.AUTO,
            ),
            padding=20,
            border_radius=22,
            bgcolor=self._glass_bg(),
            border=self._glass_border(),
            blur=ft.Blur(14, 14),
        )
        self.login = ft.Column(
            [self.login_card],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            alignment=ft.MainAxisAlignment.CENTER,
            expand=True,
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

        # V2Ray panel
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

        # Windscribe panel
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
        self.profile_card = ft.Container(
            ft.Column(
                [
                    ft.Icon(ft.Icons.ACCOUNT_CIRCLE, size=92, color=ft.Colors.PRIMARY),
                    self.profile_name,
                    self.profile_plan,
                    self.profile_data,
                ],
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=10,
                tight=True,
            ),
            padding=24,
            border_radius=22,
            bgcolor=self._glass_bg(),
            border=self._glass_border(),
            blur=ft.Blur(14, 14),
            alignment=ft.Alignment.CENTER,
        )
        self.profile = ft.Column(
            [
                ft.Row(
                    [
                        ft.IconButton(ft.Icons.ARROW_BACK, on_click=lambda _e: self.screen(self.main)),
                        ft.Text("Profile / پروفایل", size=20, weight=ft.FontWeight.BOLD),
                    ]
                ),
                self.profile_card,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=14,
            expand=True,
            visible=False,
        )

        self.panel_card = ft.Container(
            ft.Column(
                [
                    self.mode_dd,
                    self.bypass_sw,
                    ft.Row([self.tab_v2ray_btn, self.tab_ws_btn], spacing=8),
                    self.v2ray_panel,
                    self.ws_panel,
                ],
                spacing=8,
                expand=True,
            ),
            padding=12,
            border_radius=20,
            bgcolor=self._glass_bg(),
            border=self._glass_border(),
            blur=ft.Blur(14, 14),
            expand=True,
        )

        self.main = ft.Column(
            [
                ft.Row(
                    [
                        ft.Text("قدرت v2.1.0", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.PRIMARY),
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
                self.panel_card,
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
        self.ranking_card = ft.Container(
            self.ranked,
            padding=10,
            border_radius=18,
            bgcolor=self._glass_bg(),
            border=self._glass_border(),
            blur=ft.Blur(14, 14),
            expand=True,
        )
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
                self.ranking_card,
                self.scan_btn,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=8,
            expand=True,
            visible=False,
        )

        self.busy = ft.Container(ft.ProgressRing(), alignment=ft.Alignment.CENTER, expand=True)
        self.bg_image = ft.Image(
            src=render_nature_background(dark=self.settings.dark_mode),
            fit=ft.BoxFit.COVER,
            expand=True,
        )
        self.page.add(
            ft.Stack(
                [
                    self.bg_image,
                    ft.Container(
                        ft.Stack([self.busy, self.login, self.main, self.ranking, self.profile], expand=True),
                        padding=16,
                        expand=True,
                    ),
                ],
                expand=True,
            )
        )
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
                    bgcolor=self._node_bg(is_sel),
                    border=self._glass_border(),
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
        self.ping_cfg_btn.disabled = True
        self.info.value = "در حال تست واقعی تونل‌ها…" if self.settings.language == "fa" else "Testing real tunnel latency…"
        self.page.update()
        try:
            if ENGINE_EXE.is_file():
                self.node_pings = await asyncio.to_thread(probe_v2ray_nodes, self.nodes, ENGINE_EXE)
            else:
                self.node_pings = {}
                for n in self.nodes:
                    self.node_pings[n.id] = await tcp_ping_async(n.server, n.port)
            self.nodes.sort(key=lambda n: self.node_pings.get(n.id) or float("inf"))
            working = [n for n in self.nodes if self.node_pings.get(n.id)]
            if working:
                self.selected_node = working[0]
            save_nodes(self.nodes)
            self.info.value = (
                f"{len(working)} / {len(self.nodes)} سالم"
                if self.settings.language == "fa"
                else f"{len(working)} / {len(self.nodes)} working"
            )
        finally:
            self.ping_cfg_btn.disabled = False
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
                if self.source_mode == "v2ray" and ENGINE_EXE.is_file() and len(self.nodes) > 1 and self.selected_node:
                    failed_id = self.selected_node.id
                    self.node_pings[failed_id] = None
                    candidates = [n for n in self.nodes if n.id != failed_id]
                    self.set_state(
                        "connecting",
                        "نود فعلی پاسخ نداد؛ جستجوی نود سالم…"
                        if self.settings.language == "fa"
                        else "Node failed; finding working node…",
                    )
                    probe_res = await asyncio.to_thread(probe_v2ray_nodes, candidates, ENGINE_EXE)
                    if mine != self.attempt:
                        return
                    self.node_pings.update(probe_res)
                    self.nodes.sort(key=lambda n: self.node_pings.get(n.id) or float("inf"))
                    working = [n for n in self.nodes if self.node_pings.get(n.id)]
                    if working:
                        self.selected_node = working[0]
                        save_nodes(self.nodes)
                        self.render_nodes()
                        label = self.label()
                        self.active = label
                        self.set_state("connecting", label)
                        fb_target = ConnectTarget(
                            label=label,
                            hostnames=[],
                            creds=None,
                            mode=self.settings.mode,
                            bypass_iran=self.settings.bypass_iran,
                            v2ray_outbound=self.selected_node.outbound,
                        )
                        try:
                            await asyncio.to_thread(self.engine.start, fb_target)
                            if mine != self.attempt:
                                await asyncio.to_thread(self.engine.stop)
                                return
                            ip = await asyncio.to_thread(public_ip_via_tunnel)
                            if mine == self.attempt:
                                self.set_state("connected", f"{label}\nIP: {ip}")
                            return
                        except Exception as fb_err:  # noqa: BLE001
                            log.exception("Fallback V2Ray connection failed")
                            await asyncio.to_thread(self.engine.stop)
                            e = fb_err
                if ENGINE_EXE.is_file():
                    self.set_state("error", f"{e}\nLogs: {LOG_DIR}")
                else:
                    self.set_state("error", "sing-box engine is not installed.")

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
        self.core.bgcolor = ft.Colors.with_opacity(0.28, color)
        self.halo.bgcolor = ft.Colors.with_opacity(0.14, color)
        self.halo.shadow = (
            ft.BoxShadow(blur_radius=26, spread_radius=2, color=ft.Colors.with_opacity(0.38, color))
            if state in ACTIVE
            else None
        )
        self.power_icon.color = color
        self.spinner.visible = state in ("connecting", "reconnecting")
        self.download_btn.visible = state == "error" and not ENGINE_EXE.is_file()
        if state != "connected":
            self.speed_text.value = ""
        self.refresh_button()
        self.page.update()

    def theme(self, _e=None) -> None:
        dark = self.page.theme_mode == ft.ThemeMode.DARK
        new_dark = not dark
        self.settings.dark_mode = new_dark
        save_settings(self.settings)
        self.page.theme_mode = ft.ThemeMode.DARK if new_dark else ft.ThemeMode.LIGHT
        self.bg_image.src = render_nature_background(dark=new_dark)
        glass_bg, glass_border = self._glass_bg(), self._glass_border()
        for card in (self.login_card, self.panel_card, self.profile_card, self.ranking_card):
            card.bgcolor = glass_bg
            card.border = glass_border
        self.render_nodes()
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
