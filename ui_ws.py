"""Windscribe session, server scanning, and ranking mixin for Ghodrat VPN UI."""
from __future__ import annotations

import asyncio
import logging

import flet as ft

from captcha import show_captcha
from engine import ConnectTarget
import last_location
from net_utils import best_latency_async, intercepted, tcp_ping_async
from paths import ENGINE_EXE, WG_KEYS_PATH
from secrets_store import SecretStore
from ui_texts import ACTIVE
from windscribe_api import ApiError, NetworkError, ProxyCreds, get_or_create_wg_keys

log = logging.getLogger("ui")


class WsMixin:
    """Windscribe auth, server list scanning, and WireGuard target builder."""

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
            self.store.save(SecretStore.record_type(sess.username or user, sess.session_auth_hash, creds.username, creds.password)) if False else None
            from secrets_store import StoredSecrets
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
        us_default = next(
            (c for c in self.usable if c.strip().upper().startswith("US ") or c.strip().upper() == "US" or "united states" in c.lower()),
            None,
        )
        self.country.value = country if known else (us_default or next(iter(self.usable)))
        self.country_changed()
        dc = next((d for d in self.usable[self.country.value] if d.id == dc_id), None)
        if known and dc:
            self.picked = True
            self.select(dc)
        elif not known:
            ip3_dc = next((d for d in self.usable[self.country.value] if d.wg_nodes and d.wg_nodes[0].ip3), None)
            if ip3_dc:
                self.select(ip3_dc)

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
                        n0 = d.wg_nodes[0]
                        ping_target = n0.ip3 or n0.endpoint_ip or n0.hostname
                        ms = await tcp_ping_async(ping_target, 80 if n0.ip3 else 443)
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

    def _build_ws_wireguard_target(self, dc, label: str) -> ConnectTarget:
        assert self.sess is not None
        priv, pub, dev = get_or_create_wg_keys(ENGINE_EXE, WG_KEYS_PATH)
        init_res = self.api.wg_init(self.sess.session_auth_hash, pub, dev)
        node = next((n for n in dc.wg_nodes if n.ip3), dc.wg_nodes[0])
        conn_res = self.api.wg_connect(self.sess.session_auth_hash, pub, node.hostname, dev)
        target_ip = node.ip3 or node.endpoint_ip or node.ip or node.hostname
        target_port = 80 if node.ip3 else 443
        peer: dict = {
            "address": target_ip,
            "port": target_port,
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
                "_amnezia_junk": True,
            },
        )
