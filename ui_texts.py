"""Localized UI strings and formatting helpers for Ghodrat VPN."""
from __future__ import annotations

import flet as ft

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
