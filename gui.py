"""Happ-style desktop front end for Warrped. Optional reversible WinINET system proxy; routes, DNS and WARP untouched."""
import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox

from PIL import Image, ImageDraw, ImageTk

try:
    import pystray
except Exception:  # tray is optional: the GUI keeps working without it
    pystray = None

import warrped as core


def _enable_dpi_awareness():
    """Render crisp on scaled displays instead of being bitmap-stretched by Windows."""
    if os.name != 'nt':
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


_enable_dpi_awareness()


def _debug_exc(where):
    """Write a traceback to STATE/gui-debug.log when WARRPED_DEBUG is set."""
    if not os.environ.get('WARRPED_DEBUG'):
        return
    try:
        import traceback
        with (core.STATE / 'gui-debug.log').open('a', encoding='utf-8') as f:
            f.write(f'[{time.strftime("%H:%M:%S")}] {where}\n{traceback.format_exc()}\n')
    except Exception:
        pass


SCRIPT = Path(__file__).resolve().with_name('warrped.py')
FROZEN = getattr(sys, 'frozen', False)
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
WIN_W, WIN_H = 1168, 780
SIDEBAR_W = 240
CW, CH = WIN_W - SIDEBAR_W, WIN_H
PAD = 28
BOTTOM = CH - 32
UI_FILE = core.STATE / 'ui.json'
ZERO_STATS = {'active': 0, 'total': 0, 'via_warp': 0, 'direct': 0, 'failed': 0}
MODES = ('via_warp', 'direct')
MODE_LABEL = {'via_warp': 'Через WARP', 'direct': 'Напрямую'}
NAV_ITEMS = [
    ('overview', 'Обзор', 'home-page'),
    ('apps', 'Приложения', 'apps'),
    ('domains', 'Домены', 'globe'),
    ('journal', 'Журнал', 'log'),
    ('settings', 'Настройки', 'settings'),
]
ICON_CHECK = 'security-checked'
ICON_REFRESH = 'refresh'
ICON_FOLDER = 'opened-folder'
ICON_DELETE = 'trash'
ICON_PLAY = 'play'
ICON_WARN = 'error'
ICON_INFO = 'info'
ICON_CHEVRON = 'chevron-right'
ICON_OPEN = 'opened-folder'
ICON_JOURNAL = 'log'
ICON_APPS = 'apps'
ICON_OVERVIEW = 'home-page'


def visible_rules(cfg, kind):
    """Rules shown in lists. The `*` catch-all is represented by the default-route selector."""
    rules = cfg.get(kind, []) if isinstance(cfg, dict) else []
    if kind == 'domains':
        return [r for r in rules if not (isinstance(r, dict) and r.get('name') == '*')]
    return rules
ASSETS_DIR = (Path(sys._MEIPASS) / 'assets' if FROZEN and hasattr(sys, '_MEIPASS')
              else Path(__file__).resolve().parent / 'assets')
ICON_DIR = ASSETS_DIR / 'icons'


def cli_command(*args):
    if FROZEN:
        return [str(Path(sys.executable).parent / 'cli' / 'WarrpedCLI.exe'), *args]
    python = Path(sys.executable)
    if python.name.lower() == 'pythonw.exe':
        python = python.with_name('python.exe')
    return [str(python), str(SCRIPT), *args]


# ---------------------------------------------------------------------------
# Single instance / tray control (per-user Win32 objects, no admin rights)
# ---------------------------------------------------------------------------
MUTEX_NAME = 'Local\\WarrpedGuiMutex'
SHOW_EVENT = 'Local\\WarrpedShowEvent'
QUIT_EVENT = 'Local\\WarrpedQuitEvent'
_EVENT_MODIFY_STATE = 0x0002
_SYNCHRONIZE = 0x00100000
_ERROR_ALREADY_EXISTS = 183
_WAIT_OBJECT_0 = 0
_K32 = None


def _kernel32():
    """kernel32 with explicit signatures so 64-bit handles are not truncated."""
    global _K32
    if _K32 is not None:
        return _K32
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateMutexW.restype = ctypes.c_void_p
    k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    k.OpenMutexW.restype = ctypes.c_void_p
    k.OpenMutexW.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_wchar_p]
    k.CreateEventW.restype = ctypes.c_void_p
    k.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    k.OpenEventW.restype = ctypes.c_void_p
    k.OpenEventW.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_wchar_p]
    k.SetEvent.argtypes = [ctypes.c_void_p]
    k.SetEvent.restype = ctypes.c_int
    k.ResetEvent.argtypes = [ctypes.c_void_p]
    k.ResetEvent.restype = ctypes.c_int
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k.WaitForSingleObject.restype = ctypes.c_uint
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    k.CloseHandle.restype = ctypes.c_int
    _K32 = k
    return k


def close_handle(handle):
    if handle and os.name == 'nt':
        try:
            _kernel32().CloseHandle(handle)
        except Exception:
            pass


def acquire_single_instance():
    """Return (handle, created). The second instance gets created=False and must exit."""
    if os.name != 'nt':
        return None, True
    try:
        k = _kernel32()
        h = k.CreateMutexW(None, 0, MUTEX_NAME)
        if not h:
            return None, True
        if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
            k.CloseHandle(h)
            return None, False
        return h, True
    except Exception:
        _debug_exc('single instance')
        return None, True


def instance_exists():
    if os.name != 'nt':
        return False
    try:
        k = _kernel32()
        h = k.OpenMutexW(_SYNCHRONIZE, 0, MUTEX_NAME)
        if h:
            k.CloseHandle(h)
            return True
    except Exception:
        pass
    return False


def signal_event(name):
    if os.name != 'nt':
        return False
    try:
        k = _kernel32()
        h = k.OpenEventW(_EVENT_MODIFY_STATE, 0, name)
        if not h:
            return False
        try:
            return bool(k.SetEvent(h))
        finally:
            k.CloseHandle(h)
    except Exception:
        return False


def request_quit(timeout=12.0):
    """Ask the running GUI to exit and wait until its mutex disappears (for --quit / installer)."""
    if os.name != 'nt':
        return True
    if not instance_exists():
        return True
    deadline = time.monotonic() + timeout
    signaled = False
    while time.monotonic() < deadline:
        if not instance_exists():
            return True
        if not signaled:
            signaled = signal_event(QUIT_EVENT)
        time.sleep(0.15)
    return not instance_exists()


def create_control_events():
    """Create the per-user show/quit events used by later launches and --quit."""
    if os.name != 'nt':
        return None, None
    try:
        k = _kernel32()
        show = k.CreateEventW(None, 0, 0, SHOW_EVENT)
        quit_ev = k.CreateEventW(None, 0, 0, QUIT_EVENT)
        return show, quit_ev
    except Exception:
        _debug_exc('control events')
        return None, None


def autostart_command():
    """Command for HKCU ...\\Run: start hidden in the tray and connect the proxy."""
    if FROZEN:
        return f'"{Path(sys.executable).resolve()}" --tray --connect'
    python = Path(sys.executable).resolve()
    pythonw = python.with_name('pythonw.exe')
    if pythonw.exists():
        python = pythonw
    return f'"{python}" "{Path(__file__).resolve()}" --tray --connect'


_TRAY_IMAGES = {}


def _tray_image(color, size=256):
    """Flat rounded-square 'W' badge for the notification area (cached per colour)."""
    key = (color, size)
    cached = _TRAY_IMAGES.get(key)
    if cached is not None:
        return cached
    try:
        from PIL import ImageFont
        ss = 4
        big = size * ss
        canvas = Image.new('RGBA', (big, big), (0, 0, 0, 0))
        d = ImageDraw.Draw(canvas)
        d.rounded_rectangle((0, 0, big - 1, big - 1), radius=int(big * 0.28), fill=_rgba(color))
        font_path = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'Fonts' / 'segoeuib.ttf'
        font = ImageFont.truetype(str(font_path), int(big * 0.60))
        d.text((big / 2, big / 2 - big * 0.02), 'W', font=font, fill=(255, 255, 255, 255), anchor='mm')
        img = canvas.resize((size, size), Image.Resampling.LANCZOS)
    except Exception:
        img = Image.new('RGBA', (64, 64), _rgba(color))
    _TRAY_IMAGES[key] = img
    return img


def plural(n, one, few, many):
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def prefers_reduced_motion():
    """True when Windows asks apps to minimise animations (SPI_GETCLIENTAREAANIMATION)."""
    if os.name != 'nt':
        return False
    try:
        enabled = ctypes.c_int(1)
        # SPI_GETCLIENTAREAANIMATION = 0x1042, uiParam is ignored, pvParam = BOOL*
        ok = ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0)
        return bool(ok) and not bool(enabled.value)
    except Exception:
        return False


def load_ui():
    data = {'theme': 'dark', 'auto_restart': True, 'autostart': False, 'system_proxy': False, 'animations': True}
    try:
        raw = json.loads(UI_FILE.read_text(encoding='utf-8'))
        if isinstance(raw, dict):
            if raw.get('theme') in THEMES:
                data['theme'] = raw['theme']
            if isinstance(raw.get('auto_restart'), bool):
                data['auto_restart'] = raw['auto_restart']
            if isinstance(raw.get('autostart'), bool):
                data['autostart'] = raw['autostart']
            if isinstance(raw.get('system_proxy'), bool):
                data['system_proxy'] = raw['system_proxy']
            if isinstance(raw.get('animations'), bool):
                data['animations'] = raw['animations']
    except (OSError, ValueError):
        pass
    return data


def save_ui(data):
    try:
        core.STATE.mkdir(parents=True, exist_ok=True)
        UI_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Themes: dark by default, light like Happ's classic screen as an option
# ---------------------------------------------------------------------------
THEMES = {
    'dark': {
        'dark_title': True,
        'bg': '#0b0d13', 'sidebar': '#0f121b', 'sidebar_line': '#1e2534',
        'card': '#121722', 'card_2': '#171d2b', 'card_hover': '#1c2436',
        'card_border': '#232c3e', 'hero_border': '#242d40',
        'field': '#0e121b', 'border': '#2a344b', 'border_soft': '#1e2637',
        'card_tile': '#0e121b', 'card_tile_border': '#1e2637',
        'text': '#f3f6fc', 'text_soft': '#a7b1c7', 'text_mut': '#6e7a93',
        'accent': '#5b68f2', 'accent_hover': '#6b77f6', 'accent_soft': '#1c2444',
        'accent_soft_hover': '#222c52', 'accent_text': '#c2caff', 'on_accent': '#ffffff',
        'accent_border': '#8b97ff', 'primary_hover_border': '#a3adff', 'primary_press': '#4c58dc',
        'soft': '#171d2b', 'soft_hover': '#1e2638', 'soft_press': '#141a26', 'soft_border': '#2a344b',
        'soft_text': '#d3dbee', 'soft_text_hover': '#eef2fb', 'secondary_hover_border': '#394664',
        'check_bg': '#1f2a52', 'check_hover': '#25325f', 'check_border': '#5262d9', 'check_hover_border': '#6272e6',
        'check_text': '#e8ecff', 'check_text_hover': '#ffffff',
        'success': '#36d399', 'success_soft': '#10281f', 'success_text': '#7be3bd', 'success_border': '#1e5a45',
        'warn': '#f5b759', 'warn_soft': '#2c2414', 'warn_text': '#f5cf8a', 'warn_border': '#5a4720',
        'danger': '#ff6b7a', 'danger_soft': '#2c161a', 'danger_text': '#ff9aa5', 'danger_border': '#5a2a33',
        'neutral_text': '#b6c0d8',
        'switch_off': '#333b4d', 'switch_off_hover': '#3d4760', 'knob': '#ffffff',
        'ring_off1': '#2a344b', 'ring_off2': '#1e2637',
        'ring_on1': '#8b97ff', 'ring_on2': '#3a44a0',
        'ring_busy1': '#a9b4ff', 'ring_busy2': '#3a4470',
        'glow': '#5b68f2', 'btn_off': '#161c28', 'btn_off_hover': '#1c2436', 'btn_off_border': '#2a344b',
        'toast': '#0e121b', 'toast_border': '#1e2637', 'input_hint': '#5d677d',
        'scroll': '#333c50', 'scroll_hover': '#4c5874',
        'sidebar_active': '#1a2240', 'sidebar_active_border': '#36447c', 'sidebar_active_bar': '#6c7bff',
        'sidebar_hover': '#141a27',
        'seg_track': '#0a0d14', 'seg_track_border': '#222b3c', 'seg_thumb': '#2c3870',
        'seg_thumb_border': '#6c7bff', 'seg_text_active': '#f2f5ff', 'seg_text_inactive': '#8a95ad',
        'seg_text_hover': '#c8d1e6',
        'chip_bg': '#171d2b', 'chip_border': '#283149', 'chip_text': '#9da9c4',
        'theme_btn': '#141a27', 'theme_btn_border': '#28324a', 'theme_btn_hover': '#1b2233',
        'theme_label': '#7c87a0', 'header_sub': '#8792aa',
        'tile': '#1a2240', 'tile_border': '#2b3760', 'tile_icon': '#b6c0d8', 'icon_tile': '#1c2444',
        'hero_halo': '#171f38', 'orbit_outer': '#6c7bff', 'orbit_ping1': '#3f9eb2', 'orbit_ping2': '#7e8bff',
        'dot_1': '#8f9bff', 'dot_2': '#5ad1e6', 'dot_off': '#55607a',
        'disc_off': '#161c28', 'disc_off_hover': '#1c2436', 'disc_busy': '#1c2444',
        'disc_on': '#5b68f2', 'disc_on_hover': '#6b77f6',
        'disc_stroke_off': '#2a344b', 'disc_stroke_on': '#8b97ff', 'disc_stroke_busy': '#6c7bff',
        'status_card': '#121a24', 'status_card_border': '#243444', 'status_sub': '#63b79a',
        'status_pid': '#8b96ae', 'status_chevron': '#5d6a84', 'status_ring': '#173a31',
        'info_bg': '#0e121b', 'info_border': '#202839', 'info_text': '#a7b2cc',
        'badge_apps_bg': '#1c2444', 'badge_apps_border': '#36447c', 'badge_apps_text': '#bcc6ff',
        'badge_dom_bg': '#11282f', 'badge_dom_border': '#1f5663', 'badge_dom_text': '#8fdae9',
        'badge_cyan_tile': '#11282f',
        'ver_bg': '#171d2b', 'ver_border': '#273149', 'ver_text': '#9aa6c0',
    },
    'light': {
        'dark_title': False,
        'bg': '#f1f3f8', 'sidebar': '#f8f9fc', 'sidebar_line': '#e4e8f1',
        'card': '#ffffff', 'card_2': '#f3f5fa', 'card_hover': '#eef1f7',
        'card_border': '#e2e6ef', 'hero_border': '#dfe4ef',
        'field': '#f1f3f8', 'border': '#d9dfec', 'border_soft': '#e7ebf3',
        'card_tile': '#f4f6fa', 'card_tile_border': '#e4e8f1',
        'text': '#141824', 'text_soft': '#4f5a70', 'text_mut': '#7d889e',
        'accent': '#5462ee', 'accent_hover': '#6470f5', 'accent_soft': '#e8ebff',
        'accent_soft_hover': '#dde1ff', 'accent_text': '#3a48cc', 'on_accent': '#ffffff',
        'accent_border': '#7b87f5', 'primary_hover_border': '#98a2fb', 'primary_press': '#4552d6',
        'soft': '#eef1f8', 'soft_hover': '#e3e8f3', 'soft_press': '#dde2ee', 'soft_border': '#d5dce9',
        'soft_text': '#344057', 'soft_text_hover': '#141824', 'secondary_hover_border': '#c9d2e4',
        'check_bg': '#e8ebff', 'check_hover': '#dfe3ff', 'check_border': '#b9c2fb', 'check_hover_border': '#9aa5f5',
        'check_text': '#3a48cc', 'check_text_hover': '#2c39b8',
        'success': '#12a874', 'success_soft': '#e1f7ee', 'success_text': '#0e8f63', 'success_border': '#a7e3cc',
        'warn': '#c98a12', 'warn_soft': '#fdf3df', 'warn_text': '#a06a05', 'warn_border': '#ecd29a',
        'danger': '#dc4f5f', 'danger_soft': '#fde9ec', 'danger_text': '#c23a4b', 'danger_border': '#f1bcc4',
        'neutral_text': '#4f5a70',
        'switch_off': '#cbd2e1', 'switch_off_hover': '#b9c3d6', 'knob': '#ffffff',
        'ring_off1': '#c9d1e2', 'ring_off2': '#dde2ee',
        'ring_on1': '#4f5ce6', 'ring_on2': '#b9c0ff',
        'ring_busy1': '#4f5ce6', 'ring_busy2': '#c3c9da',
        'glow': '#7a86ff', 'btn_off': '#ffffff', 'btn_off_hover': '#f4f6fb', 'btn_off_border': '#d5dce9',
        'toast': '#ffffff', 'toast_border': '#dfe4ef', 'input_hint': '#9aa2b5',
        'scroll': '#cbd1df', 'scroll_hover': '#aeb7cb',
        'sidebar_active': '#e8ebff', 'sidebar_active_border': '#b9c2fb', 'sidebar_active_bar': '#5b68f2',
        'sidebar_hover': '#eef1f8',
        'seg_track': '#eceff6', 'seg_track_border': '#d9dfec', 'seg_thumb': '#ffffff',
        'seg_thumb_border': '#5b68f2', 'seg_text_active': '#1a2240', 'seg_text_inactive': '#67738c',
        'seg_text_hover': '#2c3750',
        'chip_bg': '#eef1f8', 'chip_border': '#d9dfec', 'chip_text': '#4f5a70',
        'theme_btn': '#ffffff', 'theme_btn_border': '#d9dfec', 'theme_btn_hover': '#f1f3f9',
        'theme_label': '#7d889e', 'header_sub': '#6c778f',
        'tile': '#e8ebff', 'tile_border': '#cfd5f5', 'tile_icon': '#4f5a70', 'icon_tile': '#e8ebff',
        'hero_halo': '#eef1fb', 'orbit_outer': '#5b68f2', 'orbit_ping1': '#2d8fa3', 'orbit_ping2': '#6b78f0',
        'dot_1': '#5b68f2', 'dot_2': '#1fa8c2', 'dot_off': '#9aa5b8',
        'disc_off': '#ffffff', 'disc_off_hover': '#f4f6fb', 'disc_busy': '#e8ebff',
        'disc_on': '#5462ee', 'disc_on_hover': '#6470f5',
        'disc_stroke_off': '#d5dce9', 'disc_stroke_on': '#7b87f5', 'disc_stroke_busy': '#5b68f2',
        'status_card': '#f1faf6', 'status_card_border': '#cfeadd', 'status_sub': '#1f8f6c',
        'status_pid': '#5d6a82', 'status_chevron': '#8a95ad', 'status_ring': '#dcf5ea',
        'info_bg': '#f3f5fa', 'info_border': '#e2e6ef', 'info_text': '#4f5a70',
        'badge_apps_bg': '#e8ebff', 'badge_apps_border': '#c2c9fa', 'badge_apps_text': '#3a48cc',
        'badge_dom_bg': '#e3f6fa', 'badge_dom_border': '#a9dbe5', 'badge_dom_text': '#1b7f94',
        'badge_cyan_tile': '#e3f6fa',
        'ver_bg': '#eef1f8', 'ver_border': '#d9dfec', 'ver_text': '#5d6980',
    },
}


# ---------------------------------------------------------------------------
# Fonts
# ---------------------------------------------------------------------------
FONT = {'text': 'Segoe UI', 'display': 'Segoe UI', 'mono': 'Consolas'}


def init_fonts(root):
    fams = set(tkfont.families(root))

    def pick(*names):
        return next((n for n in names if n in fams), names[-1])

    FONT['text'] = pick('Inter', 'Segoe UI Variable Text', 'Segoe UI')
    FONT['display'] = pick('Inter Tight', 'Inter', 'Segoe UI Variable Display', 'Segoe UI')
    FONT['mono'] = pick('JetBrains Mono', 'Cascadia Mono', 'Consolas', 'Courier New')


def F(size, weight='normal'):
    return (FONT['text'], -int(size), weight)


def FD(size, weight='normal'):
    return (FONT['display'], -int(size), weight)


def FM(size, weight='normal'):
    return (FONT['mono'], -int(size), weight)


_MEASURE = {}


def text_width(text, font):
    f = _MEASURE.get(font)
    if f is None:
        f = _MEASURE[font] = tkfont.Font(font=font)
    return f.measure(text)


def ellipsize(text, font, max_w):
    if max_w <= 0:
        return ''
    if text_width(text, font) <= max_w:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if text_width(text[:mid] + '…', font) <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + '…'


# ---------------------------------------------------------------------------
# Pillow-rendered shapes (anti-aliased, cached per App)
# ---------------------------------------------------------------------------
def _rgba(color, alpha=255):
    c = color.lstrip('#')
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16), alpha)


def _build_round(w, h, radius, fill, outline, ow):
    ss = 3
    W, H = max(1, w) * ss, max(1, h) * ss
    img = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = min(radius * ss, W // 2, H // 2)
    d.rounded_rectangle(
        (0, 0, W - 1, H - 1), radius=r,
        fill=_rgba(fill) if fill else None,
        outline=_rgba(outline) if outline else None,
        width=max(1, int(round(ow * ss))) if outline else 0,
    )
    return img.resize((w, h), Image.Resampling.LANCZOS)


def _build_dot(d, fill, alpha=255):
    ss = 4
    S = d * ss
    img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    dd = ImageDraw.Draw(img)
    pad = int(S * 0.12)
    dd.ellipse((pad, pad, S - pad, S - pad), fill=_rgba(fill, alpha))
    return img.resize((d, d), Image.Resampling.LANCZOS)


def _build_switch(w, h, on, hover, t):
    ss = 4
    W, H = w * ss, h * ss
    img = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    track = (t['accent'] if on else t['switch_off'])
    if hover:
        track = t['accent_hover'] if on else t['switch_off_hover']
    d.rounded_rectangle((0, 0, W - 1, H - 1), radius=H // 2, fill=_rgba(track))
    pad = 2 * ss
    kr = (H - 2 * pad) / 2
    kx = (W - pad - kr) if on else (pad + kr)
    ky = H / 2
    d.ellipse((kx - kr, ky - kr, kx + kr, ky + kr), fill=_rgba(t['knob']))
    return img.resize((w, h), Image.Resampling.LANCZOS)


def _rgb(color):
    c = color.lstrip('#')
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def _shade(color, factor):
    """Mix a hex colour toward black (factor < 1) or white (factor > 1)."""
    r, g, b = _rgb(color)
    if factor <= 1:
        out = (r * factor, g * factor, b * factor)
    else:
        t = min(1.0, factor - 1.0)
        out = (r + (255 - r) * t, g + (255 - g) * t, b + (255 - b) * t)
    return '#%02x%02x%02x' % tuple(max(0, min(255, int(round(v)))) for v in out)


def _mix(color1, color2, t):
    a, b = _rgb(color1), _rgb(color2)
    return '#%02x%02x%02x' % tuple(int(round(x + (y - x) * t)) for x, y in zip(a, b))


def _ring_arc(draw, cx, cy, r, start, end, fill, width):
    """Round-capped arc; r is the outer radius, width the stroke (drawn inward by Pillow)."""
    ink = _rgba(fill) if isinstance(fill, str) else fill
    draw.arc((cx - r, cy - r, cx + r, cy + r), start=start, end=end, fill=ink, width=width)
    rr = width / 2.0
    rc = r - rr
    for ang in (start, end):
        a = math.radians(ang)
        px, py = cx + rc * math.cos(a), cy + rc * math.sin(a)
        draw.ellipse((px - rr, py - rr, px + rr, py + rr), fill=ink)


def _solid(color, size):
    return Image.new('RGBA', (size, size), _rgba(color))


def _power_glyph(draw, cx, cy, size, width, fill):
    """Flat power glyph: bold stem + 262-degree arc, measured from the 84px design box."""
    ink = _rgba(fill) if isinstance(fill, str) else fill
    k = size / 84.0
    wi = max(1, int(round(width)))
    rr = wi / 2.0
    x = cx
    y1, y2 = cy - 28 * k, cy - 1 * k
    draw.line((x, y1, x, y2), fill=ink, width=wi)
    for py in (y1, y2):
        draw.ellipse((x - rr, py - rr, x + rr, py + rr), fill=ink)
    _ring_arc(draw, cx, cy + 1.4 * k, 29 * k + rr, -41, 221, ink, wi)


def _ring_stroke(draw, cx, cy, r, color, width, alpha=255):
    rr = max(0.5, width / 2.0)
    draw.ellipse((cx - r + rr, cy - r + rr, cx + r - rr, cy + r - rr),
                 outline=_rgba(color, alpha), width=max(1, int(round(width))))


def _build_power(d, state, hover, t):
    """Flat static power button from the 340px design grid: orbits, disc, ring and glyph."""
    ss = 3
    S = d * ss
    k = S / 340.0
    cx = cy = S / 2.0
    on, busy = state == 'on', state == 'busy'
    img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    dr = ImageDraw.Draw(img)

    # faint outer orbit and static orbit tracks
    _ring_stroke(dr, cx, cy, 158 * k, t['orbit_outer'], 1.0 * ss, 36)
    _ring_stroke(dr, cx, cy, 146 * k, t['orbit_ping1'], 2.5 * ss, 255)
    _ring_stroke(dr, cx, cy, 127 * k, t['orbit_ping2'], 3.0 * ss, 255)
    _ring_stroke(dr, cx, cy, 132 * k, t['orbit_outer'], 1.5 * ss, 92)

    # halo disc and inner white ring
    hr = 126 * k
    dr.ellipse((cx - hr, cy - hr, cx + hr, cy + hr), fill=_rgba(t['hero_halo']))
    _ring_stroke(dr, cx, cy, 112 * k, '#ffffff', 1.0 * ss, 18)

    # disc body (flat fill + 1.5px stroke)
    rb = 104 * k
    if on:
        disc = t['disc_on_hover'] if hover else t['disc_on']
        stroke = t['disc_stroke_on']
    elif busy:
        disc = t['disc_busy']
        stroke = t['disc_stroke_busy']
    else:
        disc = t['disc_off_hover'] if hover else t['disc_off']
        stroke = t['disc_stroke_off']
    dr.ellipse((cx - rb, cy - rb, cx + rb, cy + rb), fill=_rgba(disc))
    _ring_stroke(dr, cx, cy, rb - 0.75 * ss, stroke, 1.5 * ss, 255)
    _ring_stroke(dr, cx, cy, 88 * k, '#ffffff', 1.0 * ss, 46)

    # power glyph: 84px design box, white on on/busy, soft accent when off
    if on or busy:
        glyph_color = '#ffffff'
    else:
        glyph_color = t['accent_text']
    _power_glyph(dr, cx, cy, 84 * k, 6.5 * ss, glyph_color)
    return img.resize((d, d), Image.Resampling.LANCZOS)


def _build_badge(w, h, fill):
    ss = 4
    W, H = w * ss, h * ss
    img = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, W - 1, H - 1), radius=H // 2, fill=_rgba(fill))
    return img.resize((w, h), Image.Resampling.LANCZOS)


_ICON_ALPHA = {}
_ICON_MISSING = set()


def _icon_alpha(name, size):
    """Load a white 96px Icons8 PNG once and cache its alpha mask at the requested size."""
    key = (name, size)
    alpha = _ICON_ALPHA.get(key)
    if alpha is not None or key in _ICON_MISSING:
        return alpha
    path = ICON_DIR / f'{name}.png'
    try:
        with Image.open(path) as src:
            alpha = src.convert('RGBA').getchannel('A').resize((size, size), Image.Resampling.LANCZOS)
    except (OSError, ValueError):
        _ICON_MISSING.add(key)
        return None
    _ICON_ALPHA[key] = alpha
    return alpha


def _build_icon(name, size, color):
    """Recolour a monochrome Icons8 icon by its alpha mask; None keeps the UI working without assets."""
    alpha = _icon_alpha(name, size)
    if alpha is None:
        return None
    img = Image.new('RGBA', (size, size), _rgba(color))
    img.putalpha(alpha)
    return img


class PhotoStore:
    """Creates and caches ImageTk.PhotoImage objects; one instance lives in App."""

    def __init__(self):
        self.cache = {}

    def _get(self, key, builder):
        ph = self.cache.get(key)
        if ph is None:
            img = builder()
            if img is None:
                return None
            ph = self.cache[key] = ImageTk.PhotoImage(img)
        return ph

    def icon(self, name, size, color):
        key = ('icon', name, int(size), color)
        return self._get(key, lambda: _build_icon(name, int(size), color))

    def round(self, w, h, radius, fill=None, outline=None, ow=1):
        key = ('round', int(w), int(h), int(radius), fill, outline, ow)
        return self._get(key, lambda: _build_round(int(w), int(h), int(radius), fill, outline, ow))

    def dot(self, d, fill, alpha=255):
        key = ('dot', int(d), fill, alpha)
        return self._get(key, lambda: _build_dot(int(d), fill, alpha))

    def switch(self, w, h, on, hover, t, tname):
        key = ('switch', w, h, bool(on), bool(hover), tname)
        return self._get(key, lambda: _build_switch(w, h, on, hover, t))

    def power(self, d, state, hover, t, tname):
        key = ('power', d, state, bool(hover), tname)
        return self._get(key, lambda: _build_power(d, state, hover, t))

    def badge(self, w, h, fill):
        key = ('badge', int(w), int(h), fill)
        return self._get(key, lambda: _build_badge(int(w), int(h), fill))


def make_window_icon(t):
    try:
        from PIL import ImageFont
        size = 64
        big = size * 4
        img = Image.new('RGBA', (big, big), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle((0, 0, big - 1, big - 1), radius=int(big * 0.28), fill=_rgba(t['accent']))
        font_path = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'Fonts' / 'segoeuib.ttf'
        font = ImageFont.truetype(str(font_path), int(big * 0.60))
        d.text((big / 2, big / 2 - big * 0.02), 'W', font=font, fill=(255, 255, 255, 255), anchor='mm')
        return ImageTk.PhotoImage(img.resize((size, size), Image.Resampling.LANCZOS))
    except Exception:
        return None

# ---------------------------------------------------------------------------
# Shared page helpers
# ---------------------------------------------------------------------------
PILL_STYLES = {
    # bg, hover bg, pressed bg, fg, hover fg, outline, hover outline
    'primary': ('accent', 'accent_hover', 'primary_press', 'on_accent', 'on_accent', 'accent_border', 'primary_hover_border'),
    'soft': ('soft', 'soft_hover', 'soft_press', 'soft_text', 'soft_text_hover', 'soft_border', 'secondary_hover_border'),
    'accent': ('accent_soft', 'accent_soft_hover', 'primary_press', 'accent_text', '#dce2ff', 'accent_soft', 'accent_soft_hover'),
    'check': ('check_bg', 'check_hover', 'check_bg', 'check_text', 'check_text_hover', 'check_border', 'check_hover_border'),
    'ghost': ('field', 'card_hover', 'soft_press', 'text_soft', 'text', 'border_soft', 'border'),
    'outline': ('card', 'card_hover', 'soft_press', 'text', 'text', 'card_border', 'border'),
    'danger': ('field', 'danger_soft', 'danger_soft', 'text_mut', 'danger', 'border_soft', 'danger_border'),
    'disabled': ('field', 'field', 'field', 'text_mut', 'text_mut', 'border_soft', 'border_soft'),
}


def draw_segment(canvas, app, x, y, w, h, current, font=None, pad=4, hover=None):
    """Flat two-option segment; returns (left_rect, right_rect) for hit zones."""
    t = app.t
    canvas.create_image(x, y, anchor='nw',
                        image=app.ph.round(w, h, min(11, h // 2), t['seg_track'], t['seg_track_border']))
    iw = (w - pad * 2) / 2
    rects = []
    fnt = font or F(11.5)
    bold = (fnt[0], fnt[1], 'bold')
    for i, mode in enumerate(MODES):
        sx0 = int(round(x + pad + i * iw))
        sx1 = int(round(x + pad + (i + 1) * iw))
        rects.append((sx0, y + pad, sx1, y + h - pad))
        cx = (sx0 + sx1) // 2
        if mode == current:
            canvas.create_image(sx0, y + pad, anchor='nw',
                                image=app.ph.round(sx1 - sx0, h - pad * 2, 8, t['seg_thumb'], t['seg_thumb_border'], 1))
            canvas.create_text(cx, y + h // 2, text=MODE_LABEL[mode], font=bold, fill=t['seg_text_active'])
        else:
            col = t['seg_text_hover'] if hover == mode else t['seg_text_inactive']
            canvas.create_text(cx, y + h // 2, text=MODE_LABEL[mode], font=fnt, fill=col)
    return rects


class Page(tk.Canvas):
    def __init__(self, app):
        super().__init__(app.content, width=CW, height=CH, bg=app.t['bg'], highlightthickness=0, bd=0)
        self.app = app
        self.t = app.t
        self.hits = []
        self.hoverables = {}
        self.pressables = {}
        self.hot = None
        self._pressed = None
        self.windows = []
        self.traces = []
        self.bind('<Button-1>', self._on_click)
        self.bind('<ButtonPress-1>', self._on_press, add='+')
        self.bind('<ButtonRelease-1>', self._on_release)
        self.bind('<Motion>', self._on_motion)
        self.bind('<Leave>', self._on_leave)
        self.build()

    # -- lifecycle ---------------------------------------------------------
    def build(self):
        pass

    def refresh(self):
        pass

    def tick(self):
        pass

    def reset(self):
        for v, tid in getattr(self, 'traces', []):
            try:
                v.trace_remove('write', tid)
            except (tk.TclError, ValueError):
                pass
        self.traces = []
        for w in self.windows:
            try:
                w.destroy()
            except tk.TclError:
                pass
        self.windows = []
        self.delete('all')
        self.hits = []
        self.hoverables = {}
        self.pressables = {}
        self.hot = None
        self._pressed = None
        self.configure(cursor='')

    # -- hit testing -------------------------------------------------------
    def hit(self, x, y, w, h, cb, hover=None):
        self.hits.append((x, y, x + w, y + h, cb, hover))

    def _find(self, x, y):
        for x0, y0, x1, y1, cb, hover in reversed(self.hits):
            if x0 <= x < x1 and y0 <= y < y1:
                return cb, hover
        return None, None

    def _on_click(self, e):
        cb, _ = self._find(e.x, e.y)
        if cb is not None:
            cb()

    def _on_press(self, e):
        _cb, hover = self._find(e.x, e.y)
        if hover in self.pressables:
            item, img_rest, img_hover, img_press = self.pressables[hover]
            self.itemconfigure(item, image=img_press)
            self._pressed = hover

    def _on_release(self, _e):
        if self._pressed is not None:
            info = self.pressables.get(self._pressed)
            if info is not None:
                item, img_rest, img_hover, _img_press = info
                try:
                    self.itemconfigure(item, image=img_hover if self.hot == self._pressed else img_rest)
                except tk.TclError:
                    pass
            self._pressed = None

    def _on_motion(self, e):
        cb, hover = self._find(e.x, e.y)
        self.configure(cursor='hand2' if cb is not None else '')
        self._set_hot(hover)

    def _on_leave(self, _e):
        self._set_hot(None)
        self._pressed = None
        self.configure(cursor='')

    def _set_hot(self, name):
        if name == self.hot:
            return
        if self.hot in self.hoverables:
            for item, opt, normal, _hover in self.hoverables[self.hot]:
                try:
                    self.itemconfigure(item, **{opt: normal})
                except tk.TclError:
                    pass
        self.hot = name
        if name in self.hoverables:
            for item, opt, _normal, hover in self.hoverables[name]:
                try:
                    self.itemconfigure(item, **{opt: hover})
                except tk.TclError:
                    pass

    # -- drawing helpers ---------------------------------------------------
    def icon(self, x, y, name, size, color, anchor='center'):
        ph = self.app.ph.icon(name, size, color)
        if ph is None:
            return None
        return self.create_image(x, y, anchor=anchor, image=ph)

    def header(self, title, subtitle, icon=None):
        t = self.t
        name = icon or next((i for k, _l, i in NAV_ITEMS if k == self.app.page), ICON_OVERVIEW)
        self.create_image(PAD, 20, anchor='nw',
                          image=self.app.ph.round(42, 42, 12, t['tile'], t['tile_border']))
        self.icon(PAD + 21, 41, name, 24, t['tile_icon'])
        self.create_text(PAD + 54, 18, text=title, anchor='nw', font=FD(26, 'bold'), fill=t['text'])
        self.create_text(PAD + 55, 52, text=subtitle, anchor='nw', font=F(12.5), fill=t['header_sub'])
        # theme switch button (top-right)
        bx = CW - PAD - 38
        dark = self.app.theme_name == 'dark'
        self.create_text(bx - 12, 41, text='Тёмная тема' if dark else 'Светлая тема', anchor='e',
                         font=F(11.5), fill=t['theme_label'])
        btn = self.app.ph.round(38, 38, 11, t['theme_btn'], t['theme_btn_border'])
        btn_h = self.app.ph.round(38, 38, 11, t['theme_btn_hover'], t['border'])
        item = self.create_image(bx, 22, anchor='nw', image=btn)
        ic = self.icon(bx + 19, 41, 'do-not-disturb-2' if dark else 'sun', 24, t['tile_icon'])
        ic_h = self.app.ph.icon('do-not-disturb-2' if dark else 'sun', 24, t['text'])
        name_key = 'theme_toggle'
        updates = [(item, 'image', btn, btn_h)]
        if ic is not None and ic_h is not None:
            updates.append((ic, 'image', self.app.ph.icon('do-not-disturb-2' if dark else 'sun', 24, t['tile_icon']), ic_h))
        self.hoverables[name_key] = updates
        self.hit(bx, 22, 38, 38, self.app.toggle_theme, hover=name_key)

    def card(self, x, y, w, h, radius=16, fill='card', outline='card_border', ow=1):
        t = self.t
        img = self.app.ph.round(w, h, radius, t[fill], t[outline] if outline else None, ow)
        return self.create_image(x, y, anchor='nw', image=img)

    def pill(self, x, y, w, h, text, cb, style='ghost', icon=None, enabled=True,
             font=None, r=None, name=None, icon_size=None):
        t = self.t
        style = style if enabled else 'disabled'
        bg_k, bg_hk, bg_pk, fg_k, fgh_k, ol_k, olh_k = PILL_STYLES[style]
        radius = r if r is not None else min(11, h // 2)
        img = self.app.ph.round(w, h, radius, t[bg_k], t[ol_k] if ol_k else None)
        item = self.create_image(x, y, anchor='nw', image=img)
        fnt = font or F(12.5, 'bold' if style in ('primary', 'check') else 'normal')
        updates = [(item, 'image', img, img)]
        fg = t[fg_k]
        fg_hover = t[fgh_k]
        ic = tx = None
        isz = icon_size or min(20, max(14, h - 14))
        if icon:
            ic_img = self.app.ph.icon(icon, isz, fg)
            if ic_img is not None:
                if text:
                    tw = text_width(text, fnt)
                    gap = 7
                    sx = x + max(6.0, (w - (isz + gap + tw)) / 2.0)
                    ic = self.create_image(round(sx + isz / 2.0), y + h // 2, image=ic_img)
                    tx = self.create_text(round(sx + isz + gap), y + h // 2, text=text, anchor='w', font=fnt, fill=fg)
                    ic_hover = self.app.ph.icon(icon, isz, fg_hover) or ic_img
                    updates += [(ic, 'image', ic_img, ic_hover), (tx, 'fill', fg, fg_hover)]
                else:
                    ic = self.create_image(x + w // 2, y + h // 2, image=ic_img)
                    updates.append((ic, 'image', ic_img, self.app.ph.icon(icon, isz, fg_hover) or ic_img))
            elif text:
                tx = self.create_text(x + w // 2, y + h // 2, text=text, anchor='center', font=fnt, fill=fg)
                updates.append((tx, 'fill', fg, fg_hover))
        elif text:
            tx = self.create_text(x + w // 2, y + h // 2, text=text, anchor='center', font=fnt, fill=fg)
            updates.append((tx, 'fill', fg, fg_hover))
        if enabled and cb is not None:
            hover_name = name or f'pill{len(self.hits)}'
            img_h = self.app.ph.round(w, h, radius, t[bg_hk], t[olh_k] if olh_k else None)
            img_p = self.app.ph.round(w, h, radius, t[bg_pk], t[olh_k] if olh_k else None)
            updates[0] = (item, 'image', img, img_h)
            self.hoverables[hover_name] = updates
            self.pressables[hover_name] = (item, img, img_h, img_p)
            self.hit(x, y, w, h, cb, hover=hover_name)
        return item

    def segment(self, x, y, w, h, current, on_select, font=None, pad=4):
        t = self.t
        self.create_image(x, y, anchor='nw',
                          image=self.app.ph.round(w, h, min(11, h // 2), t['seg_track'], t['seg_track_border']))
        iw = (w - pad * 2) / 2
        fnt = font or F(11.5)
        bold = (fnt[0], fnt[1], 'bold')
        for i, mode in enumerate(MODES):
            sx0 = int(round(x + pad + i * iw))
            sx1 = int(round(x + pad + (i + 1) * iw))
            sw = sx1 - sx0
            cx = (sx0 + sx1) // 2
            if mode == current:
                self.create_image(sx0, y + pad, anchor='nw',
                                  image=self.app.ph.round(sw, h - pad * 2, 8, t['seg_thumb'], t['seg_thumb_border'], 1))
                self.create_text(cx, y + h // 2, text=MODE_LABEL[mode], font=bold, fill=t['seg_text_active'])
            else:
                name = f'seg{len(self.hits)}_{i}'
                txt = self.create_text(cx, y + h // 2, text=MODE_LABEL[mode], font=fnt, fill=t['seg_text_inactive'])
                self.hoverables[name] = [(txt, 'fill', t['seg_text_inactive'], t['seg_text_hover'])]
                self.hit(sx0, y, sw, h, (lambda v=mode: on_select(v)), hover=name)


class Sidebar(tk.Canvas):
    def __init__(self, app):
        super().__init__(app, width=SIDEBAR_W, height=WIN_H, bg=app.t['sidebar'], highlightthickness=0, bd=0)
        self.app = app
        self.t = app.t
        self.hits = []
        self.hot = None
        self.bind('<Button-1>', self._click)
        self.bind('<Motion>', self._motion)
        self.bind('<Leave>', self._leave)
        self.redraw()

    def _find(self, x, y):
        for x0, y0, x1, y1, target, hover in reversed(self.hits):
            if x0 <= x < x1 and y0 <= y < y1:
                return target, hover
        return None, None

    def _click(self, e):
        target, _ = self._find(e.x, e.y)
        if callable(target):
            target()
        elif target and target != self.app.page:
            self.app.show_page(target)

    def _motion(self, e):
        target, hover = self._find(e.x, e.y)
        self.configure(cursor='hand2' if target else '')
        if hover != self.hot:
            self.hot = hover
            self.redraw()

    def _leave(self, _e):
        self.configure(cursor='')
        if self.hot is not None:
            self.hot = None
            self.redraw()

    def redraw(self):
        a, t = self.app, self.t
        self.delete('all')
        self.hits = []
        self.create_line(SIDEBAR_W - 1, 0, SIDEBAR_W - 1, WIN_H, fill=t['sidebar_line'])

        # brand block
        self.create_image(20, 22, anchor='nw', image=a.ph.round(40, 40, 11, t['accent']))
        self.create_text(40, 42, text='W', font=FD(21, 'bold'), fill='#ffffff')
        self.create_text(72, 23, text='Warrped', anchor='nw', font=FD(17.5, 'bold'), fill=t['text'])
        self.create_text(72, 46, text='прокси через WARP', anchor='nw', font=F(11), fill=t['text_mut'])
        self.create_image(178, 31, anchor='nw', image=a.ph.round(42, 22, 6, t['ver_bg'], t['ver_border']))
        self.create_text(199, 42, text='v1.0.0', font=FM(10), fill=t['ver_text'])
        self.create_line(20, 86, SIDEBAR_W - 20, 86, fill=t['sidebar_line'])
        self.create_text(24, 104, text='МЕНЮ', anchor='nw', font=F(10, 'bold'), fill=t['text_mut'])

        counts = {'apps': len(visible_rules(a.cfg, 'apps')), 'domains': len(visible_rules(a.cfg, 'domains'))}
        y = 126
        for key, label, icon in NAV_ITEMS:
            active = key == a.page
            h = 46
            if active:
                self.create_image(16, y, anchor='nw',
                                  image=a.ph.round(208, h, 11, t['sidebar_active'], t['sidebar_active_border']))
                self.create_image(16, y + 12, anchor='nw', image=a.ph.round(3, 22, 1, t['sidebar_active_bar']))
            elif self.hot == key:
                self.create_image(16, y, anchor='nw', image=a.ph.round(208, h, 11, t['sidebar_hover']))
            ic_col = t['accent_text'] if active else t['text_soft']
            ph = a.ph.icon(icon, 24, ic_col)
            if ph is not None:
                self.create_image(35, y + 13, anchor='nw', image=ph)
            self.create_text(70, y + 23, text=label, anchor='w',
                             font=F(13.5, 'bold' if active else 'normal'),
                             fill=t['text'] if active else t['text_soft'])
            if key in counts:
                self.create_image(184, y + 13, anchor='nw',
                                  image=a.ph.round(26, 20, 6, t['chip_bg'], t['chip_border']))
                self.create_text(197, y + 23, text=str(counts[key]), font=F(10.5, 'bold'), fill=t['chip_text'])
            self.hits.append((16, y, 224, y + h, key, key))
            y += 52

        # default route selector
        self.create_text(22, 398, text='ПУТЬ ПО УМОЛЧАНИЮ', anchor='nw', font=F(9.5, 'bold'), fill=t['text_mut'])
        self.create_text(22, 416, text='Весь трафик без отдельного правила', anchor='nw', font=F(10.5), fill=t['text_mut'])
        hot_mode = self.hot[4:] if isinstance(self.hot, str) and self.hot.startswith('seg_') else None
        rects = draw_segment(self, a, 16, 440, 208, 40,
                             core.default_mode(a.cfg.get('domains', [])), font=F(11.5), hover=hot_mode)
        for mode, (x0, y0, x1, y1) in zip(MODES, rects):
            self.hits.append((x0, y0, x1, y1, lambda m=mode: a.set_default_mode(m), f'seg_{mode}'))

        # "how it works" card
        self.create_image(16, 496, anchor='nw', image=a.ph.round(208, 136, 14, t['card'], t['card_border']))
        self.create_image(28, 510, anchor='nw', image=a.ph.round(26, 26, 8, t['icon_tile']))
        sp = a.ph.icon('sparkles', 18, t['accent_text'])
        if sp is not None:
            self.create_image(41, 523, image=sp)
        self.create_text(62, 514, text='Как это работает', anchor='nw', font=F(12.5, 'bold'), fill=t['text'])
        lines = ['Правила решают, какой трафик', 'идёт через WARP, а какой —', 'напрямую.']
        ly = 546
        for line in lines:
            self.create_text(28, ly, text=line, anchor='nw', font=F(10.5), fill=t['text_soft'])
            ly += 16
        self.create_image(29, 611, anchor='nw', image=a.ph.dot(6, t['success']))
        self.create_text(41, 605, text='через WARP', anchor='nw', font=F(10.5), fill=t['text_soft'])
        self.create_image(119, 611, anchor='nw', image=a.ph.dot(6, t['dot_off']))
        self.create_text(131, 605, text='напрямую', anchor='nw', font=F(10.5), fill=t['text_soft'])
        self.create_text(120, 657, text='v1.0.0 · Windows 11', font=F(10), fill=t['text_mut'])

        # connection status card
        state = a.state()
        warn = state in ('starting', 'stopping', 'external') or (state == 'on' and a.need_restart)
        ok = state in ('on', 'external') and not (state == 'on' and a.need_restart)
        if state == 'on' and a.need_restart:
            dot_c, title, sub, sub_c = t['warn'], 'Подключено', 'Нужен перезапуск правил', t['warn']
        elif state == 'on':
            dot_c, title, sub, sub_c = t['success'], 'Подключено', 'WARP-туннель активен', t['status_sub']
        elif state == 'starting':
            dot_c, title, sub, sub_c = t['warn'], 'Запуск…', 'Подготовка прокси', t['warn']
        elif state == 'stopping':
            dot_c, title, sub, sub_c = t['warn'], 'Остановка…', 'Завершение сессии', t['warn']
        elif state == 'external':
            dot_c, title, sub, sub_c = t['warn'], 'Внешняя сессия', 'Запущено вне GUI', t['warn']
        else:
            dot_c, title, sub, sub_c = t['dot_off'], 'Отключено', 'Туннель не запущен', t['text_mut']
        sx, sy, sw, sh = 16, 682, 208, 78
        self.create_image(sx, sy, anchor='nw',
                          image=a.ph.round(sw, sh, 14, t['status_card'], t['status_card_border']))
        self.create_image(sx + 12, sy + 14, anchor='nw', image=a.ph.dot(14, t['status_ring']))
        self.create_image(sx + 16, sy + 18, anchor='nw', image=a.ph.dot(6, dot_c))
        self.create_text(sx + 32, sy + 9, text=title, anchor='nw', font=F(12.5, 'bold'), fill=t['text'])
        if ok:
            chip_bg, chip_bd, chip_fg, chip_txt = t['success_soft'], t['success_border'], t['success_text'], 'WARP'
        elif warn:
            chip_bg, chip_bd, chip_fg, chip_txt = t['warn_soft'], t['warn_border'], t['warn_text'], 'WARP'
        else:
            chip_bg, chip_bd, chip_fg, chip_txt = t['chip_bg'], t['chip_border'], t['chip_text'], 'WARP'
        self.create_image(sx + 144, sy + 10, anchor='nw', image=a.ph.round(48, 20, 6, chip_bg, chip_bd))
        self.create_text(sx + 168, sy + 20, text=chip_txt, font=FM(9.5, 'bold'), fill=chip_fg)
        sb_port = a.cfg.get('listeners', {}).get('domains', 41000) if isinstance(a.cfg, dict) else 41000
        sb_pid = a.stats_pid if (state == 'on' and a.stats_ready and a.stats_pid) else None
        self.create_text(sx + 12, sy + 35, text=f'PID {sb_pid or "—"} · порт {sb_port}', anchor='nw',
                         font=FM(10), fill=t['status_pid'])
        self.create_text(sx + 12, sy + 54, text=sub, anchor='nw', font=F(10.5), fill=sub_c)
        ch = a.ph.icon(ICON_CHEVRON, 18, t['status_chevron'])
        if ch is not None:
            self.create_image(sx + 196, sy + 62, image=ch)
        self.hits.append((sx, sy, sx + sw, sy + sh, 'overview', None))


class RuleList(tk.Canvas):
    """Scrollable list of app/domain rules drawn on a child canvas."""

    def __init__(self, app, page, x, y, width, height, kind, row_h):
        super().__init__(page, width=width, height=height, bg=app.t['card'], highlightthickness=0, bd=0)
        self.app = app
        self.kind = kind
        self.row_h = row_h
        self.width = width
        self.height = height
        self.scroll = 0
        self.hot = -1
        self.zones = []
        self.bind('<Button-1>', self._click)
        self.bind('<Motion>', self._motion)
        self.bind('<Leave>', self._leave)
        self.bind('<MouseWheel>', self._wheel)
        self.redraw()

    def _entries(self):
        """(index in cfg[kind], rule) for every visible row."""
        out = []
        for idx, rule in enumerate(self.app.cfg.get(self.kind, [])):
            if self.kind == 'domains' and isinstance(rule, dict) and rule.get('name') == '*':
                continue
            out.append((idx, rule))
        return out

    def _rows(self):
        return [rule for _idx, rule in self._entries()]

    def _visible(self):
        return max(1, (self.height - 4) // self.row_h)

    def _max_scroll(self):
        return max(0, len(self._rows()) - self._visible())

    def refresh(self):
        self.scroll = max(0, min(self.scroll, self._max_scroll()))
        self.hot = -1
        self.redraw()

    def wheel(self, e):
        if self._max_scroll() <= 0:
            return
        step = -1 if e.delta < 0 else 1
        new = max(0, min(self._max_scroll(), self.scroll + step))
        if new != self.scroll:
            self.scroll = new
            self.hot = -1
            self.redraw()

    def _wheel(self, e):
        self.wheel(e)
        return 'break'

    def _click(self, e):
        for x0, y0, x1, y1, cb in reversed(self.zones):
            if x0 <= e.x < x1 and y0 <= e.y < y1:
                cb()
                return

    def _row_at(self, e):
        idx = (e.y - 2) // self.row_h
        if 0 <= idx < self._visible() and self.scroll + idx < len(self._rows()):
            return idx
        return -1

    def _motion(self, e):
        idx = self._row_at(e)
        if idx != self.hot:
            self.hot = idx
            self.redraw()
        over = any(x0 <= e.x < x1 and y0 <= e.y < y1 for x0, y0, x1, y1, _ in self.zones)
        self.configure(cursor='hand2' if over else '')

    def _leave(self, _e):
        self.configure(cursor='')
        if self.hot != -1:
            self.hot = -1
            self.redraw()

    def _zone(self, x, y, w, h, cb):
        self.zones.append((x, y, x + w, y + h, cb))

    def redraw(self):
        t = self.app.t
        self.delete('all')
        self.zones = []
        rows = self._rows()
        visible = self._visible()
        self.scroll = max(0, min(self.scroll, self._max_scroll()))
        if not rows:
            cx, cy = self.width // 2, self.height // 2 - 34
            key = 'apps' if self.kind == 'apps' else 'domains'
            icon = next(i for k, _l, i in NAV_ITEMS if k == key)
            self.create_image(cx, cy, image=self.app.ph.round(64, 64, 18, t['card_tile'], t['card_tile_border']))
            self.create_image(cx, cy, image=self.app.ph.icon(icon, 28, t['text_mut']))
            if self.kind == 'apps':
                title, hint = 'Пока нет правил', 'Выберите .exe выше и добавьте правило: через WARP или напрямую.'
            else:
                mode = core.default_mode(self.app.cfg.get('domains', []))
                title, hint = 'Нет отдельных правил', f'Весь трафик идёт по пути по умолчанию: {MODE_LABEL[mode]}'
            self.create_text(cx, cy + 56, text=title, font=F(15, 'bold'), fill=t['text'])
            self.create_text(cx, cy + 82, text=hint, font=F(11.5), fill=t['text_mut'])
            return
        entries = self._entries()
        rw = self.width - 10
        for i in range(visible):
            pos = self.scroll + i
            if pos >= len(entries):
                break
            idx, rule = entries[pos]
            ry = 2 + i * self.row_h
            rh = self.row_h - 4
            mid = ry + rh // 2
            if i == self.hot:
                self.create_image(0, ry, anchor='nw',
                                  image=self.app.ph.round(rw, rh, 12, t['card_2'], t['card_border']))
            if self.kind == 'apps':
                self._draw_app(ry, rh, mid, rw, idx, rule, i == self.hot)
            else:
                self._draw_domain(ry, rh, mid, rw, idx, rule, i == self.hot)
        ms = self._max_scroll()
        if ms > 0:
            track_x = self.width - 8
            track_y, track_h = 6, self.height - 12
            self.create_image(track_x, track_y, anchor='nw', image=self.app.ph.round(4, track_h, 2, t['border_soft']))
            thumb_h = max(28, int(track_h * visible / len(rows)))
            thumb_y = track_y + int((track_h - thumb_h) * self.scroll / ms)
            self.create_image(track_x, thumb_y, anchor='nw', image=self.app.ph.round(4, thumb_h, 2, t['text_mut']))

    def _mode_zone(self, pos, rects, mode):
        rx0, ry0, rx1, ry1 = rects[MODES.index(mode)]
        self._zone(rx0, ry0, rx1 - rx0, ry1 - ry0,
                   lambda: self.app.set_rule_mode(self.kind, pos, mode))

    def _draw_app(self, ry, rh, mid, rw, pos, rule, hot=False):
        t = self.app.t
        path = rule['path']
        name = Path(path).name
        stem = Path(path).stem or name
        self.create_image(10, mid - 20, anchor='nw',
                          image=self.app.ph.round(40, 40, 11, t['field'], t['border_soft']))
        self.create_text(30, mid, text=stem[:1].upper(), font=FD(16, 'bold'), fill=t['accent_text'])
        tf = F(13.5, 'bold')
        self.create_text(62, ry + 12, anchor='nw', text=ellipsize(name, tf, 370), font=tf, fill=t['text'])
        sf = F(10.5)
        self.create_text(62, ry + 34, anchor='nw', text=ellipsize(path, sf, 370), font=sf, fill=t['text_mut'])
        rects = draw_segment(self, self.app, 462, mid - 18, 188, 36, rule['mode'], F(11))
        self._mode_zone(pos, rects, 'via_warp')
        self._mode_zone(pos, rects, 'direct')
        running = self.app.state() == 'on'
        enabled = running
        lx, lw, lh = 662, 106, 36
        lfnt = F(11.5, 'bold') if enabled else F(11.5)
        if enabled:
            lcolor = t['accent_text']
            lbg = self.app.ph.round(lw, lh, 10, t['accent_soft'], t['accent_soft_hover'])
        else:
            lcolor = t['text_mut']
            lbg = self.app.ph.round(lw, lh, 10, t['field'], t['border_soft'])
        self.create_image(lx, mid - lh // 2, anchor='nw', image=lbg)
        label = 'Запустить'
        tw_px = text_width(label, lfnt)
        sx = lx + (lw - (14 + 6 + tw_px)) / 2.0
        iph = self.app.ph.icon(ICON_PLAY, 14, lcolor)
        if iph is not None:
            self.create_image(round(sx + 7), mid, image=iph)
        self.create_text(round(sx + 20), mid, text=label, anchor='w', font=lfnt, fill=lcolor)
        if enabled:
            self._zone(lx, mid - lh // 2, lw, lh, lambda: self.app.launch_app(path))
        dx = rw - 42
        self.create_image(dx, mid - 17, anchor='nw',
                          image=self.app.ph.round(34, 34, 10, t['field'], t['border_soft']))
        self.create_image(dx + 17, mid, image=self.app.ph.icon(
            ICON_DELETE, 16, t['danger'] if hot else t['text_mut']))
        self._zone(dx, mid - 17, 34, 34, lambda: self.app.delete_rule(self.kind, pos))

    def _draw_domain(self, ry, rh, mid, rw, pos, rule, hot=False):
        t = self.app.t
        name = rule['name']
        wildcard = name.startswith('*.')
        self.create_image(10, mid - 19, anchor='nw',
                          image=self.app.ph.round(38, 38, 11, t['field'], t['border_soft']))
        self.create_image(29, mid, image=self.app.ph.icon('globe', 16, t['accent_text']))
        tf = F(13.5, 'bold')
        self.create_text(62, ry + 10, anchor='nw', text=ellipsize(name, tf, 490), font=tf, fill=t['text'])
        sub = 'Все поддомены (без самого домена)' if wildcard else 'Только этот домен'
        self.create_text(62, ry + 31, anchor='nw', text=sub, font=F(10.5), fill=t['text_mut'])
        rects = draw_segment(self, self.app, 570, mid - 18, 198, 36, rule['mode'], F(11))
        self._mode_zone(pos, rects, 'via_warp')
        self._mode_zone(pos, rects, 'direct')
        dx = rw - 42
        self.create_image(dx, mid - 17, anchor='nw',
                          image=self.app.ph.round(34, 34, 10, t['field'], t['border_soft']))
        self.create_image(dx + 17, mid, image=self.app.ph.icon(
            ICON_DELETE, 16, t['danger'] if hot else t['text_mut']))
        self._zone(dx, mid - 17, 34, 34, lambda: self.app.delete_rule(self.kind, pos))


class OverviewPage(Page):
    def __init__(self, app):
        self.sig = None
        super().__init__(app)

    def signature(self):
        a = self.app
        st = a.state()
        stats = tuple(a.stats[k] for k in ('active', 'total', 'via_warp', 'direct', 'failed')) if (st == 'on' and a.stats_ready) else None
        ds = a.doctor_state
        ps = a.ping_state
        listeners = a.cfg.get('listeners', {}) if isinstance(a.cfg, dict) else {}
        return (st, a.stats_pid, stats, ds.get('status'), ds.get('summary'), ds.get('time'),
                ps.get('status'), ps.get('time'), id(ps.get('result')), ps.get('summary'),
                len(visible_rules(a.cfg, 'apps')), len(visible_rules(a.cfg, 'domains')),
                core.default_mode(a.cfg.get('domains', []) if isinstance(a.cfg, dict) else []),
                listeners.get('domains'), listeners.get('apps'), a.need_restart, a.system_proxy,
                a.sysproxy_active if st == 'on' else None)

    def refresh(self):
        try:
            if self.signature() != self.sig:
                self.build()
        except (OSError, ValueError, TypeError):
            pass

    def build(self):
        self.reset()
        a, t = self.app, self.t
        self.header('Обзор', 'Локальный прокси для WARP: выборочно приложения и домены')
        state = a.state()
        listeners = a.cfg.get('listeners', {}) if isinstance(a.cfg, dict) else {}
        port = listeners.get('domains', 41000)
        need_restart = state == 'on' and a.need_restart
        checking = a.doctor_state.get('status') == 'running'

        # ---- hero card ----------------------------------------------------
        hx, hy, hw, hh = PAD, 96, 500, 652
        self.card(hx, hy, hw, hh, radius=18, outline='hero_border')
        cx, cy = hx + hw // 2, 320
        pstate = 'on' if state == 'on' else ('busy' if state in ('starting', 'stopping') else 'off')
        p_d = 340
        p_on = a.ph.power(p_d, pstate, False, t, a.theme_name)
        p_hover = a.ph.power(p_d, pstate, True, t, a.theme_name)
        pitem = self.create_image(cx, cy, image=p_on)
        self.hoverables['power'] = [(pitem, 'image', p_on, p_hover)]
        self.hit(cx - 158, cy - 158, 316, 316, a.power_click, hover='power')

        # top chips
        if state == 'on':
            chip_txt, chip_bg, chip_bd, chip_fg, chip_dot = 'WARP активен', t['success_soft'], t['success_border'], t['success_text'], t['success']
        elif state in ('starting', 'stopping'):
            chip_txt, chip_bg, chip_bd, chip_fg, chip_dot = ('Запуск…' if state == 'starting' else 'Остановка…'), t['warn_soft'], t['warn_border'], t['warn_text'], t['warn']
        elif state == 'external':
            chip_txt, chip_bg, chip_bd, chip_fg, chip_dot = 'Внешний прокси', t['warn_soft'], t['warn_border'], t['warn_text'], t['warn']
        else:
            chip_txt, chip_bg, chip_bd, chip_fg, chip_dot = 'WARP выключен', t['chip_bg'], t['chip_border'], t['chip_text'], t['dot_off']
        self.create_image(48, 114, anchor='nw', image=a.ph.round(132, 30, 15, chip_bg, chip_bd))
        self.create_image(60, 125, anchor='nw', image=a.ph.dot(8, chip_dot))
        self.create_text(76, 129, text=chip_txt, anchor='w', font=F(11.5, 'bold'), fill=chip_fg)
        if state == 'on':
            lk = a.ph.icon('lock', 18, t['text_mut'])
            if lk is not None:
                self.create_image(358, 124, anchor='nw', image=lk)
            self.create_text(380, 133, text='ЗАЩИЩЁННЫЙ КАНАЛ', anchor='w', font=F(9.5, 'bold'), fill=t['text_mut'])

        # status texts
        if need_restart:
            title, sub, sub_c = 'Подключено', 'Правила изменены — перезапустите прокси, чтобы применить', t['warn_text']
        elif state == 'on':
            title, sub, sub_c = 'Подключено', 'Трафик выбранных правил идёт через WARP', t['text_soft']
        elif state == 'starting':
            title, sub, sub_c = 'Запуск…', 'Поднимаем локальные прокси-серверы', t['warn_text']
        elif state == 'stopping':
            title, sub, sub_c = 'Остановка…', 'Завершаем сессию прокси', t['warn_text']
        elif state == 'external':
            title, sub, sub_c = 'Внешняя сессия', 'Прокси запущен другим процессом', t['warn_text']
        else:
            title, sub, sub_c = 'Отключено', 'Нажмите на кнопку, чтобы включить прокси', t['text_soft']
        self.create_text(cx, 492, text=title, font=FD(28, 'bold'), fill=t['text'])
        sub_txt = ellipsize(sub, F(12.5), hw - 60)
        self.create_text(cx, 528, text=sub_txt, font=F(12.5), fill=sub_c)

        # info chips: socks + pid (PID only when the session is live)
        socks_w, pid_w, chip_gap, chip_h = 172, 78, 8, 28
        c1x = cx - (socks_w + chip_gap + pid_w) // 2
        c2x = c1x + socks_w + chip_gap
        cy_chip = 550
        self.create_image(c1x, cy_chip, anchor='nw', image=a.ph.round(socks_w, chip_h, 8, t['info_bg'], t['info_border']))
        self.create_image(c1x + 12, cy_chip + 11, anchor='nw',
                          image=a.ph.dot(6, t['success'] if state == 'on' else t['dot_off']))
        self.create_text(c1x + 27, cy_chip + 14, text='SOCKS5 127.0.0.1:40000', anchor='w', font=FM(10.5), fill=t['info_text'])
        live_pid = a.stats_pid if (state == 'on' and a.stats_ready and a.stats_pid) else None
        self.create_image(c2x, cy_chip, anchor='nw', image=a.ph.round(pid_w, chip_h, 8, t['info_bg'], t['info_border']))
        self.create_text(c2x + 13, cy_chip + 14, text=f'PID {live_pid}' if live_pid else 'PID —',
                         anchor='w', font=FM(10.5), fill=t['info_text'])

        # actions
        if checking:
            self.pill(98, 600, 156, 40, 'Проверка…', a.run_doctor, style='primary', enabled=False,
                      font=F(12.5, 'bold'), icon_size=18)
        else:
            self.pill(98, 600, 156, 40, 'Проверить WARP', a.run_doctor, style='primary', icon=ICON_CHECK,
                      font=F(12.5, 'bold'), icon_size=18)
        self.pill(262, 600, 148, 40, 'Перезапустить', a.restart_now,
                  style='primary' if need_restart else 'soft', icon=ICON_REFRESH,
                  font=F(12.5, 'bold' if need_restart else 'normal'), icon_size=18)
        self.pill(418, 600, 40, 40, '', lambda: a.show_page('journal'), style='soft', icon='console',
                  icon_size=18, name='hero_journal')

        # footer
        if state == 'on' and a.sysproxy_active:
            footer = f'Системный прокси активен: 127.0.0.1:{port} · UDP/QUIC не проксируются'
        elif state == 'on' and a.system_proxy:
            footer = 'Системный прокси не активен — подробности в журнале'
        elif a.system_proxy:
            footer = 'Системный прокси включится при подключении · правила — в Настройках'
        else:
            footer = 'Локальный прокси · системные маршруты не меняются'
        f_ic = a.ph.icon('lock', 16, t['text_mut'])
        f_font = F(11)
        footer = ellipsize(footer, f_font, 420)
        fw = text_width(footer, f_font)
        if f_ic is not None:
            self.create_image(round(cx - (fw + 22) / 2), 706, image=f_ic)
        self.create_text(round(cx - (fw + 22) / 2) + 22, 706, text=footer, anchor='w', font=f_font, fill=t['text_mut'])

        # ---- right column -------------------------------------------------
        rx, rw = 548, 352

        # WARP doctor card
        dy, dh = 96, 142
        self.card(rx, dy, rw, dh)
        self.create_image(rx + 18, dy + 14, anchor='nw', image=a.ph.round(28, 28, 8, t['icon_tile']))
        ic = a.ph.icon(ICON_CHECK, 18, t['accent_text'])
        if ic is not None:
            self.create_image(rx + 32, dy + 28, image=ic)
        self.create_text(rx + 54, dy + 20, anchor='nw', text='Проверка WARP', font=F(13.5, 'bold'), fill=t['text'])
        ds = a.doctor_state
        dstatus = ds.get('status', 'idle')
        if dstatus == 'ok':
            label, lcolor, dcolor = 'WARP работает', t['success_text'], t['success']
        elif dstatus == 'fail':
            label, lcolor, dcolor = 'Нет WARP', t['danger_text'], t['danger']
        elif dstatus == 'running':
            label, lcolor, dcolor = 'Проверка…', t['warn_text'], t['warn']
        else:
            label, lcolor, dcolor = 'Не проверено', t['text_mut'], t['dot_off']
        st_font = F(11.5, 'bold')
        self.create_text(rx + rw - 20, dy + 28, anchor='e', text=label, font=st_font, fill=lcolor)
        self.create_image(rx + rw - 20 - text_width(label, st_font) - 10, dy + 28, anchor='e',
                          image=a.ph.dot(6, dcolor))
        summary = ds.get('summary') or ''
        if dstatus == 'idle':
            summary = 'Запросите cdn-cgi/trace через WARP SOCKS5.'
            scolor = t['text_mut']
        elif dstatus == 'running':
            summary = 'Запрос cdn-cgi/trace через WARP…'
            scolor = t['text_soft']
        else:
            scolor = t['text_soft'] if dstatus == 'ok' else t['danger_text']
        s_font = F(12.5)
        self.create_text(rx + 18, dy + 52, anchor='nw', text=ellipsize(summary, s_font, rw - 36), font=s_font, fill=scolor)
        tstamp = ds.get('time')
        self.create_text(rx + 18, dy + 74, anchor='nw', font=F(11), fill=t['text_mut'],
                         text=f'Проверено в {tstamp}' if tstamp else 'Проверка ещё не выполнялась')
        self.pill(rx + 18, dy + 98, 112, 34, 'Проверка…' if checking else 'Проверить',
                  a.run_doctor, style='check', icon=None if checking else ICON_REFRESH,
                  enabled=not checking, font=F(12, 'bold'), r=10, icon_size=16)
        socks_txt = 'SOCKS5 127.0.0.1:40000'
        self.create_text(rx + rw - 20, dy + 115, anchor='e', text=socks_txt, font=FM(10.5), fill=t['info_text'])
        self.create_image(rx + rw - 20 - text_width(socks_txt, FM(10.5)) - 10, dy + 115, anchor='e',
                          image=a.ph.dot(6, t['success'] if dstatus == 'ok' else t['dot_off']))

        # gstatic ping card
        py, ph = 252, 214
        self.card(rx, py, rw, ph)
        self.create_image(rx + 18, py + 14, anchor='nw', image=a.ph.round(28, 28, 8, t['icon_tile']))
        ic = a.ph.icon('activity', 18, t['accent_text'])
        if ic is not None:
            self.create_image(rx + 32, py + 28, image=ic)
        self.create_text(rx + 54, py + 20, anchor='nw', text='Пинг gstatic', font=F(13.5, 'bold'), fill=t['text'])
        ps = a.ping_state
        pstatus = ps.get('status', 'idle')
        result = ps.get('result') if isinstance(ps.get('result'), dict) else None
        if pstatus == 'running':
            plabel, pcolor = 'Пинг…', t['warn_text']
        elif pstatus == 'ok':
            plabel, pcolor = 'Маршруты подтверждены', t['success_text']
        elif pstatus == 'fail':
            plabel, pcolor = ('Нет ответа' if result is None else 'Есть ошибки'), t['danger_text']
        else:
            plabel, pcolor = 'Не проверено', t['text_mut']
        self.create_text(rx + rw - 20, py + 28, anchor='e', text=ellipsize(plabel, F(11, 'bold'), 190),
                         font=F(11, 'bold'), fill=pcolor)

        row_x, row_w, row_h, row_gap = rx + 18, 316, 48, 8
        label_font, verdict_font, sub_font = F(12, 'bold'), F(9.5), FM(9)
        for i, (mode, arm_icon) in enumerate((('via_warp', 'lightning-bolt'), ('direct', 'right'))):
            ry = py + 48 + i * (row_h + row_gap)
            self.create_image(row_x, ry, anchor='nw', image=a.ph.round(row_w, row_h, 10, t['field'], t['border_soft']))
            raw_arm = (result or {}).get(mode)
            arm = raw_arm if isinstance(raw_arm, dict) else None
            ok = bool(arm.get('ok')) if arm is not None else False
            arm_tile = t['icon_tile'] if mode == 'via_warp' else t['badge_cyan_tile']
            arm_ic_col = t['accent_text'] if mode == 'via_warp' else t['dot_2']
            good_col = t['success'] if mode == 'via_warp' else t['dot_2']
            good_txt = t['success_text'] if mode == 'via_warp' else t['dot_2']
            if arm is None:
                if pstatus == 'running':
                    verdict, vcolor, icon_color = 'замеряем…', t['text_mut'], t['text_mut']
                    val, valcolor, vfnt, sub = '…', t['text_mut'], FD(15.5, 'bold'), 'ожидание ответа'
                else:
                    verdict, vcolor, icon_color = 'ещё не проверялось', t['text_mut'], t['text_mut']
                    val, valcolor, vfnt, sub = '—', t['text_mut'], FD(15.5, 'bold'), 'warp=— · HTTP —'
            else:
                vcolor = icon_color = good_txt if ok else t['danger_text']
                verdict = core.ping_verdict(arm)
                avg = arm.get('avg')
                if avg is not None:
                    val, valcolor, vfnt = f'{avg:.1f} мс', t['text'] if ok else t['danger_text'], FD(15.5, 'bold')
                else:
                    val, valcolor, vfnt = 'нет ответа', t['danger_text'], F(11, 'bold')
                route = arm.get('route') if isinstance(arm.get('route'), dict) else {}
                http_code = arm.get('http')
                sub = f"warp={route.get('warp') or '?'} · HTTP {http_code if http_code is not None else '—'}"
            self.create_image(row_x + 10, ry + 11, anchor='nw', image=a.ph.round(26, 26, 7, arm_tile))
            iph = a.ph.icon(arm_icon, 16, arm_ic_col if icon_color not in (t['text_mut'],) else icon_color)
            if iph is not None:
                self.create_image(row_x + 23, ry + 24, image=iph)
            self.create_text(row_x + 44, ry + 7, anchor='nw', text=core.PING_LABEL[mode], font=label_font, fill=t['text'])
            self.create_text(row_x + 44, ry + 25, anchor='nw', text=ellipsize(verdict, verdict_font, 120),
                             font=verdict_font, fill=vcolor)
            if ok:
                pts = [(0, 9), (5, 6), (10, 8), (15, 4), (20, 6), (26, 2), (32, 5), (39, 3)]
                if mode == 'direct':
                    pts = [(0, 4), (5, 7), (10, 5), (15, 9), (20, 6), (26, 8), (32, 5), (39, 9)]
                sx0, sy0 = row_x + 168, ry + 14
                coords = []
                for px, py_ in pts:
                    coords.extend((sx0 + px, sy0 + py_))
                self.create_line(*coords, fill=good_col, width=2)
                lastx, lasty = sx0 + pts[-1][0], sy0 + pts[-1][1]
                self.create_image(lastx, lasty, image=a.ph.dot(4, good_col))
            self.create_text(row_x + row_w - 12, ry + 7, anchor='ne', text=val, font=vfnt, fill=valcolor)
            self.create_text(row_x + row_w - 12, ry + 27, anchor='ne', text=sub, font=sub_font, fill=t['text_mut'])
        self.pill(rx + 18, py + 166, 118, 34, 'Пинг…' if pstatus == 'running' else 'Пинговать',
                  a.run_ping, style='soft', enabled=pstatus != 'running',
                  icon=None if pstatus == 'running' else 'lightning-bolt', font=F(12, 'bold'), r=10, icon_size=16)
        if pstatus == 'running':
            pfoot = 'выполняется…'
        elif result and result.get('time'):
            pfoot = f"в {result['time']} · {result.get('samples', 3)}× · generate_204"
        else:
            pfoot = 'generate_204 · 3 замера'
        self.create_text(rx + rw - 20, py + 183, anchor='e', text=pfoot, font=F(10.5), fill=t['text_mut'])

        # Stats card
        sy, sh = 480, 164
        self.card(rx, sy, rw, sh)
        self.create_image(rx + 18, sy + 14, anchor='nw', image=a.ph.round(28, 28, 8, t['icon_tile']))
        ic = a.ph.icon('graph', 18, t['accent_text'])
        if ic is not None:
            self.create_image(rx + 32, sy + 28, image=ic)
        self.create_text(rx + 54, sy + 20, anchor='nw', text='Статистика', font=F(13.5, 'bold'), fill=t['text'])
        live = (state == 'on' and a.stats_ready)
        live_txt = 'в реальном времени' if live else 'нет данных'
        lf = F(10.5)
        self.create_text(rx + rw - 18, sy + 31, anchor='e', text=live_txt, font=lf, fill=t['text_mut'])
        self.create_image(rx + rw - 18 - text_width(live_txt, lf) - 10, sy + 31, anchor='e',
                          image=a.ph.dot(6, t['success'] if live else t['dot_off']))
        tw, th = 154, 48
        tiles = [('via_warp', 'Через WARP', 0, 0, 'lightning-bolt'), ('direct', 'Напрямую', 1, 0, 'right'),
                 ('failed', 'Ошибки', 0, 1, 'info'), ('total', 'Всего запросов', 1, 1, 'layers')]
        for key, lab, col, row, tile_icon in tiles:
            tx = rx + 18 + col * (tw + 8)
            ty = sy + 46 + row * (th + 6)
            self.create_image(tx, ty, anchor='nw', image=a.ph.round(tw, th, 10, t['field'], t['border_soft']))
            val = str(a.stats.get(key, 0)) if live else '—'
            vcolor = t['text'] if live else t['text_mut']
            if live and key == 'failed' and a.stats.get('failed', 0) > 0:
                vcolor = t['danger']
            self.create_text(tx + 12, ty + 5, anchor='nw', text=val, font=FD(18, 'bold'), fill=vcolor)
            self.create_text(tx + 12, ty + 27, anchor='nw', text=lab, font=F(10), fill=t['text_mut'])
            icon_color = t['text_mut']
            if live and key == 'via_warp':
                icon_color = t['accent_text']
            elif live and key == 'direct':
                icon_color = t['dot_2']
            elif live and key == 'failed' and a.stats.get('failed', 0) > 0:
                icon_color = t['danger']
            iph = a.ph.icon(tile_icon, 20, icon_color)
            if iph is not None:
                self.create_image(tx + 136, ty + 24, image=iph)

        # Rules summary card
        ry2, rh2 = 658, 90
        self.card(rx, ry2, rw, rh2)
        self.create_image(rx + 18, ry2 + 14, anchor='nw', image=a.ph.round(24, 24, 7, t['icon_tile']))
        ic = a.ph.icon('settings', 16, t['accent_text'])
        if ic is not None:
            self.create_image(rx + 30, ry2 + 26, image=ic)
        self.create_text(rx + 50, ry2 + 17, anchor='nw', text='Правила', font=F(13, 'bold'), fill=t['text'])
        self.hit(rx + 18, ry2 + 14, 92, 24, lambda: a.show_page('settings'))
        n_apps = len(visible_rules(a.cfg, 'apps'))
        n_dom = len(visible_rules(a.cfg, 'domains'))
        self.create_image(664, ry2 + 12, anchor='nw',
                          image=a.ph.round(116, 26, 8, t['badge_apps_bg'], t['badge_apps_border']))
        self.create_text(722, ry2 + 25, text=f'Приложения · {n_apps}', font=F(10.5, 'bold'), fill=t['badge_apps_text'])
        self.create_image(788, ry2 + 12, anchor='nw',
                          image=a.ph.round(94, 26, 8, t['badge_dom_bg'], t['badge_dom_border']))
        self.create_text(835, ry2 + 25, text=f'Домены · {n_dom}', font=F(10.5, 'bold'), fill=t['badge_dom_text'])
        self.hit(664, ry2 + 12, 116, 26, lambda: a.show_page('apps'))
        self.hit(788, ry2 + 12, 94, 26, lambda: a.show_page('domains'))
        ports = f'{listeners.get("domains", "?")} / {listeners.get("apps", "?")}'
        self.create_text(566, ry2 + 61, anchor='w', text='Порты', font=F(10.5), fill=t['text_mut'])
        self.create_text(604, ry2 + 61, anchor='w', text=ports, font=FM(10.5), fill=t['neutral_text'])
        copy_ph = a.ph.icon('copy', 16, t['text_mut'])
        if copy_ph is not None:
            self.create_image(712, ry2 + 61, image=copy_ph)

        def copy_ports():
            try:
                a.clipboard_clear()
                a.clipboard_append(ports)
                a.toast(f'Порты скопированы: {ports}', 'info', 1800)
            except tk.TclError:
                pass

        self.hit(696, ry2 + 45, 32, 32, copy_ports)
        self.create_text(760, ry2 + 61, anchor='w', text='хранятся в', font=F(10), fill=t['text_mut'])
        self.create_text(834, ry2 + 61, anchor='w', text='config.yaml', font=FM(9.5), fill=t['text_mut'])
        self.sig = self.signature()

class RulesPage(Page):
    kind = ''            # overridden as 'apps' / 'domains'
    title_text = ''
    subtitle_text = ''
    list_title = ''
    row_h = 64
    placeholder = ''
    field_w = 396
    browse_enabled = False
    seg_x = 550
    add_x = 772
    add_w = 104

    def __init__(self, app):
        self.list = None
        self.count_item = None
        self.entry = None
        self.field_rect = None
        super().__init__(app)

    def build_extra(self, y):
        """Optional card above the add-rule form; returns its height including the gap."""
        return 0

    def build(self):
        self.reset()
        self.list = None
        a, t = self.app, self.t
        self.header(self.title_text, self.subtitle_text)

        # ---- optional page-specific card (default route on the domains page) --
        top = 104 + self.build_extra(104)

        # ---- add-rule card ------------------------------------------------
        self.card(PAD, top, CW - 2 * PAD, 116)
        ix, fx, fy, fh = PAD + 24, 52, top + 48, 40
        mid = fy + fh // 2
        var = a.vars[self.kind]
        self.create_text(ix, top + 13, anchor='nw', text='Новое правило', font=F(11), fill=t['text_mut'])
        self.pill(CW - PAD - 24 - 104, top + 10, 104, 28, 'Вставить', lambda: self.paste(replace=True),
                  style='ghost', icon='copy', font=F(11.5), r=14, icon_size=14)
        self.create_image(fx, fy, anchor='nw', image=a.ph.round(self.field_w, fh, 11, t['field'], t['border_soft']))
        entry = tk.Entry(self, textvariable=var, font=F(12.5), bg=t['field'], fg=t['text'],
                         insertbackground=t['accent'], relief='flat', bd=0, highlightthickness=0,
                         selectbackground=t['accent'], selectforeground=t['on_accent'])
        self.create_window(fx + 15, mid, anchor='w', window=entry, width=self.field_w - 30, height=24)
        self.windows.append(entry)
        self.hit(fx, fy, self.field_w, fh, entry.focus_set)
        # Placeholder: a Label placed above the Entry (canvas text would be hidden behind it).
        hint = tk.Label(self, text=self.placeholder, font=F(12.5), bg=t['field'], fg=t['input_hint'],
                        anchor='w', bd=0, padx=0, pady=0, cursor='xterm')
        hx, hy, hw, hh = fx + 16, mid - 11, self.field_w - 32, 22

        def show_hint():
            try:
                focused = self.focus_get() is entry
            except (KeyError, tk.TclError):
                focused = False
            if not var.get() and not focused:
                hint.place(x=hx, y=hy, width=hw, height=hh)
                hint.lift()
            else:
                hint.place_forget()

        def hide_hint(_e=None):
            hint.place_forget()

        def sync_hint(*_args):
            try:
                show_hint()
            except tk.TclError:
                pass

        hint.bind('<Button-1>', lambda _e: entry.focus_set())
        hint.bind('<Button-3>', lambda e: self.entry_menu(entry, e))
        entry.bind('<FocusIn>', hide_hint)
        entry.bind('<FocusOut>', lambda _e: show_hint())
        self.windows.append(hint)
        show_hint()
        self.traces.append((var, var.trace_add('write', sync_hint)))
        entry.bind('<Return>', lambda _e: self.add())
        # Clipboard: Ctrl+V / Shift+Insert, right-click menu and the «Вставить» button.
        self.entry = entry
        self.field_rect = (fx, fy, self.field_w, fh)
        entry.bind('<Control-v>', lambda _e: self.paste(entry=entry))
        entry.bind('<Control-V>', lambda _e: self.paste(entry=entry))
        entry.bind('<Shift-Insert>', lambda _e: self.paste(entry=entry))
        entry.bind('<Control-a>', lambda _e: self.select_all(entry))
        entry.bind('<Control-A>', lambda _e: self.select_all(entry))
        # Non-Latin layouts (RU etc.): Tk reports Ctrl+<letter> with keysym '??', so
        # the bindings above never match. Fall back to layout-independent VK codes.
        entry.bind('<KeyPress>', self._entry_key_fallback)
        entry.bind('<Button-3>', lambda e: self.entry_menu(entry, e))
        self.bind('<Button-3>', self._canvas_menu)
        if self.browse_enabled:
            self.pill(456, fy, 86, fh, 'Обзор…', self.browse, style='soft', font=F(11.5), r=11)
        self.segment(self.seg_x, fy, 214, fh, a.add_mode[self.kind], self.set_add_mode, font=F(11.5))
        self.pill(self.add_x, fy, self.add_w, fh, 'Добавить', self.add, style='primary', font=F(12.5, 'bold'), r=11)

        # ---- list card ----------------------------------------------------
        ly = top + 132
        lh = BOTTOM - ly
        self.card(PAD, ly, CW - 2 * PAD, lh)
        self.create_text(ix, ly + 16, anchor='nw', text=self.list_title, font=F(14, 'bold'), fill=t['text'])
        n = len(visible_rules(a.cfg, self.kind))
        self.count_item = self.create_text(CW - PAD - 24, ly + 20, anchor='ne', font=F(11.5), fill=t['text_mut'],
                                           text=f'{n} {plural(n, "правило", "правила", "правил")}')
        list_x, list_y = PAD + 20, ly + 52
        list_w, list_h = CW - 2 * PAD - 40, lh - 52 - 12
        self.list = RuleList(a, self, list_x, list_y, list_w, list_h, self.kind, self.row_h)
        self.create_window(list_x, list_y, anchor='nw', window=self.list, width=list_w, height=list_h)
        self.windows.append(self.list)
        self.bind('<MouseWheel>', self._wheel)

    def _wheel(self, e):
        if self.list is not None:
            self.list.wheel(e)

    def refresh(self):
        if self.list is None:
            return
        try:
            self.list.refresh()
            n = len(visible_rules(self.app.cfg, self.kind))
            self.itemconfigure(self.count_item,
                               text=f'{n} {plural(n, "правило", "правила", "правил")}')
        except tk.TclError:
            pass

    def refresh_state(self):
        self.refresh()

    # Windows virtual-key codes (layout-independent): A, C, V, X.
    _CTRL_VK = {65: 'select_all', 67: 'copy', 86: 'paste', 88: 'cut'}

    def _entry_key_fallback(self, event):
        """Ctrl+A/C/V/X for layouts where Tk gives the letter no Latin keysym."""
        state = int(getattr(event, 'state', 0) or 0)
        if not (state & 0x4) or (state & 0x1):
            return None
        action = self._CTRL_VK.get(int(getattr(event, 'keycode', 0) or 0))
        if action is None:
            return None
        entry = getattr(event, 'widget', None) or self.entry
        if action == 'paste':
            return self.paste(entry=entry)
        if action == 'select_all':
            return self.select_all(entry)
        if action == 'copy':
            return self.copy_selection(entry)
        if action == 'cut':
            return self.cut_selection(entry)
        return None

    # ---- clipboard / text editing -----------------------------------------
    def _clean_paste(self, text):
        if self.kind == 'domains':
            return core.domain_from_text(text)
        raw = (text or '').strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in '"\'':
            raw = raw[1:-1].strip()
        return raw

    def paste(self, text=None, entry=None, replace=False):
        """Paste clipboard text into the rule field (Ctrl+V, right-click, «Вставить»)."""
        entry = entry or self.entry
        if entry is None:
            return 'break'
        if text is None:
            try:
                text = self.app.clipboard_get()
            except tk.TclError:
                text = ''
        value = self._clean_paste(text)
        if not value:
            if str(text or '').strip():
                msg = ('Не удалось распознать домен в буфере обмена' if self.kind == 'domains'
                       else 'В буфере обмена нет текста для вставки')
            else:
                msg = 'Буфер обмена пуст'
            self.app.toast(msg, 'warn', 2800)
            return 'break'
        try:
            if replace:
                entry.delete(0, 'end')
                entry.insert(0, value)
            else:
                try:
                    if entry.selection_present():
                        entry.delete('sel.first', 'sel.last')
                except tk.TclError:
                    pass
                entry.insert('insert', value)
            entry.icursor('end')
            entry.selection_clear()
        except tk.TclError:
            return 'break'
        entry.focus_set()
        return 'break'

    def select_all(self, entry=None):
        entry = entry or self.entry
        if entry is None:
            return 'break'
        try:
            entry.focus_set()
            entry.selection_range(0, 'end')
            entry.icursor('end')
        except tk.TclError:
            pass
        return 'break'

    def clear_field(self, entry=None):
        entry = entry or self.entry
        if entry is None:
            return
        try:
            entry.delete(0, 'end')
            entry.focus_set()
        except tk.TclError:
            pass

    @staticmethod
    def _selected_text(entry):
        try:
            if not entry.selection_present():
                return None
            return entry.get()[entry.index('sel.first'):entry.index('sel.last')]
        except tk.TclError:
            return None

    def copy_selection(self, entry=None):
        entry = entry or self.entry
        if entry is None:
            return 'break'
        text = self._selected_text(entry)
        if text:
            try:
                self.app.clipboard_clear()
                self.app.clipboard_append(text)
            except tk.TclError:
                pass
        return 'break'

    def cut_selection(self, entry=None):
        entry = entry or self.entry
        if entry is None:
            return 'break'
        text = self._selected_text(entry)
        if text:
            try:
                self.app.clipboard_clear()
                self.app.clipboard_append(text)
            except tk.TclError:
                pass
            try:
                entry.delete('sel.first', 'sel.last')
                entry.focus_set()
            except tk.TclError:
                pass
        return 'break'

    def entry_menu(self, entry, event):
        """Context menu for the rule field: paste, cut/copy selection, select all, clear."""
        t = self.t
        try:
            entry.focus_set()
        except tk.TclError:
            pass
        has_sel = bool(self._selected_text(entry))
        menu = tk.Menu(self, tearoff=0, bg=t['card'], fg=t['text'],
                       activebackground=t['accent'], activeforeground=t['on_accent'],
                       disabledforeground=t['text_mut'], bd=0)
        menu.add_command(label='Вставить', command=lambda: self.paste(entry=entry))
        menu.add_command(label='Вырезать', command=lambda: self.cut_selection(entry),
                         state='normal' if has_sel else 'disabled')
        menu.add_command(label='Копировать', command=lambda: self.copy_selection(entry),
                         state='normal' if has_sel else 'disabled')
        menu.add_separator()
        menu.add_command(label='Выделить всё', command=lambda: self.select_all(entry))
        menu.add_command(label='Очистить', command=lambda: self.clear_field(entry))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                menu.grab_release()
            except tk.TclError:
                pass
            self.after_idle(menu.destroy)
        return 'break'

    def _canvas_menu(self, event):
        rect = self.field_rect
        if not rect or self.entry is None:
            return None
        if rect[0] <= event.x < rect[0] + rect[2] and rect[1] <= event.y < rect[1] + rect[3]:
            return self.entry_menu(self.entry, event)
        return None

    # ---- actions ----------------------------------------------------------
    def set_add_mode(self, mode):
        self.app.add_mode[self.kind] = mode
        self.build()

    def browse(self):
        path = filedialog.askopenfilename(parent=self.app, title='Выберите приложение',
                                          filetypes=[('Приложения', '*.exe'), ('Все файлы', '*.*')])
        if path:
            self.app.vars[self.kind].set(path)

    def add(self):
        self.app.add_rule(self.kind)


class AppsPage(RulesPage):
    kind = 'apps'
    title_text = 'Приложения'
    subtitle_text = 'Правила по .exe (и дочерним WebView2-процессам); без правила — по доменам'
    list_title = 'Правила приложений'
    row_h = 66
    placeholder = 'C:\\Program Files\\App\\app.exe'
    field_w = 396
    browse_enabled = True
    seg_x = 550
    add_x = 772
    add_w = 104


class DomainsPage(RulesPage):
    kind = 'domains'
    title_text = 'Домены'
    subtitle_text = 'Точный домен важнее шаблона; *.example.com без самого домена; правила ниже — исключения'
    list_title = 'Исключения из пути по умолчанию'
    row_h = 58
    placeholder = 'example.com или *.example.com'
    field_w = 470
    browse_enabled = False
    seg_x = 530
    add_x = 752
    add_w = 124

    def __init__(self, app):
        self._default_mode = None
        super().__init__(app)

    def build_extra(self, y):
        a, t = self.app, self.t
        h = 84
        mode = core.default_mode(a.cfg.get('domains', []))
        self._default_mode = mode
        self.card(PAD, y, CW - 2 * PAD, h)
        self.create_text(52, y + 14, anchor='nw', text='Путь трафика по умолчанию',
                         font=F(14, 'bold'), fill=t['text'])
        desc = ('Весь трафик без отдельного правила идёт через WARP.'
                if mode == 'via_warp' else
                'Весь трафик без отдельного правила идёт напрямую, мимо WARP.')
        self.create_text(52, y + 39, anchor='nw', text=desc, font=F(12), fill=t['text_soft'])
        self.create_text(52, y + 59, anchor='nw',
                         text='Для доменов и приложений без правила · хранится как * в config.yaml.',
                         font=F(10.5), fill=t['text_mut'])
        self.segment(CW - PAD - 24 - 242, y + 22, 242, 40, mode, self.app.set_default_mode, font=F(11.5))
        return h + 12

    def refresh(self):
        mode = core.default_mode(self.app.cfg.get('domains', []))
        if mode != self._default_mode:
            try:
                self.build()
            except tk.TclError:
                pass
            return
        super().refresh()


def page_choice(canvas, app, x, y, w, h, options, current, on_select, font=None, icons=None, pad=4):
    """Flat segmented control for pages: options = [(value, label), ...]."""
    t = app.t
    canvas.create_image(x, y, anchor='nw',
                        image=app.ph.round(w, h, min(11, h // 2), t['seg_track'], t['seg_track_border']))
    iw = (w - pad * 2) / len(options)
    fnt = font or F(11.5)
    bold_fnt = (fnt[0], fnt[1], 'bold')
    th = h - pad * 2

    def label_parts(cx, cy, label, icon_name, color, icon_color, active):
        f = bold_fnt if active else fnt
        photo = app.ph.icon(icon_name, 14, icon_color) if icon_name else None
        extra = []
        if photo is not None:
            tw_px = text_width(label, f)
            sx = cx - (14 + 6 + tw_px) / 2.0
            ic = canvas.create_image(round(sx + 7), cy, image=photo)
            tx = canvas.create_text(round(sx + 20), cy, anchor='w', text=label, font=f, fill=color)
            if not active:
                photo_h = app.ph.icon(icon_name, 14, t['seg_text_hover']) or photo
                extra.append((ic, 'image', photo, photo_h))
        else:
            tx = canvas.create_text(cx, cy, text=label, font=f, fill=color)
        return tx, extra

    for i, (val, label) in enumerate(options):
        sx0 = int(round(x + pad + i * iw))
        sx1 = int(round(x + pad + (i + 1) * iw))
        sw = sx1 - sx0
        cx, cy = (sx0 + sx1) // 2, y + h // 2
        icon_name = (icons or {}).get(val)
        if val == current:
            canvas.create_image(sx0, y + pad, anchor='nw',
                                image=app.ph.round(sw, th, 8, t['seg_thumb'], t['seg_thumb_border'], 1))
            label_parts(cx, cy, label, icon_name, t['seg_text_active'], t['seg_text_active'], True)
        else:
            name = f'choice{len(canvas.hits)}_{i}'
            txt, extra = label_parts(cx, cy, label, icon_name,
                                     t['seg_text_inactive'], t['seg_text_inactive'], False)
            canvas.hoverables[name] = [(txt, 'fill', t['seg_text_inactive'], t['seg_text_hover'])] + extra
            canvas.hit(sx0, y, sw, h, (lambda v=val: on_select(v)), hover=name)



class JournalPage(Page):
    MAX_LINES = 400

    def __init__(self, app):
        self.text = None
        self.sbar = None
        self.footer_item = None
        self.file_sig = None
        self.last_check = 0.0
        self._sb_h = 0
        self._sb_first = 0.0
        self._sb_last = 1.0
        self._sb_hot = False
        self._sb_drag = None
        super().__init__(app)

    def build(self):
        self.reset()
        a, t = self.app, self.t
        log_path = core.STATE / 'warrped.log'
        self.header('Журнал', ellipsize(f'События прокси: {log_path}', F(12.5), 352))
        self.pill(584, 24, 162, 36, 'Открыть папку', a.open_folder, style='soft',
                  icon=ICON_FOLDER, font=F(12), icon_size=16)
        self.pill(454, 24, 122, 36, 'Обновить', lambda: self.refresh(manual=True),
                  style='soft', icon=ICON_REFRESH, font=F(12, 'bold'), icon_size=16)
        ly = 104
        lh = BOTTOM - ly
        self.card(PAD, ly, CW - 2 * PAD, lh)
        self.text = tk.Text(self, wrap='none', bg=t['card'], fg=t['text_soft'], font=FM(12),
                            bd=0, highlightthickness=0, insertbackground=t['accent'],
                            selectbackground=t['accent_soft'], selectforeground=t['text'],
                            padx=0, pady=0, spacing1=2, spacing3=2, cursor='arrow')
        self.text.tag_configure('warn', foreground=t['warn'])
        self.text.tag_configure('err', foreground=t['danger'])
        self.text.tag_configure('conn', foreground=t['text'])
        self.text.tag_configure('dim', foreground=t['text_mut'])
        self.text.configure(state='disabled')
        tx, ty, tw, th = 52, 124, 796, lh - 28 - 46
        self._sb_h = th
        self.sbar = tk.Canvas(self, width=10, height=th, bg=t['card'], highlightthickness=0, bd=0)
        self.sbar.bind('<Button-1>', self._sb_press)
        self.sbar.bind('<B1-Motion>', self._sb_drag_move)
        self.sbar.bind('<ButtonRelease-1>', self._sb_release)
        self.sbar.bind('<Enter>', lambda _e: self._sb_set_hot(True))
        self.sbar.bind('<Leave>', lambda _e: self._sb_set_hot(False))
        self.sbar.bind('<MouseWheel>', self._sb_wheel)
        self.text.configure(yscrollcommand=self._on_text_scroll)
        self.create_window(tx, ty, anchor='nw', window=self.text, width=tw, height=th)
        self.create_window(862, ty, anchor='nw', window=self.sbar, width=10, height=th)
        self.windows += [self.text, self.sbar]
        self.footer_item = self.create_text(tx, ly + lh - 24, anchor='w', font=F(11), fill=t['text_mut'],
                                            text='Обновлено — · строк: 0')
        self.text.bind('<Button-1>', lambda _e: self.text.focus_set())
        self.file_sig = None
        self.refresh(manual=True)

    # ---- custom slim scrollbar (native Windows scrollbar ignores colors) --
    def _on_text_scroll(self, first, last):
        try:
            self._sb_first, self._sb_last = float(first), float(last)
        except (TypeError, ValueError):
            self._sb_first, self._sb_last = 0.0, 1.0
        self._draw_sbar()

    def _sb_metrics(self):
        h = self._sb_h
        span = self._sb_last - self._sb_first
        if span >= 0.999 or h <= 0:
            return None
        thumb = max(36, min(h, int(round(h * span))))
        top = int(round((h - thumb) * (self._sb_first / (1.0 - span))))
        top = max(0, min(h - thumb, top))
        return thumb, top

    def _draw_sbar(self):
        if self.sbar is None:
            return
        t = self.t
        try:
            self.sbar.delete('all')
            m = self._sb_metrics()
            if m is None:
                return
            thumb, top = m
            color = t['scroll_hover'] if (self._sb_hot or self._sb_drag is not None) else t['scroll']
            self.sbar.create_image(2, top, anchor='nw', image=self.app.ph.round(6, thumb, 3, color))
        except tk.TclError:
            pass

    def _sb_set_hot(self, hot):
        if hot != self._sb_hot:
            self._sb_hot = hot
            self._draw_sbar()

    def _sb_press(self, e):
        m = self._sb_metrics()
        if m is None or self.text is None:
            return
        thumb, top = m
        self._sb_drag = (e.y - top) if top <= e.y < top + thumb else thumb // 2
        self._sb_drag_move(e)

    def _sb_drag_move(self, e):
        if self._sb_drag is None or self.text is None:
            return
        m = self._sb_metrics()
        if m is None:
            return
        thumb, _top = m
        usable = max(1, self._sb_h - thumb)
        frac = max(0.0, min(1.0, (e.y - self._sb_drag) / usable))
        span = max(0.0, min(1.0, self._sb_last - self._sb_first))
        try:
            self.text.yview_moveto(frac * (1.0 - span))
        except tk.TclError:
            pass
        self._draw_sbar()

    def _sb_release(self, _e):
        if self._sb_drag is not None:
            self._sb_drag = None
            self._draw_sbar()

    def _sb_wheel(self, e):
        if self.text is not None:
            try:
                self.text.event_generate('<MouseWheel>', delta=e.delta)
            except tk.TclError:
                pass
            return 'break'

    def _read_log(self):
        path = core.STATE / 'warrped.log'
        try:
            with path.open('rb') as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 160000))
                raw = f.read()
        except OSError:
            return []
        text = raw.decode('utf-8', 'replace')
        lines = text.splitlines()
        if size > 160000 and lines:
            lines = lines[1:]
        return lines[-self.MAX_LINES:]

    def refresh(self, manual=False):
        if self.text is None:
            return
        path = core.STATE / 'warrped.log'
        try:
            st = path.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if not manual and sig == self.file_sig:
            return
        self.file_sig = sig
        try:
            at_bottom = self.text.yview()[1] > 0.995
        except tk.TclError:
            at_bottom = True
        lines = self._read_log()
        t = self.t
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        if not lines:
            self.text.insert('end', 'Журнал пуст. Запустите прокси или проверку WARP — события появятся здесь.\n', 'dim')
        else:
            for line in lines:
                if ' ERROR ' in line or line.startswith('ERROR'):
                    tag = 'err'
                elif ' WARNING ' in line or line.startswith('WARNING'):
                    tag = 'warn'
                elif ' INFO CONNECT ' in line or ' INFO HTTP ' in line:
                    tag = 'conn'
                else:
                    tag = ''
                self.text.insert('end', line + '\n', tag)
        self.text.configure(state='disabled')
        if at_bottom or manual:
            self.text.see('end')
        try:
            self.itemconfigure(self.footer_item,
                               text=f'Обновлено в {time.strftime("%H:%M:%S")} · строк: {len(lines)} · показаны последние {self.MAX_LINES}')
        except tk.TclError:
            pass

    def tick(self):
        now = time.monotonic()
        if now - self.last_check < 2.0:
            return
        self.last_check = now
        try:
            if self.text is not None and self.text.yview()[1] > 0.995:
                self.refresh()
        except tk.TclError:
            pass


class SettingsPage(Page):
    def __init__(self, app):
        self.sig = None
        super().__init__(app)

    def _toggle_row(self, y, title, hint, value, handler, hover):
        a, t = self.app, self.t
        self.create_text(52, y, anchor='nw', text=title, font=F(12.5), fill=t['text'])
        self.create_text(52, y + 22, anchor='nw', text=hint, font=F(10.5), fill=t['text_mut'])
        sw_x, sw_y = 830, y - 6
        sw_on = a.ph.switch(46, 26, value, False, t, a.theme_name)
        sw_hover = a.ph.switch(46, 26, value, True, t, a.theme_name)
        sw_item = self.create_image(sw_x, sw_y, anchor='nw', image=sw_on)
        self.hoverables[hover] = [(sw_item, 'image', sw_on, sw_hover)]
        self.hit(52, y - 12, CW - 2 * PAD - 48, 48, handler, hover=hover)
        self.hit(sw_x - 8, sw_y - 8, 54, 42, handler, hover=hover)
        self.create_text(sw_x - 14, sw_y + 13, anchor='e', font=F(10.5),
                         text='вкл' if value else 'выкл', fill=t['text_mut'])

    def build(self):
        self.reset()
        a, t = self.app, self.t
        self.header('Настройки', 'Оформление, поведение и честные ограничения Warrped')

        # ---- appearance ---------------------------------------------------
        self.card(PAD, 96, CW - 2 * PAD, 140)
        self.create_text(52, 107, anchor='nw', text='Оформление', font=F(13.5, 'bold'), fill=t['text'])
        self.create_text(52, 134, anchor='nw', text='Тема интерфейса', font=F(12.5), fill=t['text_soft'])
        self.create_text(52, 154, anchor='nw', text='Тёмная по умолчанию, выбор сохраняется между запусками.',
                         font=F(10.5), fill=t['text_mut'])
        page_choice(self, a, 684, 128, 192, 34, [('dark', 'Тёмная'), ('light', 'Светлая')],
                    a.theme_name, a.set_theme, font=F(11.5),
                    icons={'dark': 'do-not-disturb-2', 'light': 'sun'})
        self.create_line(52, 178, 876, 178, fill=t['border_soft'])
        self._toggle_row(192, 'Анимации интерфейса',
                         'Плавные переходы, hover и импульс кнопки питания; выключение делает всё мгновенным.',
                         a.anim_enabled, a.toggle_animations, 'anim')

        # ---- automation ---------------------------------------------------
        self.card(PAD, 248, CW - 2 * PAD, 180)
        self.create_text(52, 259, anchor='nw', text='Автоматизация', font=F(13.5, 'bold'), fill=t['text'])
        self._toggle_row(286, 'Перезапускать прокси при изменении правил',
                         'Если прокси запущен, новые правила применятся сразу.',
                         a.auto_restart, a.toggle_auto_restart, 'auto')
        self.create_line(52, 329, 876, 329, fill=t['border_soft'])
        self._toggle_row(335, 'Подключаться при запуске',
                         'Автоматически запускать прокси при открытии Warrped, если он ещё не запущен.',
                         a.autostart, a.toggle_autostart, 'autostart')
        self.create_line(52, 378, 876, 378, fill=t['border_soft'])
        self._toggle_row(384, 'Запускать вместе с Windows (в трей)',
                         'HKCU\\…\\Run: старт скрытым в трей с подключением прокси. Крестик окна сворачивает в трей.',
                         a.run_autostart, a.toggle_autostart_windows, 'run')

        # ---- connection info + system proxy --------------------------------
        self.card(PAD, 438, CW - 2 * PAD, 152)
        self.create_text(52, 450, anchor='nw', text='Подключение', font=F(13.5, 'bold'), fill=t['text'])
        ls = a.cfg.get('listeners', {}) if isinstance(a.cfg, dict) else {}
        up = a.cfg.get('upstream', {}) if isinstance(a.cfg, dict) else {}
        rows = [('SOCKS5 upstream WARP', f'{up.get("host", "127.0.0.1")}:{up.get("port", "?")}'),
                ('Домены (CONNECT)', f'127.0.0.1:{ls.get("domains", "?")}'),
                ('Приложения (HTTP(S)_PROXY)', f'127.0.0.1:{ls.get("apps", "?")}')]
        for i, (label, value) in enumerate(rows):
            cy = 482 + i * 19
            self.create_text(52, cy, anchor='w', text=label, font=F(12), fill=t['text_soft'])
            self.create_text(876, cy, anchor='e', text=value, font=FM(11.5), fill=t['text'])
        self.create_line(52, 532, 876, 532, fill=t['border_soft'])
        port = ls.get('domains', 41000)
        self._toggle_row(546, 'Системный прокси Windows',
                         f'Браузеры и WinINET-приложения → 127.0.0.1:{port} · HKCU, обратимо',
                         a.system_proxy, a.toggle_system_proxy, 'sysproxy')

        # ---- files --------------------------------------------------------
        self.card(PAD, 602, CW - 2 * PAD, 92)
        self.create_text(52, 612, anchor='nw', text='Файлы и конфигурация', font=F(13.5, 'bold'), fill=t['text'])
        self.pill(536, 606, 152, 32, 'Перечитать конфиг', a.reload_config, style='soft', font=F(11.5, 'bold'), r=10)
        self.pill(700, 606, 176, 32, 'Открыть папку данных', a.open_folder, style='soft',
                  icon=ICON_FOLDER, font=F(11.5), r=10, icon_size=16)
        frows = [('Конфигурация', str(core.CONFIG)), ('Журнал', str(core.STATE / 'warrped.log')),
                 ('Состояние', str(core.STATE))]
        for i, (label, value) in enumerate(frows):
            cy = 651 + i * 14
            self.create_text(52, cy, anchor='w', text=label, font=F(10.5), fill=t['text_mut'])
            self.create_text(876, cy, anchor='e', text=ellipsize(value, FM(10.5), 600), font=FM(10.5), fill=t['text_soft'])

        # ---- limitations --------------------------------------------------
        self.create_text(52, 706, anchor='nw', font=F(10.5), fill=t['text_mut'],
                         text='Ограничения: HTTP CONNECT и http:// forwarding; UDP, QUIC, DNS и «сырые» сокеты не перехватываются, WFP не используется.')
        self.create_text(52, 724, anchor='nw', font=F(10.5), fill=t['text_mut'],
                         text='Системный прокси — WinINET (HKCU): приложения со своим сетевым стеком (Unity и подобные) его игнорируют.')
        self.sig = self._sig()

    def _sig(self):
        a = self.app
        cfg = a.cfg if isinstance(a.cfg, dict) else {}
        return (a.theme_name, a.auto_restart, a.autostart, a.run_autostart, a.system_proxy, a.anim_enabled,
                json.dumps(cfg.get('listeners', {}), sort_keys=True),
                json.dumps(cfg.get('upstream', {}), sort_keys=True))

    def refresh(self):
        if self._sig() != self.sig:
            self.build()


PAGE_CLASSES = {'overview': OverviewPage, 'apps': AppsPage, 'domains': DomainsPage,
                'journal': JournalPage, 'settings': SettingsPage}


class App(tk.Tk):
    def __init__(self, start_hidden=False, connect_on_start=False, mutex_handle=None,
                 show_event=None, quit_event=None):
        super().__init__()
        init_fonts(self)
        self._mutex_handle = mutex_handle
        self._show_event = show_event
        self._quit_event = quit_event
        self._destroyed = False
        self._connect_on_start = connect_on_start
        self._tray = None
        self._tray_sig = None
        self._tray_power_text_value = 'Подключить прокси'
        self._tray_power_enabled_value = True
        self._tray_show_text_value = 'Скрыть окно'
        self._tray_hint_shown = False
        self.run_autostart = False
        self.ui = load_ui()
        self.theme_name = self.ui['theme']
        self.auto_restart = self.ui.get('auto_restart', True)
        self.autostart = self.ui.get('autostart', False)
        self.system_proxy = self.ui.get('system_proxy', False)
        self.anim_enabled = bool(self.ui.get('animations', True)) and not prefers_reduced_motion()
        self.theme = THEMES[self.theme_name]
        self.t = self.theme
        self.ph = PhotoStore()
        try:
            self.cfg = core.load()
        except (OSError, ValueError, TypeError, core.yaml.YAMLError) as exc:
            self.withdraw()
            messagebox.showerror('Warrped', f'Не удалось прочитать конфигурацию:\n{exc}')
            self.destroy()
            raise SystemExit(1)
        self.title('Warrped — прокси через WARP')
        self.resizable(False, False)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self._target_geometry = f'{WIN_W}x{WIN_H}+{max(0, (sw - WIN_W) // 2)}+{max(0, (sh - WIN_H) // 2 - 24)}'
        self.geometry(self._target_geometry)
        self._size_repair_after = None
        self._size_repairing = False
        if start_hidden and pystray is not None:
            # Withdraw before Tk maps or updates the window so --tray never flashes on screen.
            self.withdraw()
        self.worker = None
        self.events = queue.Queue()
        self.page = 'overview'
        self.page_widget = None
        self.sidebar = None
        self.content = None
        self.stopping = False
        self.closing = False
        self.restarting = False
        self.need_restart = False
        self.stop_deadline = 0.0
        self.close_deadline = 0.0
        self.stats_ready = False
        self.stats_busy = False
        self.stats_pid = None
        self.session_pid = None
        self.stats = dict(ZERO_STATS)
        self.last_poll = 0.0
        self.doctor_busy = False
        self.doctor_state = {'status': 'idle', 'summary': '', 'time': ''}
        self.ping_busy = False
        self.ping_state = {'status': 'idle', 'result': None, 'time': '', 'summary': ''}
        self.vars = {'apps': tk.StringVar(self), 'domains': tk.StringVar(self)}
        self.add_mode = {'apps': 'via_warp', 'domains': 'via_warp'}
        self._view_sig = None
        self._last_page_tick = 0.0
        self._toast_win = None
        self._toast_cv = None
        self._toast_after = None
        self._toast_geom = None
        self._toast_token = 0
        self._icon = None
        self._tick_after = None
        self._autostart_after = None
        self._sysproxy_warned = False
        self.sysproxy_active = False
        sys_restored = False
        try:
            sys_restored = core.recover_system_proxy()
        except OSError:
            pass
        self._apply_icon()
        self.build_shell()
        self.apply_titlebar()
        self._restore_window_size()
        self.protocol('WM_DELETE_WINDOW', self.on_close)
        self.bind('<Configure>', self._on_root_configure)
        self.bind('<Unmap>', self._on_root_unmap)
        self._sync_autostart_command()
        self._start_tray()
        if start_hidden:
            if self._tray is not None:
                self.withdraw()
            else:
                # Tray unavailable: guarantee the window is visible, not stuck withdrawn.
                self.deiconify()
                self.log_event('Tray unavailable: window stays visible')
        if sys_restored:
            self.log_event('System proxy restored after previous session')
        self._tick_after = self.after(120, self.tick)
        if self.autostart or self._connect_on_start:
            self._autostart_after = self.after(450, self._autostart_connect)

    def _autostart_connect(self):
        if self.closing or self._destroyed:
            return
        if self.state() == 'off':
            self.log_event('Autostart: connecting proxy')
            self.start_proxy(silent=True)

    # ----------------------------------------------------------- autostart/run
    @staticmethod
    def _run_autostart_registry():
        try:
            return core.run_value() is not None
        except OSError:
            _debug_exc('read autostart')
            return False

    def _sync_autostart_command(self):
        """Registry HKCU ...\\Run is the source of truth; refresh our command if moved."""
        self.run_autostart = self._run_autostart_registry()
        if not self.run_autostart:
            return
        try:
            existing = core.run_value()
            wanted = autostart_command()
            if existing != wanted:
                core.set_run_value(wanted)
                self.log_event('Autostart command synced')
        except (OSError, ValueError):
            _debug_exc('sync autostart')

    def toggle_autostart_windows(self):
        if os.name != 'nt':
            self.toast('Автозапуск с Windows доступен только в Windows', 'warn', 3600)
            return
        target = not self.run_autostart
        try:
            if target:
                core.set_run_value(autostart_command())
            else:
                core.delete_run_value()
        except (OSError, ValueError) as exc:
            self.run_autostart = self._run_autostart_registry()
            self._rebuild_settings()
            self._view_sig = None
            self.refresh_state_views()
            self.toast(f'Не удалось изменить автозапуск: {exc}', 'error', 5200)
            return
        self.run_autostart = target
        self.log_event(f'Autostart {"enabled" if target else "disabled"}')
        self._rebuild_settings()
        self._view_sig = None
        self.refresh_state_views()
        if target:
            self.toast('Автозапуск с Windows включён (старт в трей при входе)', 'success', 3800)
        else:
            self.toast('Автозапуск с Windows выключен', 'info')

    def _rebuild_settings(self):
        if not self._destroyed and self.page == 'settings' and self.page_widget is not None:
            try:
                self.page_widget.build()
            except tk.TclError:
                pass

    # ------------------------------------------------------------------- tray
    def _default_route(self):
        return core.default_mode(self.cfg.get('domains', [])) if isinstance(self.cfg, dict) else core.DEFAULT_MODE

    def _tray_power_state(self):
        st = self.state()
        if st == 'off':
            return 'Подключить прокси', True
        if st in ('on', 'starting'):
            if self.stopping or self.restarting:
                return ('Перезапуск…' if self.restarting else 'Остановка…'), False
            return 'Отключить прокси', True
        if st == 'stopping':
            return 'Остановка…', False
        return 'Прокси занят другим процессом', False

    def _tray_title(self):
        st = self.state()
        if st == 'on':
            text = 'Warrped — подключён'
            if self.sysproxy_active:
                text += ' · системный прокси'
            if self.need_restart:
                text += ' · нужно перезапустить'
        elif st == 'starting':
            text = 'Warrped — запуск…'
        elif st == 'stopping':
            text = 'Warrped — остановка…'
        elif st == 'external':
            text = 'Warrped — прокси запущен другим процессом'
        else:
            text = 'Warrped — отключён'
        return text[:120]

    def _tray_icon_image(self):
        st = self.state()
        if st == 'on':
            color = self.t['warn'] if self.need_restart else self.t['accent']
        elif st == 'off':
            color = '#7e8798'
        else:
            color = self.t['warn']
        return _tray_image(color)

    def _start_tray(self):
        if pystray is None or self._destroyed:
            self._tray = None
            return
        try:
            self._tray_show_text_value = 'Скрыть окно' if self._window_shown() else 'Показать окно'
            self._tray_power_text_value, self._tray_power_enabled_value = self._tray_power_state()

            def action(name):
                def run(_icon, _item):
                    # Runs on pystray's thread: only enqueue, let Tk handle it.
                    self.events.put(('tray', name))
                return run

            def default_item(label, mode):
                return pystray.MenuItem(label, action(f'default_{mode}'),
                                        checked=lambda _item, m=mode: self._default_route() == m, radio=True)

            menu = pystray.Menu(
                pystray.MenuItem(lambda _item: self._tray_show_text_value, action('show'), default=True),
                pystray.MenuItem(lambda _item: self._tray_power_text_value, action('power'),
                                 enabled=lambda _item: bool(self._tray_power_enabled_value)),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem('Путь по умолчанию', pystray.Menu(
                    default_item('Через WARP', 'via_warp'),
                    default_item('Напрямую', 'direct'),
                )),
                pystray.MenuItem('Автозапуск с Windows', action('autostart'),
                                 checked=lambda _item: bool(self.run_autostart)),
                pystray.MenuItem('Системный прокси Windows', action('sysproxy'),
                                 checked=lambda _item: bool(self.system_proxy)),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem('Выход', action('quit')),
            )
            icon = pystray.Icon('warrped', self._tray_icon_image(), self._tray_title(), menu)
            self._tray = icon
            icon.run_detached()
        except Exception:
            _debug_exc('tray start')
            self._tray = None

    def _stop_tray(self):
        icon = self._tray
        self._tray = None
        if icon is None:
            return
        try:
            deadline = time.monotonic() + 1.5
            while not getattr(icon, '_running', False) and time.monotonic() < deadline:
                time.sleep(0.02)
            icon.stop()
        except Exception:
            _debug_exc('tray stop')

    def _notify_tray(self, message, title='Warrped'):
        icon = self._tray
        if icon is None:
            return
        try:
            icon.notify(message, title)
        except Exception:
            _debug_exc('tray notify')

    def _window_shown(self):
        try:
            # NOTE: App.state() reports the proxy state; ask Tk for the window state.
            return bool(self.winfo_exists()) and tk.Tk.state(self) in ('normal', 'zoomed')
        except tk.TclError:
            return False

    def _refresh_tray(self):
        tray = self._tray
        if tray is None or self._destroyed:
            return
        st = self.state()
        power_text, power_ok = self._tray_power_state()
        show_text = 'Скрыть окно' if self._window_shown() else 'Показать окно'
        self._tray_show_text_value = show_text
        live = st == 'on' and self.stats_ready
        sig = (self.theme_name, st, bool(self.need_restart), bool(self.run_autostart),
               bool(self.system_proxy), bool(self.sysproxy_active) if live else False,
               show_text, power_text, power_ok, self._default_route())
        if sig == self._tray_sig:
            return
        self._tray_sig = sig
        self._tray_power_text_value = power_text
        self._tray_power_enabled_value = power_ok
        try:
            image = self._tray_icon_image()
            if tray.icon is not image:
                tray.icon = image
            title = self._tray_title()
            if tray.title != title:
                tray.title = title
            tray.update_menu()
        except Exception:
            _debug_exc('tray refresh')

    def _restore_window_size(self):
        """Re-assert the fixed window geometry after showing the window from the tray.

        A non-resizable Tk window can end up collapsed (e.g. 148x1 client / 166x48 outer)
        with Win32 minTrack=maxTrack stuck at that size; plain geometry() on a withdrawn
        window does not fix it. Apply the saved target geometry after mapping and, if the
        size still does not match, briefly unlock resizing so Win32 accepts the new size.
        """
        if self._destroyed or self.closing:
            return
        target = getattr(self, '_target_geometry', None)
        if not target:
            return
        self._size_repairing = True
        try:
            if tk.Tk.state(self) == 'iconic':
                tk.Tk.state(self, 'normal')
            self.geometry(target)
            self.update_idletasks()
            if abs(self.winfo_width() - WIN_W) > 1 or abs(self.winfo_height() - WIN_H) > 1:
                self.resizable(True, True)
                try:
                    self.update_idletasks()
                    self.geometry(target)
                    self.update_idletasks()
                finally:
                    self.resizable(False, False)
                self.update_idletasks()
                self.geometry(target)
                self.update_idletasks()
        except tk.TclError:
            pass
        finally:
            self._size_repairing = False

    def _repair_window_size(self):
        self._size_repair_after = None
        if self._destroyed or self.closing or not self._window_shown():
            return
        self._restore_window_size()

    def _schedule_size_repair(self):
        if self._destroyed or self.closing or self._size_repair_after is not None:
            return
        try:
            self._size_repair_after = self.after(40, self._repair_window_size)
        except tk.TclError:
            self._size_repair_after = None

    def show_window(self):
        if self.closing or self._destroyed:
            return
        try:
            self.deiconify()
            if tk.Tk.state(self) == 'iconic':
                tk.Tk.state(self, 'normal')
            self._restore_window_size()
            self.lift()
            try:
                self.attributes('-topmost', True)
                self.attributes('-topmost', False)
            except tk.TclError:
                pass
            self.focus_force()
        except tk.TclError:
            pass
        if not self.closing and not self._destroyed:
            try:
                self.after_idle(lambda: self._window_shown() and self._restore_window_size())
            except tk.TclError:
                pass
        self._view_sig = None
        self._refresh_tray()

    def hide_window(self):
        if self._destroyed:
            return
        self._hide_toast()
        try:
            self.withdraw()
        except tk.TclError:
            pass
        self._view_sig = None
        self._refresh_tray()

    def _handle_tray_action(self, action):
        if self._destroyed:
            return
        if action == 'show':
            if self._window_shown():
                self.hide_window()
            else:
                self.show_window()
        elif action == 'power':
            self.power_click()
        elif action == 'autostart':
            self.toggle_autostart_windows()
        elif action == 'sysproxy':
            self.toggle_system_proxy()
        elif isinstance(action, str) and action.startswith('default_'):
            mode = action[len('default_'):]
            if mode in MODES:
                self.set_default_mode(mode)
        elif action == 'quit':
            self.quit_app()

    def _poll_control_events(self):
        if os.name != 'nt' or self._destroyed:
            return
        try:
            k = _kernel32()
            if self._show_event and k.WaitForSingleObject(self._show_event, 0) == _WAIT_OBJECT_0:
                k.ResetEvent(self._show_event)
                self.show_window()
            if self._quit_event and k.WaitForSingleObject(self._quit_event, 0) == _WAIT_OBJECT_0:
                k.ResetEvent(self._quit_event)
                self.quit_app()
        except Exception:
            _debug_exc('control events')

    # ------------------------------------------------------------------ shell
    def _apply_icon(self):
        icon = make_window_icon(self.t)
        if icon is not None:
            self._icon = icon
            try:
                self.iconphoto(True, icon)
            except tk.TclError:
                pass

    def build_shell(self):
        self.configure(bg=self.t['bg'])
        self.sidebar = Sidebar(self)
        self.sidebar.pack(side='left', fill='y')
        self.content = tk.Frame(self, bg=self.t['bg'], width=CW, height=CH)
        self.content.pack(side='left', fill='both', expand=True)
        self.content.pack_propagate(False)
        self._mount_page(self.page)

    def _mount_page(self, name):
        if self.page_widget is not None:
            self.page_widget.destroy()
            self.page_widget = None
        cls = PAGE_CLASSES.get(name, OverviewPage)
        self.page_widget = cls(self)
        self.page_widget.pack(fill='both', expand=True)

    def show_page(self, name):
        if name not in PAGE_CLASSES:
            name = 'overview'
        if name == self.page and self.page_widget is not None:
            return
        self.page = name
        self._mount_page(name)
        if self.sidebar is not None:
            self.sidebar.redraw()

    def _hide_toast(self):
        if self._toast_after is not None:
            try:
                self.after_cancel(self._toast_after)
            except Exception:
                pass
            self._toast_after = None
        if self._toast_win is not None:
            try:
                self._toast_win.destroy()
            except tk.TclError:
                pass
        self._toast_win = None
        self._toast_cv = None
        self._toast_geom = None

    def rebuild_shell(self):
        self._hide_toast()
        if self.sidebar is not None:
            self.sidebar.destroy()
            self.sidebar = None
        if self.content is not None:
            self.content.destroy()
            self.content = None
        self.page_widget = None
        self._view_sig = None
        self.build_shell()

    def apply_titlebar(self):
        if os.name != 'nt':
            return
        try:
            self.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            value = ctypes.c_int(1 if self.t['dark_title'] else 0)
            for attr in (20, 19):
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value))
        except Exception:
            pass

    def set_theme(self, name):
        if name not in THEMES or name == self.theme_name:
            return
        self.theme_name = name
        self.theme = THEMES[name]
        self.t = self.theme
        self.ui['theme'] = name
        save_ui(self.ui)
        self.rebuild_shell()
        self.apply_titlebar()
        self._apply_icon()
        self._refresh_tray()
        self.toast('Тема изменена', 'success')

    def toggle_theme(self):
        self.set_theme('light' if self.theme_name == 'dark' else 'dark')

    def toggle_animations(self):
        self.anim_enabled = not self.anim_enabled
        self.ui['animations'] = self.anim_enabled
        save_ui(self.ui)
        if self.page == 'settings' and self.page_widget is not None:
            self.page_widget.build()
        self.toast(f'Анимации {"включены" if self.anim_enabled else "выключены"}', 'info')

    def toggle_auto_restart(self):
        self.auto_restart = not self.auto_restart
        self.ui['auto_restart'] = self.auto_restart
        save_ui(self.ui)
        if self.page == 'settings' and self.page_widget is not None:
            self.page_widget.build()
        self.toast(f'Автоперезапуск {"включён" if self.auto_restart else "выключен"}', 'info')
        if self.auto_restart:
            self.schedule_restart_if_needed()

    def toggle_autostart(self):
        self.autostart = not self.autostart
        self.ui['autostart'] = self.autostart
        save_ui(self.ui)
        if self.page == 'settings' and self.page_widget is not None:
            self.page_widget.build()
        self.toast(f'Автоподключение {"включено" if self.autostart else "выключено"}', 'info')

    def toggle_system_proxy(self):
        if not self.system_proxy and os.name != 'nt':
            self.toast('Системный прокси доступен только в Windows', 'warn', 3600)
            return
        self.system_proxy = not self.system_proxy
        self.ui['system_proxy'] = self.system_proxy
        save_ui(self.ui)
        self._sysproxy_warned = False
        self._view_sig = None
        if self.page == 'settings' and self.page_widget is not None:
            self.page_widget.build()
        self.log_event(f'System proxy {"enabled" if self.system_proxy else "disabled"}')
        port = self.cfg.get('listeners', {}).get('domains', 41000) if isinstance(self.cfg, dict) else 41000
        st = self.state()
        if st in ('starting', 'on') and not self.stopping:
            self.need_restart = True
            if self.restarting:
                self.toast('Системный прокси применится после перезапуска', 'info')
            else:
                message = (f'Системный прокси Windows → 127.0.0.1:{port}. Перезапускаю прокси…'
                           if self.system_proxy else 'Отключаю системный прокси. Перезапускаю прокси…')
                self.restart_now(message)
            return
        self.refresh_state_views()
        if st == 'external':
            self.toast('Внешняя сессия не управляется окном — настройка применится при следующем запуске', 'warn', 4200)
        elif self.system_proxy:
            self.toast(f'Системный прокси включится при запуске: 127.0.0.1:{port}', 'info', 3600)
        else:
            self.toast('Системный прокси Windows выключен', 'info')

    def open_folder(self):
        try:
            core.STATE.mkdir(parents=True, exist_ok=True)
            os.startfile(str(core.STATE))
            self.toast(f'Открыта папка: {core.STATE}', 'info')
        except (OSError, AttributeError) as exc:
            self.toast(f'Не удалось открыть папку: {exc}', 'error')

    # ------------------------------------------------------------- toast UI
    def _ensure_toast(self):
        if self._toast_win is not None:
            try:
                if self._toast_win.winfo_exists():
                    return self._toast_win
            except tk.TclError:
                pass
        win = tk.Toplevel(self)
        win.withdraw()
        win.overrideredirect(True)
        try:
            win.attributes('-topmost', True)
        except tk.TclError:
            pass
        key = '#010203'
        try:
            win.configure(bg=key)
            win.wm_attributes('-transparentcolor', key)
        except tk.TclError:
            win.configure(bg=self.t['bg'])
        cv = tk.Canvas(win, highlightthickness=0, bd=0, bg=win.cget('bg'))
        cv.pack()
        self._toast_win = win
        self._toast_cv = cv
        return win

    def toast(self, message, kind='info', duration=3200):
        if self._destroyed or self.closing:
            return
        if self._tray is not None and not self._window_shown():
            # Window lives in the tray: important feedback goes to a tray balloon.
            if kind in ('error', 'warn', 'success'):
                self._notify_tray(message, 'Warrped')
            return
        try:
            win = self._ensure_toast()
            cv = self._toast_cv
            t = self.t
            fnt = F(12)
            color = {'success': t['success'], 'error': t['danger'], 'warn': t['warn']}.get(kind, t['accent'])
            text = ellipsize(message, fnt, 560)
            tw = text_width(text, fnt)
            w, h = int(tw + 60), 46
            cv.configure(width=w, height=h)
            cv.delete('all')
            cv.create_image(0, 0, anchor='nw', image=self.ph.round(w, h, 16, t['toast'], t['toast_border']))
            cv.create_image(24, h // 2, anchor='center', image=self.ph.dot(9, color))
            cv.create_text(40, h // 2, anchor='w', text=text, font=fnt, fill=t['text'])
            self._toast_geom = (w, h)
            win.update_idletasks()
            win.deiconify()
            win.lift()
            self._place_toast()
            self._toast_token += 1
            token = self._toast_token
            if self._toast_after is not None:
                try:
                    self.after_cancel(self._toast_after)
                except Exception:
                    pass
            def hide():
                if token == self._toast_token:
                    try:
                        win.withdraw()
                    except tk.TclError:
                        pass
            self._toast_after = self.after(duration, hide)
        except tk.TclError:
            pass

    def _place_toast(self):
        if self._toast_win is None or not self._toast_geom:
            return
        try:
            w, h = self._toast_geom
            x = self.winfo_rootx() + self.winfo_width() - w - 24
            y = self.winfo_rooty() + self.winfo_height() - h - 24
            self._toast_win.geometry(f'{w}x{h}+{x}+{y}')
        except tk.TclError:
            pass

    def _on_root_configure(self, event):
        if event.widget is self:
            self._place_toast()
            if not self._size_repairing and self._window_shown():
                if abs(event.width - WIN_W) > 1 or abs(event.height - WIN_H) > 1:
                    # The window is fixed-size: any other size means Win32/Tk collapsed it.
                    self._schedule_size_repair()

    def _on_root_unmap(self, _event):
        if self._toast_win is not None:
            try:
                self._toast_win.withdraw()
            except tk.TclError:
                pass

    # ------------------------------------------------------------ proxy state
    def state(self):
        own = self.worker is not None and self.worker.poll() is None
        if self.stopping:
            return 'stopping'
        if own:
            return 'on' if self.stats_ready else 'starting'
        if core.session_alive():
            return 'external'
        return 'off'

    def refresh_state_views(self):
        if self._destroyed:
            return
        st = self.state()
        live = st == 'on' and self.stats_ready
        sig = (st, self.stats_pid if live else None,
               tuple(self.stats[k] for k in ZERO_STATS) if live else None,
               bool(self.need_restart) if st == 'on' else False,
               bool(self.sysproxy_active) if live else False,
               bool(self.run_autostart), bool(self.system_proxy),
               self._window_shown(), bool(self._tray))
        if sig != self._view_sig:
            self._view_sig = sig
            if self.sidebar is not None:
                self.sidebar.redraw()
            if self.page_widget is not None:
                self.page_widget.refresh()
        self._refresh_tray()

    def refresh_page_only(self):
        if self.page_widget is not None:
            self.page_widget.refresh()

    def power_click(self):
        st = self.state()
        if st == 'off':
            self.start_proxy()
        elif st == 'on':
            self.stop_proxy()
        elif st == 'external':
            self.toast('Прокси уже запущен другим процессом. Остановите его командой rollback.', 'warn', 5000)

    def start_proxy(self, silent=False):
        if self.worker is not None and self.worker.poll() is None:
            return
        if self.stopping:
            return
        try:
            if core.session_alive():
                self.toast('Прокси уже запущен другим процессом. Остановите его через rollback.', 'error', 5000)
                self.refresh_state_views()
                return
            core.STATE.mkdir(parents=True, exist_ok=True)
            cmd = cli_command('apply', '--system-proxy') if self.system_proxy else cli_command('apply')
            with (core.STATE / 'gui-process.log').open('ab') as log:
                self.worker = subprocess.Popen(cmd, cwd=core.CONFIG.parent,
                                               creationflags=FLAGS, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        except OSError as exc:
            self.toast(f'Ошибка запуска: {exc}', 'error')
            return
        self.stopping = False
        self.restarting = False
        self.need_restart = False
        self.stats_ready = False
        self.stats_pid = None
        self.session_pid = None
        self.stats = dict(ZERO_STATS)
        self.last_poll = 0.0
        self._sysproxy_warned = False
        self.sysproxy_active = False
        self._view_sig = None
        if not silent:
            self.toast('Запуск прокси…', 'info', 1800)
        self.refresh_state_views()

    @staticmethod
    def _send_stop(pid):
        """Ask the session's proxy to stop. pid=None accepts whichever session appears.

        The proxy PID in session.json can differ from Popen.pid (e.g. a venv
        redirector or wrapper process), so ownership is tracked via session_pid.
        """
        data = json.loads(core.SESSION.read_text(encoding='utf-8'))
        if pid is not None and data.get('pid') != pid:
            raise ValueError('Чужая сессия')
        with socket.create_connection(('127.0.0.1', data['port']), timeout=3) as s:
            s.sendall((json.dumps({'token': data['token'], 'cmd': 'stop'}) + '\n').encode())
            if not s.recv(32).startswith(b'OK'):
                raise OSError('Control request rejected')

    @staticmethod
    def _kill_tree(proc):
        """Force-stop the worker process tree on timeout (launcher + child)."""
        if proc is None or proc.poll() is not None:
            return
        if os.name == 'nt':
            try:
                subprocess.run(['taskkill', '/T', '/F', '/PID', str(proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=FLAGS, timeout=8)
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            if proc.poll() is None:
                proc.terminate()
        except OSError:
            pass

    def _ask_stop(self, proc):
        expected = self.session_pid

        def work():
            try:
                for _ in range(70):
                    if proc.poll() is not None:
                        return
                    try:
                        self._send_stop(expected)
                        return
                    except (FileNotFoundError, ValueError, OSError):
                        pass
                    time.sleep(0.1)
                raise OSError('Не удалось подтвердить сессию. Проверьте журнал.')
            except OSError as exc:
                self.events.put(('stop_error', str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def stop_proxy(self, silent=False):
        if not self.worker or self.worker.poll() is not None or self.stopping:
            return
        self.stopping = True
        self.need_restart = False
        self.stop_deadline = time.monotonic() + 8
        if not silent:
            self.toast('Остановка прокси…', 'info', 1800)
        self._ask_stop(self.worker)
        self._view_sig = None
        self.refresh_state_views()

    def restart_now(self, message=None):
        if not self.worker or self.worker.poll() is not None:
            return
        self.restarting = True
        self.need_restart = False
        self.stopping = True
        self.stop_deadline = time.monotonic() + 8
        self.toast(message or 'Правила изменены — перезапускаю прокси…', 'info', 2600)
        self._ask_stop(self.worker)
        self._view_sig = None
        self.refresh_state_views()

    def schedule_restart_if_needed(self):
        if not self.auto_restart or not self.need_restart:
            return
        st = self.state()
        if st in ('starting', 'on') and not self.restarting and not self.stopping:
            self.restart_now()

    def _poll_stats(self):
        if self.stats_busy:
            return
        self.stats_busy = True

        def work():
            try:
                info = core.request_status()
            except Exception:
                info = None
            self.events.put(('stats', info))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------- tick
    def tick(self):
        self._tick_after = None
        try:
            more = self._tick_once()
        except Exception:
            # A transient widget error must never kill the polling loop.
            _debug_exc('tick')
            more = True
        if not more:
            return
        try:
            if self.winfo_exists():
                self._tick_after = self.after(120, self.tick)
        except tk.TclError:
            pass

    def _finish_destroy(self):
        if self._destroyed:
            return
        self._destroyed = True
        self.closing = True
        for attr in ('_tick_after', '_autostart_after'):
            ident = getattr(self, attr, None)
            if ident is not None:
                setattr(self, attr, None)
                try:
                    self.after_cancel(ident)
                except tk.TclError:
                    pass
        try:
            self._hide_toast()
        except tk.TclError:
            pass
        self._stop_tray()
        for attr in ('_show_event', '_quit_event', '_mutex_handle'):
            handle = getattr(self, attr, None)
            setattr(self, attr, None)
            close_handle(handle)
        try:
            self.destroy()
        except tk.TclError:
            pass

    def _tick_once(self):
        self._poll_control_events()
        if self._destroyed:
            return False
        while not self.closing:
            try:
                event, data = self.events.get_nowait()
            except queue.Empty:
                break
            self._handle_event(event, data)
            if self._destroyed:
                return False
        if self.worker is not None and self.worker.poll() is not None:
            self._on_worker_exit()
            if self.closing or self._destroyed:
                return False
        if self._destroyed:
            return False
        now = time.monotonic()
        alive = self.worker is not None and self.worker.poll() is None
        if self.closing:
            if alive and now > self.close_deadline:
                self._kill_tree(self.worker)
                try:
                    core.session_alive()
                except OSError:
                    pass
                self._recover_sysproxy()
                self._finish_destroy()
                return False
            return True
        if alive and self.stopping and now > self.stop_deadline:
            self.stopping = False
            self.restarting = False
            self.need_restart = False
            self.toast('Прокси не подтвердил остановку. Проверьте журнал.', 'error', 5000)
            self._view_sig = None
            self.refresh_state_views()
        st = self.state()
        if st in ('starting', 'on') and not self.stats_busy:
            interval = 0.5 if st == 'starting' else 0.8
            if now - self.last_poll >= interval:
                self.last_poll = now
                self._poll_stats()
        if self.page_widget is not None and now - self._last_page_tick >= 1.0:
            self._last_page_tick = now
            self.page_widget.tick()
        self.refresh_state_views()
        return True

    def _on_worker_exit(self):
        code = self.worker.returncode
        was_stopping, was_restarting = self.stopping, self.restarting
        self.worker = None
        core.session_alive()  # drop a leftover session file if the worker died abruptly
        self._recover_sysproxy()  # restore WinINET settings if the worker crashed with them enabled
        self.stopping = False
        self.restarting = False
        if not was_restarting:
            self.need_restart = False
        self.stats_ready = False
        self.stats_pid = None
        self.session_pid = None
        self.stats = dict(ZERO_STATS)
        self.stats_busy = False
        self.sysproxy_active = False
        self._view_sig = None
        if self.closing:
            self._finish_destroy()
            return
        if was_restarting:
            self.start_proxy(silent=True)
            self.toast('Прокси перезапущен с новыми правилами', 'success')
        elif was_stopping:
            self.toast('Прокси остановлен', 'success')
        elif code == 0:
            self.toast('Прокси завершён', 'info')
        else:
            self.toast(f'Прокси завершился с кодом {code}. Подробности в журнале.', 'error', 5000)
        self.refresh_state_views()

    def _handle_event(self, event, data):
        if event == 'tray':
            self._handle_tray_action(data)
        elif event == 'doctor':
            self.doctor_busy = False
            code, output = data
            summary = self._doctor_summary(code, output)
            self.doctor_state = {'status': 'ok' if code == 0 else 'fail', 'summary': summary,
                                 'time': time.strftime('%H:%M:%S')}
            if code == 0:
                self.toast(f'WARP подтверждён: {summary}', 'success', 4200)
            else:
                self.toast(f'WARP не подтверждён: {summary}', 'error', 5200)
            self.refresh_page_only()
            if self.sidebar is not None:
                self.sidebar.redraw()
        elif event == 'ping':
            self.ping_busy = False
            code, output = data
            result, summary = self._ping_parse(code, output)
            status = 'ok' if code == 0 and result and result.get('ok') else 'fail'
            self.ping_state = {'status': status, 'result': result,
                               'time': (result or {}).get('time') or time.strftime('%H:%M:%S'),
                               'summary': summary}
            self.log_event(f'Ping {status}: {summary}')
            if status == 'ok':
                self.toast('Пинг OK: оба маршрута подтверждены', 'success', 4200)
            else:
                self.toast(f'Пинг: {summary}', 'error', 5600)
            self.refresh_page_only()
            if self.sidebar is not None:
                self.sidebar.redraw()
        elif event == 'stats':
            self.stats_busy = False
            info = data
            pid = info.get('pid') if isinstance(info, dict) else None
            own = (pid is not None and self.worker is not None and self.worker.poll() is None
                   and (self.session_pid is None or pid == self.session_pid))
            if own:
                if self.session_pid is None:
                    self.session_pid = pid
                self.stats_pid = pid
                merged = dict(ZERO_STATS)
                for k in ZERO_STATS:
                    v = info.get('stats', {}).get(k)
                    if isinstance(v, int):
                        merged[k] = v
                self.stats = merged
                self.stats_ready = True
                self.sysproxy_active = bool(info.get('stats', {}).get('sysproxy'))
                if self.system_proxy and not self._sysproxy_warned:
                    self._sysproxy_warned = True
                    if not self.sysproxy_active:
                        self.toast('Системный прокси Windows не включился. Подробности в журнале.', 'error', 5200)
                self.refresh_state_views()
                if self.need_restart and not self.restarting and not self.stopping and self.state() == 'on':
                    self.schedule_restart_if_needed()
        elif event == 'stop_error':
            if not self.closing:
                self.toast(data, 'error', 5000)
            self.stopping = False
            self.restarting = False
            self._view_sig = None
            self.refresh_state_views()

    @staticmethod
    def _doctor_summary(code, output):
        text = (output or '').strip()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        warp = next((ln for ln in lines if ln.startswith('warp=')), '')
        http = next((ln for ln in lines if ln.startswith('Upstream trace HTTP ')), '')
        if code == 0:
            parts = [p for p in (warp, http.replace('Upstream trace ', '')) if p]
            return ' · '.join(parts) or 'OK'
        bad = next((ln for ln in lines if 'failed' in ln.lower() or ln.startswith('Error')), '')
        if not bad and lines:
            bad = lines[0]
        return bad[:70] or f'код {code}'

    @staticmethod
    def _ping_parse(code, output):
        """Parse `warrped ping --json`; returns (result|None, short Russian summary)."""
        text = (output or '').strip()
        result = None
        if '{' in text and '}' in text:
            try:
                parsed = json.loads(text[text.index('{'):text.rindex('}') + 1])
                if isinstance(parsed, dict) and isinstance(parsed.get('via_warp'), dict) \
                        and isinstance(parsed.get('direct'), dict):
                    result = parsed
            except ValueError:
                result = None
        if result is None:
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            bad = lines[-1] if lines else f'код {code}'
            return None, bad[:90]
        if code == 0 and result.get('ok'):
            return result, 'оба маршрута подтверждены'
        problems = []
        for mode in ('via_warp', 'direct'):
            arm = result[mode]
            if not arm.get('ok'):
                why = core.ping_verdict(arm)
                if arm.get('error'):
                    why = f"{why}: {arm['error']}"
                problems.append(f"{arm.get('label') or core.PING_LABEL[mode]} — {why}")
        return result, ('; '.join(problems) or f'код {code}')[:120]

    # ------------------------------------------------------------------ config
    def log_event(self, message):
        try:
            core.STATE.mkdir(parents=True, exist_ok=True)
            with (core.STATE / 'warrped.log').open('a', encoding='utf-8') as f:
                f.write(f'{time.strftime("%Y-%m-%d %H:%M:%S")} INFO GUI {message}\n')
        except OSError:
            pass

    def _copy_cfg(self):
        out = {}
        for k, v in self.cfg.items():
            if isinstance(v, list):
                out[k] = [dict(r) if isinstance(r, dict) else r for r in v]
            elif isinstance(v, dict):
                out[k] = dict(v)
            else:
                out[k] = v
        return out

    def _commit_cfg(self, cfg, ok_message, log_message=None):
        try:
            core.save(cfg)
        except (OSError, ValueError, core.yaml.YAMLError) as exc:
            self.toast(f'Не удалось сохранить: {exc}', 'error', 5000)
            return False
        self.cfg = cfg
        if log_message:
            self.log_event(log_message)
        st = self.state()
        running = st in ('starting', 'on')
        restarting_now = False
        if running and not self.restarting and not self.stopping:
            self.need_restart = True
            if self.auto_restart:
                restarting_now = True
        if self.sidebar is not None:
            self.sidebar.redraw()
        if self.page_widget is not None:
            self.page_widget.refresh()
        if restarting_now:
            self.schedule_restart_if_needed()
        if ok_message and not self.restarting:
            pending = running and not self.auto_restart and self.need_restart
            suffix = '. Перезапустите прокси, чтобы применить' if pending else ''
            self.toast(f'{ok_message}{suffix}', 'success', 4200 if pending else 3200)
        return True

    def add_rule(self, kind):
        raw = self.vars[kind].get().strip()
        if kind == 'apps':
            raw = raw.strip('"').strip()
        if not raw:
            self.toast('Укажите путь к .exe' if kind == 'apps' else 'Введите домен, *.example.com или *', 'warn', 3500)
            return
        field = 'path' if kind == 'apps' else 'name'
        try:
            if kind == 'apps':
                resolved = Path(raw).expanduser().resolve()
                if not resolved.is_file() or resolved.suffix.lower() != '.exe':
                    raise ValueError('нужен существующий файл .exe')
                value = str(resolved)
                norm = core.norm_exe(value)
            else:
                value = core.pattern(raw)
                norm = value
        except (ValueError, OSError, RuntimeError) as exc:
            self.toast(f'Некорректное значение: {exc}', 'error', 5000)
            return
        mode = self.add_mode[kind]
        if kind == 'domains' and norm == '*':
            if core.default_mode(self.cfg.get('domains', [])) == mode:
                self.toast(f'Путь по умолчанию уже выбран: {MODE_LABEL[mode]}', 'info', 2600)
                return
            cfg = self._copy_cfg()
            cfg['domains'] = core.set_default_mode(cfg['domains'], mode)
            if self._commit_cfg(cfg, f'Путь по умолчанию: {MODE_LABEL[mode]}', f'Default route: {mode}'):
                self.vars[kind].set('')
                if self.page_widget is not None:
                    self.page_widget.refresh()
            return
        cfg = self._copy_cfg()
        rules = cfg[kind]
        existing = None
        if kind == 'apps':
            for r in rules:
                try:
                    if core.norm_exe(r[field]) == norm:
                        existing = r
                        break
                except (OSError, ValueError, KeyError, RuntimeError):
                    continue
        else:
            existing = next((r for r in rules if r[field] == norm), None)
        if existing is not None:
            if existing['mode'] == mode:
                self.toast('Такое правило уже есть', 'info', 2600)
                return
            existing['mode'] = mode
            ok, log_msg = f'Режим правила обновлён: {MODE_LABEL[mode]}', f'Update {kind} {value} mode={mode}'
            added = False
        else:
            rules.append({field: value, 'mode': mode})
            ok, log_msg = 'Правило добавлено', f'Add {kind} {value} mode={mode}'
            added = True
        if self._commit_cfg(cfg, ok, log_msg):
            self.vars[kind].set('')
            if self.page_widget is not None:
                self.page_widget.refresh()

    def set_default_mode(self, mode):
        if mode not in MODES or core.default_mode(self.cfg.get('domains', [])) == mode:
            return
        cfg = self._copy_cfg()
        cfg['domains'] = core.set_default_mode(cfg['domains'], mode)
        self._commit_cfg(cfg, f'Путь по умолчанию: {MODE_LABEL[mode]}', f'Default route: {mode}')

    def set_rule_mode(self, kind, pos, mode):
        rules = self.cfg.get(kind, [])
        if not 0 <= pos < len(rules) or rules[pos]['mode'] == mode:
            return
        cfg = self._copy_cfg()
        rule = cfg[kind][pos]
        rule['mode'] = mode
        desc = rule.get('name') or Path(rule.get('path', '')).name
        self._commit_cfg(cfg, f'{desc}: {MODE_LABEL[mode]}', f'Update {kind} {desc} mode={mode}')

    def delete_rule(self, kind, pos):
        rules = self.cfg.get(kind, [])
        if not 0 <= pos < len(rules):
            return
        cfg = self._copy_cfg()
        removed = cfg[kind].pop(pos)
        desc = removed.get('name') or Path(removed.get('path', '')).name
        self._commit_cfg(cfg, f'Правило удалено: {desc}', f'Remove {kind} {desc}')

    def launch_app(self, path):
        if self.state() != 'on':
            self.toast('Сначала включите прокси, затем запускайте приложение', 'warn', 3500)
            return
        target = Path(path)
        if not target.is_file():
            self.toast(f'Файл не найден: {target}', 'error', 4500)
            return
        try:
            subprocess.Popen(cli_command('launch', str(target)), cwd=str(target.parent), creationflags=FLAGS,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            self.toast(f'Не удалось запустить: {exc}', 'error', 4500)
            return
        mode = self._rule_mode_for(target)
        self.toast(f'Запуск {target.name}: {MODE_LABEL.get(mode, "по правилам доменов")}', 'info', 3200)

    def _rule_mode_for(self, target):
        return core.app_mode(target, self.cfg.get('apps', []))

    def reload_config(self):
        try:
            cfg = core.load()
        except (OSError, ValueError, TypeError, core.yaml.YAMLError) as exc:
            self.toast(f'Ошибка конфигурации: {exc}', 'error', 5200)
            return
        old_sig = json.dumps(self.cfg, sort_keys=True, ensure_ascii=False)
        new_sig = json.dumps(cfg, sort_keys=True, ensure_ascii=False)
        self.cfg = cfg
        self._view_sig = None
        try:
            self._mount_page(self.page)
        except tk.TclError:
            pass
        if self.sidebar is not None:
            self.sidebar.redraw()
        changed = old_sig != new_sig
        if changed:
            self.need_restart = self.need_restart or self.state() in ('starting', 'on')
            self.log_event('Reload config (changed)')
            self.toast('Конфигурация перечитана', 'success', 2600)
            self.schedule_restart_if_needed()
        else:
            self.toast('Конфигурация перечитана, изменений нет', 'info', 2600)

    def run_doctor(self):
        if self.doctor_busy:
            return
        self.doctor_busy = True
        self.doctor_state = {'status': 'running', 'summary': '', 'time': self.doctor_state.get('time', '')}
        self.refresh_page_only()

        def work():
            try:
                proc = subprocess.run(cli_command('doctor'), cwd=core.CONFIG.parent, creationflags=FLAGS,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, encoding='utf-8', errors='replace', timeout=45)
                code, out = proc.returncode, proc.stdout or ''
            except (OSError, subprocess.SubprocessError) as exc:
                code, out = 1, f'Error: {exc}'
            self.events.put(('doctor', (code, out)))
        threading.Thread(target=work, daemon=True).start()

    def run_ping(self):
        if self.ping_busy:
            return
        self.ping_busy = True
        prev = self.ping_state.get('result') if isinstance(self.ping_state, dict) else None
        prev_time = self.ping_state.get('time', '') if isinstance(self.ping_state, dict) else ''
        self.ping_state = {'status': 'running', 'result': prev, 'time': prev_time, 'summary': ''}
        self.refresh_page_only()

        def work():
            try:
                proc = subprocess.run(cli_command('ping', '--json'), cwd=core.CONFIG.parent, creationflags=FLAGS,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, encoding='utf-8', errors='replace', timeout=90)
                code, out = proc.returncode, proc.stdout or ''
            except (OSError, subprocess.SubprocessError) as exc:
                code, out = 1, f'Error: {exc}'
            self.events.put(('ping', (code, out)))
        threading.Thread(target=work, daemon=True).start()

    # ----------------------------------------------------------------- closing
    def quit_app(self):
        """Really exit: hide window, stop the proxy worker, restore WinINET, drop tray."""
        if self._destroyed or self.closing:
            return
        self.closing = True
        self._hide_toast()
        if self._tray is not None:
            try:
                self.withdraw()
            except tk.TclError:
                pass
        worker = self.worker
        if worker is not None and worker.poll() is None:
            self.stopping = True
            self.restarting = False
            self.need_restart = False
            self.close_deadline = time.monotonic() + 6
            self._ask_stop(worker)
            self._refresh_tray()
            return
        try:
            core.session_alive()
        except OSError:
            pass
        self._recover_sysproxy()
        self._finish_destroy()

    def on_close(self):
        """X hides the window to the tray; real exit is tray menu 'Выход'."""
        if self.closing or self._destroyed:
            return
        if self._tray is not None:
            self.hide_window()
            self.log_event('Hidden to tray')
            if not self._tray_hint_shown:
                self._tray_hint_shown = True
                self._notify_tray('Warrped продолжает работать в трее. Кликните по иконке, чтобы открыть окно.',
                                  'Warrped')
            return
        self.quit_app()

    def _recover_sysproxy(self):
        try:
            if core.recover_system_proxy():
                self.log_event('System proxy restored')
        except OSError:
            _debug_exc('recover sysproxy')


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog='Warrped', description='Warrped — прокси через Cloudflare WARP')
    parser.add_argument('--tray', action='store_true', help='запустить скрытым в системном трее')
    parser.add_argument('--connect', action='store_true', help='подключить прокси при запуске')
    parser.add_argument('--quit', action='store_true', help='завершить работающий экземпляр Warrped')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.quit:
        return 0 if request_quit() else 1
    mutex, created = acquire_single_instance()
    if not created:
        if not args.tray:
            # Wake the already-running copy and wait until its control event exists.
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                if signal_event(SHOW_EVENT):
                    break
                time.sleep(0.05)
        return 0
    show_event, quit_event = create_control_events()
    try:
        app = App(start_hidden=args.tray, connect_on_start=args.connect,
                  mutex_handle=mutex, show_event=show_event, quit_event=quit_event)
    except tk.TclError:
        close_handle(show_event)
        close_handle(quit_event)
        close_handle(mutex)
        return 1
    except BaseException:
        close_handle(show_event)
        close_handle(quit_event)
        close_handle(mutex)
        raise
    app.mainloop()
    if not app._destroyed:
        app._finish_destroy()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
