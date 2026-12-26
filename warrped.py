"""Explicit HTTP proxy (CONNECT + http:// forwarding), optional reversible WinINET system proxy.
Routes, DNS, firewall and WARP settings are never modified."""
import argparse
import contextlib
import functools
import http.client
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parent
STATE = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'Warrped'
CONFIG = ROOT / 'config.yaml'
if getattr(sys, 'frozen', False):
    CONFIG = STATE / 'config.yaml'
    STATE.mkdir(parents=True, exist_ok=True)
    if not CONFIG.exists():
        try:
            with CONFIG.open('xb') as dest:
                dest.write((ROOT / 'default_config.yaml').read_bytes())
        except FileExistsError:
            pass
SESSION = STATE / 'session.json'
SYS_BACKUP = STATE / 'sysproxy.json'
LOG = logging.getLogger('warrped')
MODES = {'direct', 'via_warp'}
DEFAULT_MODE = 'via_warp'  # domains/apps without a matching rule go through WARP
HTTP_METHODS = frozenset({'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'TRACE'})
_TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def hostname(value):
    if not isinstance(value, str) or not value or any(c in value for c in '/\\:@ \r\n\t'):
        raise ValueError('Invalid DNS name')
    name = value.rstrip('.').encode('idna').decode('ascii').lower()
    if not name or len(name) > 253 or any(not x or len(x) > 63 or x.startswith('-') or x.endswith('-') or not all(c.isalnum() or c == '-' for c in x) for x in name.split('.')):
        raise ValueError('Invalid DNS name')
    return name


def pattern(value):
    if value == '*':
        return '*'
    return '*.' + hostname(value[2:]) if value.startswith('*.') else hostname(value)


_URL_SCHEME = re.compile(r'^[a-z][a-z0-9+.-]*://', re.I)


def domain_from_text(text):
    """Best-effort domain or pattern from pasted text (URL, quotes, path, port, whitespace).

    Only a convenience cleanup for the GUI field: pattern()/hostname() still validate the result.
    """
    if not isinstance(text, str):
        return ''
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ''
    raw = lines[0].strip().strip('"\'<>').strip()
    if not raw:
        return ''
    wildcard = raw.startswith('*.')
    value = raw[2:] if wildcard else raw
    if _URL_SCHEME.match(value):
        try:
            host = urlsplit(value).hostname or ''
        except ValueError:
            host = ''
        if not host:
            return raw
        name = host
    else:
        name = value.split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
        if '@' in name:
            name = name.rsplit('@', 1)[1]
        if ':' in name:
            name = name.split(':', 1)[0]
    name = name.strip().rstrip('.').lower()
    if not name:
        return ''
    return ('*.' if wildcard else '') + name


@functools.lru_cache(maxsize=8192)
def _norm_exe_cached(text):
    return os.path.normcase(str(Path(text).resolve()))


def norm_exe(path):
    """Canonical executable path used to compare app rules.

    Path.resolve() hits the filesystem, and the tunnel watcher compares hundreds of process
    images against the app rules every scan, so results are cached by the raw path string.
    """
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError('Invalid executable path')
    return _norm_exe_cached(str(path))


def validate(cfg):
    if not isinstance(cfg, dict) or set(cfg) != {'upstream', 'listeners', 'apps', 'domains'}:
        raise ValueError('Expected upstream, listeners, apps and domains')
    if set(cfg['upstream']) != {'host', 'port'} or cfg['upstream']['host'] != '127.0.0.1':
        raise ValueError('Upstream must be a SOCKS5 proxy on 127.0.0.1')
    if set(cfg['listeners']) != {'domains', 'apps'}:
        raise ValueError('Expected domains and apps listener ports')
    ports = [cfg['upstream']['port'], *cfg['listeners'].values()]
    if any(type(p) is not int or not 1024 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
        raise ValueError('Ports must be distinct integers in 1024..65535')
    for key in ('apps', 'domains'):
        if not isinstance(cfg[key], list):
            raise ValueError(f'{key} must be a list')
        seen = set()
        for r in cfg[key]:
            field = 'path' if key == 'apps' else 'name'
            if not isinstance(r, dict) or set(r) != {field, 'mode'} or r['mode'] not in MODES:
                raise ValueError(f'Invalid {key} rule')
            name = norm_exe(r[field]) if key == 'apps' else pattern(r[field])
            if name in seen:
                raise ValueError(f'Duplicate rule: {name}')
            seen.add(name)
    return cfg


def load():
    return validate(yaml.safe_load(CONFIG.read_text(encoding='utf-8')))


def save(cfg):
    validate(cfg)
    tmp = CONFIG.with_suffix('.yaml.tmp')
    tmp.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding='utf-8')
    os.replace(tmp, CONFIG)


def default_decision(rules):
    """(mode, rule) for hosts without an exact/wildcard match: the `*` rule, else via_warp."""
    for rule in rules:
        if pattern(rule['name']) == '*':
            return rule['mode'], '*'
    return DEFAULT_MODE, None


def default_mode(rules):
    """Mode for hosts without an exact/wildcard match: the `*` rule, else via_warp."""
    return default_decision(rules)[0]


def set_default_mode(rules, mode):
    """Return a copy of domain rules with the default traffic path set to mode.

    The catch-all `*` rule stores a non-default path (`direct`); when the path equals
    DEFAULT_MODE the rule is removed, so configs stay canonical and `validate()` accepts them.
    """
    if mode not in MODES:
        raise ValueError(f'Unknown mode: {mode}')
    out = [dict(rule) for rule in rules if not (isinstance(rule, dict) and rule.get('name') == '*')]
    if mode != DEFAULT_MODE:
        out.append({'name': '*', 'mode': mode})
    return out


def domain_decision(host, rules):
    """(mode, rule) for a host: exact rule wins, then the longest matching wildcard, then default."""
    host = hostname(host)
    matches = []
    catch_all = None
    for rule in rules:
        p = pattern(rule['name'])
        if p == '*':
            catch_all = rule['mode']
            continue
        if p.startswith('*.'):
            if host.endswith('.' + p[2:]):
                matches.append((len(p), p, rule['mode']))
        elif host == p:
            return rule['mode'], p
    if matches:
        _length, p, mode = max(matches)
        return mode, p
    if catch_all is not None:
        return catch_all, '*'
    return DEFAULT_MODE, None


def domain_mode(host, rules):
    return domain_decision(host, rules)[0]


def app_mode(path, apps):
    """Mode of the app rule for an executable path, or None when no rule matches it."""
    if not path:
        return None
    try:
        key = norm_exe(path)
    except (OSError, ValueError, RuntimeError):
        return None
    for rule in apps:
        try:
            if norm_exe(rule['path']) == key:
                return rule['mode']
        except (OSError, ValueError, KeyError, RuntimeError):
            continue
    return None


MAX_APP_ANCESTOR_DEPTH = 16  # how far up the process tree an app rule may be found
APP_CHAIN_LOG = 5            # how many process names to mention in diagnostics


def _exe_label(image):
    return Path(image).name if image else '?'


def app_route(pid, apps, parents=None, images=None):
    """Resolve the app rule for a client PID, walking up its parent chain.

    WebView2/Electron helpers (msedgewebview2.exe and the like) open sockets on behalf of the
    host app, so a rule for app.exe must also cover them. The nearest process with a rule
    (the client itself first, then parent, grandparent...) wins. Dead/unreadable PIDs and
    cycles are skipped. Returns a dict with mode (None when no rule matched), the client pid
    and image, the matched process pid/image/depth and every visited (pid, image) pair.
    `images` is an optional pid -> image lookup used by the tunnel watcher to avoid repeated
    process queries during one scan.
    """
    info = {'mode': None, 'pid': pid if type(pid) is int and pid > 4 else None,
            'image': None, 'rule_pid': None, 'rule_image': None, 'depth': None, 'chain': []}
    if not apps or info['pid'] is None:
        return info
    seen = set()
    current = pid
    for depth in range(MAX_APP_ANCESTOR_DEPTH + 1):
        if current <= 4 or current in seen:
            break
        seen.add(current)
        if images is not None:
            image = images.get(current)
        else:
            image = process_image(current)
        info['chain'].append((current, image))
        if depth == 0:
            info['image'] = image
        mode = app_mode(image, apps) if image else None
        if mode is not None:
            info.update(mode=mode, rule_pid=current, rule_image=image, depth=depth)
            break
        if parents is None:
            parents = process_parents()
            if current not in parents:
                # The owner may have started after the cached snapshot was taken.
                parents = process_parents(fresh=True)
        parent = parents.get(current)
        if not parent or parent == current or parent in seen:
            break
        current = parent
    return info


def read_headers(sock):
    # Read only the header, so TLS bytes are not consumed before relay.
    data = bytearray()
    while not data.endswith(b'\r\n\r\n'):
        part = sock.recv(1)
        if not part or len(data) >= 16384:
            raise ValueError('Incomplete or oversized HTTP header')
        data.extend(part)
    return bytes(data)


def authority(text):
    u = urlsplit('//' + text)
    if not u.hostname or u.username is not None or u.password is not None or u.path or u.query or u.fragment or not u.port:
        raise ValueError('CONNECT requires host:port')
    host = u.hostname
    try:
        socket.inet_pton(socket.AF_INET6, host)
    except OSError:
        host = hostname(host)
    return host, u.port


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise OSError('Unexpected EOF from SOCKS5 proxy')
        data.extend(part)
    return bytes(data)


def socks_connect(host, port, upstream):
    # SOCKS5 no-auth; send DNS names to the proxy rather than resolving locally.
    sock = socket.create_connection((upstream['host'], upstream['port']), timeout=10)
    try:
        sock.sendall(b'\x05\x01\x00')
        if recv_exact(sock, 2) != b'\x05\x00':
            raise OSError('SOCKS5 proxy does not accept no-auth')
        try:
            address = socket.inet_pton(socket.AF_INET, host)
            target = b'\x01' + address
        except OSError:
            try:
                address = socket.inet_pton(socket.AF_INET6, host)
                target = b'\x04' + address
            except OSError:
                address = hostname(host).encode('ascii')
                target = b'\x03' + bytes([len(address)]) + address
        sock.sendall(b'\x05\x01\x00' + target + struct.pack('!H', port))
        version, reply, reserved, atyp = recv_exact(sock, 4)
        if version != 5 or reserved != 0 or reply != 0:
            raise OSError(f'SOCKS5 CONNECT failed (reply {reply})')
        if atyp == 1:
            size = 4
        elif atyp == 4:
            size = 16
        elif atyp == 3:
            size = recv_exact(sock, 1)[0]
        else:
            raise OSError('Invalid SOCKS5 address type')
        recv_exact(sock, size + 2)
        return sock
    except BaseException:
        sock.close()
        raise


def connect(host, port, mode, upstream):
    if mode == 'direct':
        return socket.create_connection((host, port), timeout=10)
    if mode != 'via_warp':
        raise ValueError('Unknown routing mode')
    return socks_connect(host, port, upstream)


def relay(a, b):
    def pump(src, dst):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)
    t = threading.Thread(target=pump, args=(a, b), daemon=True)
    t.start()
    pump(b, a)
    t.join(timeout=2)


class Stats:
    """Thread-safe connection counters exposed through the control channel."""
    FIELDS = ('active', 'total', 'via_warp', 'direct', 'failed')

    def __init__(self):
        self._lock = threading.Lock()
        for name in self.FIELDS:
            setattr(self, name, 0)

    def begin(self, mode):
        with self._lock:
            self.total += 1
            self.active += 1
            if mode == 'via_warp':
                self.via_warp += 1
            elif mode == 'direct':
                self.direct += 1

    def end(self):
        with self._lock:
            self.active = max(0, self.active - 1)

    def fail(self):
        with self._lock:
            self.total += 1
            self.failed += 1

    def snapshot(self):
        with self._lock:
            return {name: getattr(self, name) for name in self.FIELDS}


def is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            pass
    return False


def http_origin(target):
    """Parse an absolute http:// URL into (host, port, netloc, origin_path)."""
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in target):
        raise ValueError('Invalid URL characters')
    u = urlsplit(target)
    if u.scheme.lower() != 'http':
        raise ValueError('Only absolute http:// URLs or CONNECT are supported')
    if u.username is not None or u.password is not None:
        raise ValueError('Proxy URLs with credentials are not supported')
    if not u.hostname:
        raise ValueError('Missing URL host')
    try:
        port = u.port
    except ValueError as exc:
        raise ValueError('Invalid URL port') from exc
    if port is None:
        port = 80
    if not 1 <= port <= 65535:
        raise ValueError('Invalid URL port')
    host = u.hostname
    try:
        if ':' in host:
            socket.inet_pton(socket.AF_INET6, host)
            display = f'[{host}]'
        else:
            socket.inet_pton(socket.AF_INET, host)
            display = host
    except OSError:
        host = hostname(host)
        display = host
    netloc = display if port == 80 else f'{display}:{port}'
    path = u.path or '/'
    if u.query:
        path += '?' + u.query
    if any(c in path for c in '\r\n\x00'):
        raise ValueError('Invalid URL path')
    return host, port, netloc, path


def parse_http_headers(rest):
    """Parse header bytes after the request line; returns (headers, body_kind, body_len, want_continue)."""
    if rest == b'\r\n':
        block = b''
    elif rest.endswith(b'\r\n\r\n'):
        block = rest[:-4]
    else:
        raise ValueError('Incomplete HTTP headers')
    headers = []
    if block:
        for line in block.decode('latin-1').split('\r\n'):
            if not line:
                raise ValueError('Unexpected empty header line')
            if line[0] in ' \t':
                raise ValueError('Folded headers are not supported')
            name, sep, value = line.partition(':')
            if not sep or not name or name != name.strip() or not all(c in _TOKEN_CHARS for c in name):
                raise ValueError('Invalid HTTP header')
            value = value.strip()
            if any(ord(c) < 0x20 and c != '\t' or ord(c) == 0x7f for c in value):
                raise ValueError('Invalid HTTP header value')
            headers.append((name, value))
    transfer = [v for n, v in headers if n.lower() == 'transfer-encoding']
    lengths = [v for n, v in headers if n.lower() == 'content-length']
    body_kind, body_len = None, None
    if transfer:
        codings = [c.strip().lower() for v in transfer for c in v.split(',') if c.strip()]
        if codings != ['chunked']:
            raise ValueError('Unsupported Transfer-Encoding')
        body_kind = 'chunked'
    elif lengths:
        values = [v.strip() for v in lengths]
        if any(not v.isdigit() for v in values) or len(set(values)) != 1:
            raise ValueError('Invalid Content-Length')
        body_kind, body_len = 'length', int(values[0])
    expects = [v.strip().lower() for n, v in headers if n.lower() == 'expect']
    if expects and any(v != '100-continue' for v in expects):
        raise ValueError('Unsupported Expect header')
    return headers, body_kind, body_len, bool(expects)


def build_origin_request(method, path, version, netloc, headers, body_kind, want_continue):
    lines = [f'{method} {path} {version}', f'Host: {netloc}', 'Connection: close']
    for name, value in headers:
        low = name.lower()
        if low in ('host', 'connection', 'proxy-connection', 'proxy-authorization',
                   'keep-alive', 'upgrade', 'te', 'expect'):
            continue
        if low == 'transfer-encoding' and body_kind != 'chunked':
            continue
        if low == 'content-length' and body_kind != 'length':
            continue
        lines.append(f'{name}: {value}')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1')


def _read_line(sock, limit=8192):
    data = bytearray()
    while not data.endswith(b'\r\n'):
        part = sock.recv(1)
        if not part:
            raise OSError('Unexpected EOF while reading request body')
        data.extend(part)
        if len(data) > limit:
            raise ValueError('Oversized chunk line')
    return bytes(data)


class Proxy(socketserver.BaseRequestHandler):
    def _app_route(self):
        """App rule for the local TCP client and its ancestors (policy port only)."""
        apps = self.server.cfg['apps']
        if not apps:
            return None
        try:
            pid = tcp_owner_pid(self.client_address[0], self.client_address[1],
                                self.server.server_address[0], self.server.server_address[1])
        except (OSError, ValueError, TypeError):
            return None
        if not pid:
            return None
        try:
            return app_route(pid, apps)
        except (OSError, ValueError, TypeError):
            return None

    def _listener_tag(self):
        name = 'domains' if self.server.mode == 'policy' else 'apps'
        return f'{name}:{self.server.server_address[1]}'

    def _decision(self, host):
        """Return (mode, details): routing decision plus a short explanation for the log."""
        tag = self._listener_tag()
        if self.server.mode != 'policy':
            return self.server.mode, tag
        info = self._app_route()
        if info is not None and info['mode'] is not None:
            parts = [tag, f'pid={info["pid"]}', f'exe={_exe_label(info["image"])}',
                     f'rule=app:{_exe_label(info["rule_image"])}@{info["depth"]}']
            if info['depth']:
                parts.append('chain=' + '<'.join(_exe_label(img) for _pid, img in info['chain']))
            return info['mode'], ' '.join(parts)
        domains = self.server.cfg['domains']
        if is_ip(host):
            mode, rule = default_decision(domains)
        else:
            mode, rule = domain_decision(host, domains)
        parts = [tag]
        if info is not None:
            parts += [f'pid={info["pid"]}', f'exe={_exe_label(info["image"])}']
            chain = [_exe_label(img) for _pid, img in info['chain'][:APP_CHAIN_LOG]]
            if chain:
                parts.append('chain=' + '<'.join(chain))
        parts.append('rule=' + (f'domain:{rule}' if rule else 'default'))
        return mode, ' '.join(parts)

    def _mode(self, host):
        return self._decision(host)[0]

    def _respond(self, code, reason):
        with contextlib.suppress(OSError):
            self.request.sendall(f'HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'.encode('ascii'))

    def _forward_http(self, method, target, version, rest):
        stats = self.server.stats
        host, port, netloc, path = http_origin(target)
        headers, body_kind, body_len, want_continue = parse_http_headers(rest)
        mode, details = self._decision(host)
        LOG.info('HTTP %s %s:%s %s [%s]', method, host, port, mode, details)
        try:
            remote = connect(host, port, mode, self.server.cfg['upstream'])
        except (OSError, ValueError):
            stats.fail()
            self._respond(502, 'Bad Gateway')
            return
        counted = client_data = False
        with remote:
            try:
                stats.begin(mode)
                counted = True
                remote.sendall(build_origin_request(method, path, version, netloc, headers, body_kind, want_continue))
                self.request.settimeout(300)
                if want_continue:
                    self.request.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')
                    client_data = True
                if body_kind == 'length':
                    left = body_len
                    while left > 0:
                        data = self.request.recv(min(65536, left))
                        if not data:
                            raise OSError('Incomplete request body')
                        remote.sendall(data)
                        left -= len(data)
                elif body_kind == 'chunked':
                    while True:
                        line = _read_line(self.request)
                        remote.sendall(line)
                        size_text = line[:-2].split(b';', 1)[0].strip()
                        try:
                            size = int(size_text, 16)
                        except ValueError as exc:
                            raise ValueError('Invalid chunk size') from exc
                        if size < 0:
                            raise ValueError('Invalid chunk size')
                        if size == 0:
                            while True:
                                trailer = _read_line(self.request)
                                remote.sendall(trailer)
                                if trailer == b'\r\n':
                                    break
                            break
                        left = size
                        while left > 0:
                            data = self.request.recv(min(65536, left))
                            if not data:
                                raise OSError('Incomplete chunk data')
                            remote.sendall(data)
                            left -= len(data)
                        if recv_exact(self.request, 2) != b'\r\n':
                            raise ValueError('Invalid chunk terminator')
                        remote.sendall(b'\r\n')
                self.request.settimeout(300)
                remote.settimeout(300)
                while data := remote.recv(65536):
                    self.request.sendall(data)
                    client_data = True
            except (OSError, ValueError) as exc:
                LOG.warning('Proxy error: %s', exc)
                if not client_data:
                    self._respond(502, 'Bad Gateway')
            finally:
                if counted:
                    stats.end()

    def handle(self):
        self.request.settimeout(15)
        stats = self.server.stats
        try:
            raw = read_headers(self.request)
            first, _, rest = raw.partition(b'\r\n')
            try:
                line = first.decode('ascii').split()
            except UnicodeDecodeError as exc:
                raise ValueError('Invalid request line') from exc
            if len(line) != 3 or line[2] not in ('HTTP/1.0', 'HTTP/1.1'):
                raise ValueError('Unsupported HTTP request')
            method, target, version = line
            if method == 'CONNECT':
                host, port = authority(target)
                mode, details = self._decision(host)
                label = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
                LOG.info('CONNECT %s %s [%s]', label, mode, details)
                try:
                    remote = connect(host, port, mode, self.server.cfg['upstream'])
                except (OSError, ValueError):
                    stats.fail()
                    raise
                with remote:
                    self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                    stats.begin(mode)
                    try:
                        self.request.settimeout(300)
                        remote.settimeout(300)
                        relay(self.request, remote)
                    finally:
                        stats.end()
                return
            if method not in HTTP_METHODS:
                raise ValueError(f'Unsupported HTTP method: {method}')
            self._forward_http(method, target, version, rest)
        except ValueError as exc:
            LOG.warning('Proxy error: %s', exc)
            self._respond(400, 'Bad Request')
        except (OSError, UnicodeError) as exc:
            LOG.warning('Proxy error: %s', exc)
            self._respond(502, 'Bad Gateway')


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != 'nt'


class Server6(Server):
    """IPv6 loopback twin of a listener, so AF_INET6 sockets can reach it as [::1]:port."""
    address_family = socket.AF_INET6

    def server_bind(self):
        with contextlib.suppress(OSError):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class Control(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            msg = json.loads(self.rfile.readline(512))
            if not secrets.compare_digest(str(msg.get('token', '')), self.server.token):
                return
            if msg.get('cmd') not in ('status', 'stop'):
                return
            if msg['cmd'] == 'status':
                payload = json.dumps({**self.server.stats.snapshot(),
                                      'sysproxy': bool(getattr(self.server, 'sysproxy', False))},
                                     separators=(',', ':'))
                self.wfile.write(f'OK {payload}\n'.encode())
                return
            self.wfile.write(b'OK\n')
            self.server.stop_event.set()
        except (OSError, ValueError, TypeError):
            pass


_WINAPI = None


def _winapi():
    """Lazy ctypes bindings for process liveness, loopback TCP owner lookup and image paths."""
    global _WINAPI
    if _WINAPI is None:
        import ctypes
        from ctypes import wintypes
        iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
        get_table = iphlpapi.GetExtendedTcpTable
        get_table.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                              wintypes.ULONG, ctypes.c_int, wintypes.ULONG)
        get_table.restype = wintypes.DWORD
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD,
                                                   wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL
        _WINAPI = (ctypes, wintypes, get_table, k32)
    return _WINAPI


def _pid_alive(pid):
    if type(pid) is not int or pid <= 0:
        return False
    if os.name == 'nt':
        ctypes, wintypes, _get_table, k32 = _winapi()
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied still means the process exists
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def tcp_owner_pid(local_host, local_port, remote_host, remote_port):
    """Owning PID of an IPv4 TCP connection on Windows (client side for loopback)."""
    if os.name != 'nt':
        return None
    try:
        ctypes, wintypes, get_table, _k32 = _winapi()
        local = struct.unpack('<I', socket.inet_aton(local_host))[0]
        remote = struct.unpack('<I', socket.inet_aton(remote_host))[0]
        size = wintypes.DWORD()
        get_table(None, ctypes.byref(size), False, socket.AF_INET, 4, 0)  # TCP_TABLE_OWNER_PID_CONNECTIONS
        if size.value < 4:
            return None
        buf = ctypes.create_string_buffer(size.value + 256)
        cap = wintypes.DWORD(len(buf))
        if get_table(buf, ctypes.byref(cap), False, socket.AF_INET, 4, 0) != 0:
            return None
        raw = buf.raw[:cap.value]
        count = min(struct.unpack_from('<I', raw, 0)[0], (len(raw) - 4) // 24)
        for i in range(count):
            state, laddr, lport, raddr, rport, pid = struct.unpack_from('<IIIIII', raw, 4 + i * 24)
            if (state in (5, 6, 7, 8, 9, 10) and laddr == local and raddr == remote
                    and socket.ntohs(lport & 0xFFFF) == local_port
                    and socket.ntohs(rport & 0xFFFF) == remote_port and pid):
                return pid
    except (OSError, ValueError, struct.error):
        pass
    return None


def process_image(pid):
    """Full image path of a running process (no admin rights), or None."""
    if os.name != 'nt' or type(pid) is not int or pid <= 0:
        return None
    try:
        ctypes, wintypes, _get_table, k32 = _winapi()
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            size = wintypes.DWORD(32768)
            buf = ctypes.create_unicode_buffer(size.value)
            if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return None
            return buf.value or None
        finally:
            k32.CloseHandle(handle)
    except (OSError, ValueError):
        return None


_TOOLHELP = None
_PARENT_CACHE_TTL = 1.0
_PARENTS_CACHE = (0.0, None)
_PARENTS_LOCK = threading.Lock()


def _process_snapshot(details=False):
    """Toolhelp process snapshot: pid -> parent pid, or pid -> (parent pid, exe name)."""
    global _TOOLHELP
    if os.name != 'nt':
        return {}
    try:
        if _TOOLHELP is None:
            ctypes, wintypes, _get_table, k32 = _winapi()

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                            ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_void_p),
                            ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                            ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
                            ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260)]

            k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W))
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W))
            k32.Process32NextW.restype = wintypes.BOOL
            _TOOLHELP = (ctypes, wintypes, k32, PROCESSENTRY32W)
        ctypes, wintypes, k32, PROCESSENTRY32W = _TOOLHELP
        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if not snap or snap == wintypes.HANDLE(-1).value:
            return {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            parents = {}
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                if details:
                    parents[entry.th32ProcessID] = (entry.th32ParentProcessID, entry.szExeFile)
                else:
                    parents[entry.th32ProcessID] = entry.th32ParentProcessID
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
            return parents
        finally:
            k32.CloseHandle(snap)
    except (OSError, ValueError):
        return {}


def process_parents(fresh=False):
    """Cached pid -> parent pid map; one snapshot takes ~5 ms, so reuse it briefly."""
    global _PARENTS_CACHE
    if os.name != 'nt':
        return {}
    now = time.monotonic()
    with _PARENTS_LOCK:
        stamp, parents = _PARENTS_CACHE
        if not fresh and parents is not None and now - stamp < _PARENT_CACHE_TTL:
            return parents
        parents = _process_snapshot()
        _PARENTS_CACHE = (now, parents)
        return parents


SYS_REG_PATH = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
SYS_NAMES = ('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL')


def _sys_read():
    """Read the WinINET proxy values we may touch; [kind, value] or None when absent."""
    import winreg
    values = {name: None for name in SYS_NAMES}
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, SYS_REG_PATH, 0, winreg.KEY_QUERY_VALUE)
    except FileNotFoundError:
        return values
    with key:
        for name in SYS_NAMES:
            try:
                data, kind = winreg.QueryValueEx(key, name)  # winreg returns (value, type)
            except FileNotFoundError:
                continue
            if kind == winreg.REG_DWORD and isinstance(data, int):
                values[name] = [kind, int(data)]
            elif kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(data, str):
                values[name] = [kind, data]
    return values


def _sys_write(values):
    """Write back only the WinINET proxy values we manage (HKCU, no admin needed)."""
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, SYS_REG_PATH, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
        for name in SYS_NAMES:
            entry = values.get(name)
            if entry is None:
                with contextlib.suppress(FileNotFoundError):
                    winreg.DeleteValue(key, name)
            elif entry[0] == winreg.REG_DWORD:
                winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(entry[1]))
            elif entry[0] in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                winreg.SetValueEx(key, name, 0, entry[0], str(entry[1]))


def _notify_wininet():
    if os.name != 'nt':
        return
    try:
        import ctypes
        wininet = ctypes.WinDLL('wininet', use_last_error=True)
        wininet.InternetSetOptionW.argtypes = (ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong)
        wininet.InternetSetOptionW.restype = ctypes.c_int
        wininet.InternetSetOptionW(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def _sys_override(original):
    """Keep the user's bypass list, but never force loopback through the proxy."""
    tokens = [tok.strip() for tok in (original or '').split(';') if tok.strip()]
    tokens = [tok for tok in tokens if tok.lower() != '<-loopback>']
    if not any(tok.lower() in ('<local>', 'localhost', '127.*') for tok in tokens):
        tokens.insert(0, '<local>')
    return ';'.join(tokens)


def system_proxy_backup():
    """Return the backup dict while its owning Warrped process is alive, else None."""
    if not SYS_BACKUP.exists():
        return None
    try:
        data = json.loads(SYS_BACKUP.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and _pid_alive(data.get('pid')) else None


def enable_system_proxy(port):
    """Point WinINET (Edge, Chrome, Firefox 'system proxy') at 127.0.0.1:<port>. Reversible, HKCU only."""
    if os.name != 'nt':
        raise OSError('System proxy is only available on Windows')
    if not 1024 <= port <= 65535:
        raise ValueError('Invalid proxy port')
    if system_proxy_backup() is not None:
        raise ValueError('System proxy is already managed by another Warrped process')
    if SYS_BACKUP.exists():
        recover_system_proxy()
        if SYS_BACKUP.exists():
            raise OSError('Previous system proxy settings could not be restored')
    import winreg
    original = _sys_read()
    proxy = f'127.0.0.1:{port}'
    backup = {'pid': os.getpid(), 'created': time.time(), 'proxy': proxy, 'values': original}
    STATE.mkdir(parents=True, exist_ok=True)
    tmp = SYS_BACKUP.with_name(SYS_BACKUP.name + '.tmp')
    tmp.write_text(json.dumps(backup, ensure_ascii=False), encoding='utf-8')
    os.replace(tmp, SYS_BACKUP)
    current_override = original['ProxyOverride'][1] if original['ProxyOverride'] else ''
    update = dict(original)
    update['ProxyEnable'] = [winreg.REG_DWORD, 1]
    update['ProxyServer'] = [winreg.REG_SZ, proxy]
    update['ProxyOverride'] = [winreg.REG_SZ, _sys_override(current_override)]
    if original['AutoConfigURL'] is not None and original['AutoConfigURL'][1] != '':
        update['AutoConfigURL'] = [winreg.REG_SZ, '']
    try:
        _sys_write(update)
        _notify_wininet()
    except Exception:
        with contextlib.suppress(Exception):
            _sys_write(original)
            _notify_wininet()
        with contextlib.suppress(OSError):
            SYS_BACKUP.unlink(missing_ok=True)
        raise
    LOG.info('System proxy enabled: %s', proxy)


def recover_system_proxy(force=False):
    """Restore WinINET settings saved in sysproxy.json once the owner is gone. Returns True if restored."""
    if os.name != 'nt' or not SYS_BACKUP.exists():
        return False
    try:
        data = json.loads(SYS_BACKUP.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict) and not force and _pid_alive(data.get('pid')):
        return False
    raw = data.get('values') if isinstance(data, dict) else None
    clean = None
    if isinstance(raw, dict):
        clean = {}
        for name in SYS_NAMES:
            entry = raw.get(name)
            if entry is None:
                clean[name] = None
            elif (isinstance(entry, list) and len(entry) == 2 and type(entry[0]) is int
                  and isinstance(entry[1], (str, int)) and type(entry[1]) is not bool):
                clean[name] = entry
            else:
                clean = None
                break
    restored = False
    if clean is not None:
        try:
            if force:
                _sys_write(clean)
                _notify_wininet()
                restored = True
                LOG.info('System proxy restored')
            else:
                current = _sys_read()
                expected = data.get('proxy')
                enable = current['ProxyEnable']
                server = current['ProxyServer']
                ours = (isinstance(expected, str) and enable is not None and enable[1] == 1
                        and server is not None and server[1] == expected)
                if ours:
                    _sys_write(clean)
                    _notify_wininet()
                    restored = True
                    LOG.info('System proxy restored')
                else:
                    LOG.info('System proxy backup is stale; WinINET proxy was changed externally, keeping it')
        except OSError as exc:
            LOG.warning('Could not restore system proxy: %s', exc)
            return False
    with contextlib.suppress(OSError):
        SYS_BACKUP.unlink(missing_ok=True)
    return restored


def release_system_proxy():
    """Restore WinINET settings if the backup belongs to this process."""
    if os.name != 'nt' or not SYS_BACKUP.exists():
        return False
    try:
        data = json.loads(SYS_BACKUP.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict) or data.get('pid') != os.getpid():
        return False
    return recover_system_proxy(force=True)


# Windows autostart: only our own value under HKCU ...\Run, fully reversible.
RUN_REG_PATH = r'Software\Microsoft\Windows\CurrentVersion\Run'
RUN_VALUE = 'Warrped'


def run_value(name=RUN_VALUE, path=RUN_REG_PATH):
    """Return the command stored in HKCU ...\\Run\\<name> (REG_SZ), or None."""
    if os.name != 'nt':
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_QUERY_VALUE) as key:
            data, kind = winreg.QueryValueEx(key, name)  # (value, type)
    except FileNotFoundError:
        return None
    return data if kind == winreg.REG_SZ and isinstance(data, str) else None


def set_run_value(command, name=RUN_VALUE, path=RUN_REG_PATH):
    """Write HKCU ...\\Run\\<name> = command (REG_SZ). No admin rights needed."""
    if os.name != 'nt':
        raise OSError('Autostart is only available on Windows')
    if not isinstance(command, str) or not command.strip():
        raise ValueError('Empty autostart command')
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, command)


def delete_run_value(name=RUN_VALUE, path=RUN_REG_PATH):
    """Remove HKCU ...\\Run\\<name>. Returns True when a value was deleted."""
    if os.name != 'nt':
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
        return True
    except FileNotFoundError:
        return False


def session_alive():
    """True if SESSION belongs to a live process; removes stale or corrupt session files."""
    if not SESSION.exists():
        return False
    try:
        data = json.loads(SESSION.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        # A proxy that is just starting may still be writing the file.
        with contextlib.suppress(OSError):
            if time.time() - SESSION.stat().st_mtime > 2:
                SESSION.unlink(missing_ok=True)
            else:
                return True
        return SESSION.exists()
    if isinstance(data, dict) and _pid_alive(data.get('pid')):
        return True
    with contextlib.suppress(OSError):
        SESSION.unlink(missing_ok=True)
    return False


def apply(cfg, system_proxy=False):
    STATE.mkdir(parents=True, exist_ok=True)
    if session_alive():
        raise ValueError('Proxy is already running (session.json is active). Run rollback first.')
    # Exclusive file prevents two instances; stale files are removed above.
    token = secrets.token_hex(32)
    stats = Stats()
    servers = []
    started = []
    watcher = None
    own_session = False
    try:
        with SESSION.open('x', encoding='utf-8') as f:
            own_session = True
            for key, mode in [('domains', 'policy'), ('apps', 'via_warp')]:
                srv = Server(('127.0.0.1', cfg['listeners'][key]), Proxy)
                srv.cfg, srv.mode, srv.stats = cfg, mode, stats
                servers.append(srv)
                try:
                    # AF_INET6 app sockets cannot use an IPv4 loopback sockaddr, so the
                    # same listener is also exposed on [::1] when IPv6 is available.
                    srv6 = Server6(('::1', srv.server_address[1]), Proxy)
                    srv6.cfg, srv6.mode, srv6.stats = cfg, mode, stats
                    servers.append(srv6)
                except OSError as exc:
                    LOG.warning('IPv6 loopback listener for %s unavailable: %s', key, exc)
            ctl = Server(('127.0.0.1', 0), Control)
            servers.append(ctl)
            ctl.token, ctl.stop_event, ctl.stats = token, threading.Event(), stats
            json.dump({'pid': os.getpid(), 'port': ctl.server_address[1], 'token': token}, f)
        for srv in servers:
            thread = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
            thread.start()
            started.append((srv, thread))
        candidate = TunnelWatcher(cfg, cfg['listeners']['apps'])
        if candidate.available and candidate.write_conf(True):
            watcher = candidate
            watcher.scan_once()
            watcher.start()
            LOG.info('Socket tunnel active on apps listener %s for: %s', cfg['listeners']['apps'],
                     ', '.join(_exe_label(path) for path in watcher.allow) or 'no via_warp apps yet')
        if system_proxy:
            try:
                enable_system_proxy(cfg['listeners']['domains'])
                ctl.sysproxy = True
            except (OSError, ValueError) as exc:
                LOG.warning('System proxy was not enabled: %s', exc)
        LOG.info('Proxy started; Ctrl+C or rollback to stop')
        print('Listening on loopback. Ctrl+C or run rollback in another terminal.')
        ctl.stop_event.wait()
    except KeyboardInterrupt:
        pass
    finally:
        # Disable the tunnel policy first so injected apps stop using the listeners before
        # they go away (they fall back to direct connect immediately).
        if watcher is not None:
            with contextlib.suppress(Exception):
                watcher.stop()
        # Stop serve_forever threads cleanly so the interpreter shuts down quietly.
        for srv, _thread in started:
            with contextlib.suppress(OSError):
                srv.shutdown()
        for _srv, thread in started:
            thread.join(timeout=3)
        for srv in servers:
            srv.server_close()
        if own_session:
            with contextlib.suppress(OSError):
                if release_system_proxy():
                    LOG.info('System proxy restored on stop')
            SESSION.unlink(missing_ok=True)
        LOG.info('Proxy stopped')


def request_status():
    """Ask the running proxy for its pid and counters. Raises OSError/ValueError."""
    data = json.loads(SESSION.read_text(encoding='utf-8'))
    with socket.create_connection(('127.0.0.1', data['port']), timeout=2) as s:
        s.settimeout(2)
        s.sendall((json.dumps({'token': data['token'], 'cmd': 'status'}) + '\n').encode())
        with s.makefile('rb') as f:
            reply = f.readline(4096)
    if not reply.startswith(b'OK'):
        raise OSError('Control request rejected')
    payload = reply[2:].strip().decode('utf-8', 'replace')
    stats = json.loads(payload) if payload else {}
    return {'pid': data.get('pid'), 'stats': stats}


def control(cmd):
    if not SESSION.exists():
        print('Not running (no session file).')
        return
    data = None
    for _ in range(2):
        try:
            data = json.loads(SESSION.read_text(encoding='utf-8'))
            break
        except FileNotFoundError:
            print('Not running (no session file).')
            return
        except (OSError, ValueError):
            time.sleep(0.15)
    if not isinstance(data, dict):
        if session_alive():
            print('Session is starting; try again in a moment.')
            return
        print('Not running (stale session removed).')
        return
    if not _pid_alive(data.get('pid')):
        with contextlib.suppress(OSError):
            SESSION.unlink(missing_ok=True)
        print('Not running (stale session removed).')
        return
    try:
        if cmd == 'status':
            info = request_status()
            st = info['stats']
            if st:
                print(f"Running, PID {info['pid']}. active={st.get('active', 0)} via_warp={st.get('via_warp', 0)} "
                      f"direct={st.get('direct', 0)} failed={st.get('failed', 0)} total={st.get('total', 0)}")
            else:
                print(f"Running, PID {info['pid']}.")
            return
        with socket.create_connection(('127.0.0.1', data['port']), timeout=3) as s:
            s.sendall((json.dumps({'token': data['token'], 'cmd': cmd}) + '\n').encode())
            if not s.recv(32).startswith(b'OK'):
                raise OSError('Control request rejected')
        print('Stop requested.')
    except (OSError, ValueError, KeyError) as exc:
        print(f'Session PID {data.get("pid")} is alive but not responding: {exc}')
        raise SystemExit(1)


def doctor(cfg):
    try:
        with contextlib.closing(socks_connect('www.cloudflare.com', 443, cfg['upstream'])) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname='www.cloudflare.com') as tls:
                tls.sendall(b'GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n')
                response = http.client.HTTPResponse(tls)
                response.begin()
                body = response.read(65536).decode('utf-8', 'replace')
                print('Upstream trace HTTP', response.status)
                lines = [x for x in body.splitlines() if x.startswith('warp=')]
                print('\n'.join(lines) or 'No WARP marker returned.')
                return 0 if response.status == 200 and any(x in ('warp=on', 'warp=plus') for x in lines) else 1
    except (OSError, http.client.HTTPException) as exc:
        print('Upstream CONNECT/trace failed:', exc)
        return 1
    return 0


def trace_via_proxy(proxy_port, host='www.cloudflare.com', timeout=20):
    """Fetch /cdn-cgi/trace through a Warrped CONNECT listener; returns its fields."""
    with socket.create_connection(('127.0.0.1', proxy_port), timeout=timeout) as raw:
        raw.settimeout(timeout)
        raw.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode('ascii'))
        head = read_headers(raw)
        if not head.startswith(b'HTTP/1.1 200'):
            status = head.split(b'\r\n', 1)[0].decode('ascii', 'replace')
            raise OSError(f'local proxy refused CONNECT ({status})')
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f'GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            response = http.client.HTTPResponse(tls)
            response.begin()
            body = response.read(65536).decode('utf-8', 'replace')
            if response.status != 200:
                raise OSError(f'trace returned HTTP {response.status}')
            return dict(line.split('=', 1) for line in body.splitlines() if '=' in line)


def verify(cfg):
    """Check both listeners end-to-end: traffic passes through them and matches the rules."""
    if not session_alive():
        print('Not running (no session file). Start the proxy first.')
        return 1
    host = 'www.cloudflare.com'
    ports = cfg['listeners']
    checks = [('domains', ports['domains'], domain_mode(host, cfg['domains'])),
              ('apps', ports['apps'], 'via_warp')]
    failures = 0
    for label, port, expected in checks:
        try:
            fields = trace_via_proxy(port, host)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            print(f'{label} 127.0.0.1:{port}: FAIL - {exc}')
            failures += 1
            continue
        warp = fields.get('warp', '?')
        ok = (warp in ('on', 'plus')) if expected == 'via_warp' else (warp == 'off')
        print(f'{label} 127.0.0.1:{port}: rule={expected} trace warp={warp} ip={fields.get("ip", "?")} '
              f'{"OK" if ok else "UNEXPECTED"}')
        if not ok:
            failures += 1
    try:
        st = request_status()['stats']
        print(f"counters: via_warp={st.get('via_warp', 0)} direct={st.get('direct', 0)} "
              f"failed={st.get('failed', 0)} total={st.get('total', 0)}")
    except (OSError, ValueError, KeyError):
        pass
    if failures:
        print('Verification failed: rules or WARP mode do not match the observed routes.')
        return 1
    print('Verification OK.')
    return 0


PING_HOST = 'www.gstatic.com'
PING_PATH = '/generate_204'
TRACE_HOST = 'www.cloudflare.com'
TRACE_PATH = '/cdn-cgi/trace'
PING_USER_AGENT = 'Warrped-ping/1.0'
PING_LABEL = {'via_warp': 'Через WARP', 'direct': 'Напрямую'}


def _https_get(opener, host, path, timeout=10):
    """One HTTPS GET on a fresh connection from opener(); returns (status, body, ttfb_ms)."""
    start = time.perf_counter()
    with contextlib.closing(opener()) as raw:
        raw.settimeout(timeout)
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {PING_USER_AGENT}\r\n'
                         'Accept: */*\r\nConnection: close\r\n\r\n').encode('ascii'))
            response = http.client.HTTPResponse(tls)
            response.begin()
            status = response.status
            elapsed = (time.perf_counter() - start) * 1000
            body = response.read(65536)
    return status, body, elapsed


def _ping_route(mode, upstream, timeout=10):
    """Prove the egress route: Cloudflare /cdn-cgi/trace over the same transport as the ping."""
    def opener():
        if mode == 'via_warp':
            return socks_connect(TRACE_HOST, 443, upstream)
        return socket.create_connection((TRACE_HOST, 443), timeout=timeout)

    route = {'ok': False, 'warp': '', 'ip': '', 'colo': '', 'loc': '', 'error': ''}
    try:
        status, body, _ = _https_get(opener, TRACE_HOST, TRACE_PATH, timeout)
        if status != 200:
            route['error'] = f'trace HTTP {status}'
            return route
        fields = dict(line.split('=', 1) for line in body.decode('utf-8', 'replace').splitlines() if '=' in line)
        route.update(warp=fields.get('warp', ''), ip=fields.get('ip', ''), colo=fields.get('colo', ''),
                     loc=fields.get('loc', ''))
        route['ok'] = route['warp'] in ('on', 'plus') if mode == 'via_warp' else route['warp'] == 'off'
    except (OSError, ValueError, http.client.HTTPException) as exc:
        route['error'] = str(exc) or exc.__class__.__name__
    return route


def _ping_arm(mode, upstream, samples, timeout):
    """gstatic generate_204 over one transport + route proof (WARP upstream or direct)."""
    transport = (f'SOCKS5 {upstream.get("host", "127.0.0.1")}:{upstream.get("port", "?")}'
                 if mode == 'via_warp' else 'без прокси')
    arm = {'mode': mode, 'label': PING_LABEL[mode], 'host': PING_HOST, 'path': PING_PATH,
           'url': f'https://{PING_HOST}{PING_PATH}', 'transport': transport, 'http': None, 'bytes': 0,
           'samples': [], 'avg': None, 'min': None, 'ok': False, 'error': '',
           'route': {'ok': False, 'warp': '', 'ip': '', 'colo': '', 'loc': '', 'error': ''}}

    def opener():
        if mode == 'via_warp':
            return socks_connect(PING_HOST, 443, upstream)
        return socket.create_connection((PING_HOST, 443), timeout=timeout)

    for _ in range(samples):
        try:
            status, body, elapsed = _https_get(opener, PING_HOST, PING_PATH, timeout)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            arm['error'] = str(exc) or exc.__class__.__name__
            break
        arm['http'], arm['bytes'] = status, len(body)
        if status != 204 or body:
            arm['error'] = f'generate_204 вернул HTTP {status}, {len(body)} байт'
            break
        arm['samples'].append(round(elapsed, 1))
    if arm['samples']:
        arm['avg'] = round(sum(arm['samples']) / len(arm['samples']), 1)
        arm['min'] = min(arm['samples'])
    arm['route'] = _ping_route(mode, upstream, timeout)
    arm['ok'] = not arm['error'] and len(arm['samples']) == samples and arm['route']['ok']
    return arm


def ping_verdict(arm):
    """Short Russian verdict for one ping arm (shared by CLI and GUI)."""
    route = arm.get('route') or {}
    if arm.get('mode') == 'via_warp':
        if route.get('ok'):
            return 'WARP подтверждён'
        if route.get('error'):
            return 'маршрут не проверен'
        return f"WARP не подтверждён (warp={route.get('warp') or '?'})"
    if route.get('ok'):
        return 'напрямую подтверждено'
    if route.get('error'):
        return 'маршрут не проверен'
    return f"не напрямую (warp={route.get('warp') or '?'})"


def ping_gstatic(cfg, samples=3, timeout=10):
    """Two gstatic ping tests with route proof: via WARP upstream and direct (no proxy).

    Latency is HTTPS time-to-first-byte of /generate_204 on a fresh connection per sample.
    The route is verified separately by Cloudflare trace over the same transport
    (warp=on/plus via WARP SOCKS5, warp=off for the raw direct socket).
    """
    samples = max(1, min(10, int(samples)))
    upstream = cfg.get('upstream') or {}
    if not upstream.get('host') or not upstream.get('port'):
        raise ValueError('В конфигурации нет upstream SOCKS5')
    arms = {mode: _ping_arm(mode, upstream, samples, timeout) for mode in ('via_warp', 'direct')}
    return {'ok': all(a['ok'] for a in arms.values()), 'time': time.strftime('%H:%M:%S'),
            'samples': samples, 'host': PING_HOST, 'url': f'https://{PING_HOST}{PING_PATH}',
            'via_warp': arms['via_warp'], 'direct': arms['direct']}


def ping_cli(cfg, samples=3, as_json=False):
    """Run the two gstatic ping tests; exit code 0 only when both pings and routes are proven.

    --json prints the raw result (always valid JSON, even on failures) for the GUI.
    """
    result = ping_gstatic(cfg, samples)
    if as_json:
        # ASCII-escaped JSON decodes identically under any console/pipe code page.
        print(json.dumps(result))
        return 0 if result['ok'] else 1
    print(f"gstatic {result['url']} · {result['samples']} замера на маршрут")
    for mode in ('via_warp', 'direct'):
        arm = result[mode]
        print(f"  {arm['label']} ({arm['transport']})")
        if arm['samples']:
            times = ' / '.join(f'{x:.1f}' for x in arm['samples'])
            print(f"    пинг: {times} мс · среднее {arm['avg']:.1f} мс · мин {arm['min']:.1f} мс · "
                  f"HTTP {arm['http']} · {arm['bytes']} байт")
        if arm['error']:
            print(f"    ошибка: {arm['error']}")
        route = arm['route']
        if route.get('warp') or route.get('error'):
            print(f"    маршрут: warp={route.get('warp') or '?'} ip={route.get('ip') or '?'} "
                  f"colo={route.get('colo') or '?'} → {ping_verdict(arm)}")
        else:
            print(f"    маршрут: нет данных → {ping_verdict(arm)}")
    print('Ping OK: оба маршрута подтверждены.' if result['ok']
          else 'Ping FAILED: gstatic или маршрут не подтверждены.')
    return 0 if result['ok'] else 1


TUNNEL_CONF = STATE / 'tunnel.conf'
TUNNEL_LOG = STATE / 'tunnel.log'
TUNNEL_INTERVAL = 0.6
TUNNEL_DIR = (Path(sys._MEIPASS) / 'assets' / 'tunnel'
              if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')
              else ROOT / 'assets' / 'tunnel')
_TUNNEL_API = None


def tunnel_dll(arch, folder=None):
    """Path of the bundled tunnel DLL for an architecture ('x64' or 'x86')."""
    return Path(folder or TUNNEL_DIR) / f'warrped_tunnel_{arch}.dll'


def tunnel_available(folder=None):
    """True when a tunnel DLL is bundled for Windows and can be injected."""
    return os.name == 'nt' and any(tunnel_dll(arch, folder).is_file() for arch in ('x64', 'x86'))


TUNNEL_STUB_ENTRY = {'x64': 14, 'x86': 5}


def tunnel_stub(arch, folder=None):
    """Entry-point bootstrap blob for an architecture: (code, stub_offset, entry_len) or None."""
    base = Path(folder) if folder is not None else TUNNEL_DIR
    entry_len = TUNNEL_STUB_ENTRY.get(arch)
    if not entry_len:
        return None
    try:
        code = (base / f'stub_{arch}.bin').read_bytes()
        meta = json.loads((base / f'stub_{arch}.json').read_text(encoding='utf-8'))
        offset = int(meta['stub_offset'])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if meta.get('arch') != arch or not code or not 0 < offset < len(code):
        return None
    return code, offset, entry_len


def tunnel_allow_paths(cfg):
    """Executables whose own app rule is via_warp: the initial tunnel policy allow list."""
    paths, seen = [], set()
    for rule in cfg.get('apps', []):
        if rule.get('mode') != 'via_warp':
            continue
        path = str(rule['path'])
        key = os.path.normcase(path)
        if key not in seen:
            seen.add(key)
            paths.append(path)
    return paths


def write_tunnel_conf(enabled, port, allow=(), log=None, log_all=False, path=None):
    """Atomically write the tunnel policy read by injected DLLs (UTF-8 key=value lines)."""
    target = Path(path) if path is not None else TUNNEL_CONF
    items, seen = [], set()
    for item in allow or ():
        text = str(item)
        if not text:
            continue
        key = os.path.normcase(text)
        if key in seen:
            continue
        seen.add(key)
        items.append(text)
    lines = [f'enabled={1 if enabled else 0}', f'port={int(port) if port else 0}',
             'allow=' + '|'.join(items), f'log={log or ""}', f'log_all={1 if log_all else 0}']
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + '.tmp')
        with tmp.open('w', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join(lines) + '\n')
        os.replace(tmp, target)
        return True
    except OSError as exc:
        LOG.warning('Could not write tunnel policy %s: %s', target, exc)
        return False


def _tunnel_api():
    """Lazy ctypes bindings for DLL injection and suspended process launch."""
    global _TUNNEL_API
    if _TUNNEL_API is None:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [('cb', wintypes.DWORD), ('lpReserved', wintypes.LPWSTR),
                        ('lpDesktop', wintypes.LPWSTR), ('lpTitle', wintypes.LPWSTR),
                        ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
                        ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD),
                        ('dwXCountChars', wintypes.DWORD), ('dwYCountChars', wintypes.DWORD),
                        ('dwFillAttribute', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
                        ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD),
                        ('lpReserved2', wintypes.LPBYTE), ('hStdInput', wintypes.HANDLE),
                        ('hStdOutput', wintypes.HANDLE), ('hStdError', wintypes.HANDLE)]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE),
                        ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD)]

        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD),
                        ('th32ProcessID', wintypes.DWORD), ('GlblcntUsage', wintypes.DWORD),
                        ('ProccntUsage', wintypes.DWORD), ('modBaseAddr', ctypes.c_void_p),
                        ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HMODULE),
                        ('szModule', wintypes.WCHAR * 256), ('szExePath', wintypes.WCHAR * 260)]

        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL
        k32.VirtualAllocEx.argtypes = (wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                       wintypes.DWORD, wintypes.DWORD)
        k32.VirtualAllocEx.restype = wintypes.LPVOID
        k32.VirtualFreeEx.argtypes = (wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD)
        k32.VirtualFreeEx.restype = wintypes.BOOL
        k32.WriteProcessMemory.argtypes = (wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
        k32.WriteProcessMemory.restype = wintypes.BOOL
        k32.ReadProcessMemory.argtypes = (wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID,
                                          ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
        k32.ReadProcessMemory.restype = wintypes.BOOL
        k32.CreateRemoteThread.argtypes = (wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                           wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
                                           wintypes.LPDWORD)
        k32.CreateRemoteThread.restype = wintypes.HANDLE
        k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.GetExitCodeThread.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.GetExitCodeThread.restype = wintypes.BOOL
        k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Module32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W))
        k32.Module32FirstW.restype = wintypes.BOOL
        k32.Module32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W))
        k32.Module32NextW.restype = wintypes.BOOL
        k32.GetProcessTimes.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                        ctypes.POINTER(wintypes.FILETIME),
                                        ctypes.POINTER(wintypes.FILETIME),
                                        ctypes.POINTER(wintypes.FILETIME))
        k32.GetProcessTimes.restype = wintypes.BOOL
        k32.IsWow64Process.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL))
        k32.IsWow64Process.restype = wintypes.BOOL
        try:
            k32.IsWow64Process2.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT),
                                            ctypes.POINTER(wintypes.USHORT))
            k32.IsWow64Process2.restype = wintypes.BOOL
        except AttributeError:
            pass
        k32.CreateProcessW.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID,
                                       wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD,
                                       wintypes.LPVOID, wintypes.LPCWSTR,
                                       ctypes.POINTER(STARTUPINFOW),
                                       ctypes.POINTER(PROCESS_INFORMATION))
        k32.CreateProcessW.restype = wintypes.BOOL
        k32.ResumeThread.argtypes = (wintypes.HANDLE,)
        k32.ResumeThread.restype = wintypes.DWORD
        k32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.VirtualProtectEx.argtypes = (wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
        k32.VirtualProtectEx.restype = wintypes.BOOL
        k32.VirtualQueryEx.argtypes = (wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_void_p,
                                       ctypes.c_size_t)
        k32.VirtualQueryEx.restype = ctypes.c_size_t
        k32.WaitForMultipleObjects.argtypes = (wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
                                               wintypes.BOOL, wintypes.DWORD)
        k32.WaitForMultipleObjects.restype = wintypes.DWORD
        k32.CreateEventW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL,
                                     wintypes.LPCWSTR)
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.ResetEvent.argtypes = (wintypes.HANDLE,)
        k32.ResetEvent.restype = wintypes.BOOL
        _TUNNEL_API = (ctypes, wintypes, k32, STARTUPINFOW, PROCESS_INFORMATION, MODULEENTRY32W)
    return _TUNNEL_API


def _process_create_time(k32, ctypes, wintypes, handle):
    created, exited = wintypes.FILETIME(), wintypes.FILETIME()
    kernel, user = wintypes.FILETIME(), wintypes.FILETIME()
    if not k32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                               ctypes.byref(kernel), ctypes.byref(user)):
        return None
    return (created.dwHighDateTime << 32) | created.dwLowDateTime


def process_create_time(pid):
    """Creation timestamp of a process (used to notice PID reuse)."""
    if os.name != 'nt' or type(pid) is not int or pid <= 4:
        return None
    try:
        ctypes, wintypes, k32 = _tunnel_api()[:3]
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            return _process_create_time(k32, ctypes, wintypes, handle)
        finally:
            k32.CloseHandle(handle)
    except (OSError, ValueError):
        return None


def _process_arch(ctypes, wintypes, k32, handle):
    """'x64' or 'x86' for a process handle, or None when it cannot be injected."""
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        return 'x86'
    if hasattr(k32, 'IsWow64Process2'):
        process_machine, native = wintypes.USHORT(0), wintypes.USHORT(0)
        if k32.IsWow64Process2(handle, ctypes.byref(process_machine), ctypes.byref(native)):
            machine = native.value if process_machine.value == 0 else process_machine.value
            return {0x8664: 'x64', 0x014C: 'x86'}.get(machine)
    wow = wintypes.BOOL(0)
    if k32.IsWow64Process(handle, ctypes.byref(wow)):
        return 'x86' if wow.value else 'x64'
    return None


def _remote_module_base(pid, module_name):
    """Base address of a module loaded in another process, via a module snapshot."""
    ctypes, wintypes, k32, _si, _pi, MODULEENTRY32W = _tunnel_api()
    snap = k32.CreateToolhelp32Snapshot(0x00000008 | 0x00000010, pid)  # MODULE | MODULE32
    if not snap or snap == wintypes.HANDLE(-1).value:
        return None
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        ok = k32.Module32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szModule.lower() == module_name.lower():
                return entry.modBaseAddr or None
            ok = k32.Module32NextW(snap, ctypes.byref(entry))
        return None
    finally:
        k32.CloseHandle(snap)


def _remote_export(handle, pid, module_name, export_name, depth=0):
    """Address of an exported function in another process (works for x64 and WOW64 targets).

    The injector's own GetProcAddress is useless for a 32-bit target, so the export table of
    the target's kernel32 is read through ReadProcessMemory. Forwarded exports are followed.
    """
    if depth > 4:
        return None
    ctypes, _wintypes, k32 = _tunnel_api()[:3]
    base = _remote_module_base(pid, module_name)
    if not base:
        return None

    def read(addr, size):
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
            return None
        if got.value < 8 and size >= 8:
            return None
        return buf.raw[:got.value]

    dos = read(base, 64)
    if not dos or len(dos) < 64:
        return None
    e_lfanew = struct.unpack_from('<I', dos, 0x3C)[0]
    nt = read(base + e_lfanew, 160)
    if not nt or len(nt) < 144 or nt[:4] != b'PE\0\0':
        return None
    magic = struct.unpack_from('<H', nt, 24)[0]
    if magic == 0x20B:      # PE32+
        dd_off = 24 + 112
    elif magic == 0x10B:    # PE32
        dd_off = 24 + 96
    else:
        return None
    exp_rva, exp_size = struct.unpack_from('<II', nt, dd_off)
    if not exp_rva or not exp_size:
        return None
    exp = read(base + exp_rva, 40)
    if not exp or len(exp) < 40:
        return None
    num_names = struct.unpack_from('<I', exp, 24)[0]
    addr_funcs = struct.unpack_from('<I', exp, 28)[0]
    addr_names = struct.unpack_from('<I', exp, 32)[0]
    addr_ords = struct.unpack_from('<I', exp, 36)[0]
    if not num_names or num_names > 65536:
        return None
    names = read(base + addr_names, num_names * 4)
    if not names or len(names) < num_names * 4:
        return None
    target = export_name.encode('ascii')
    for i in range(num_names):
        rva = struct.unpack_from('<I', names, i * 4)[0]
        if not rva:
            continue
        raw = read(base + rva, 64)
        if not raw or raw.split(b'\0', 1)[0] != target:
            continue
        ord_raw = read(base + addr_ords + i * 2, 2)
        if not ord_raw or len(ord_raw) < 2:
            return None
        func_raw = struct.unpack_from('<H', ord_raw, 0)[0]
        rva_raw = read(base + addr_funcs + func_raw * 4, 4)
        if not rva_raw or len(rva_raw) < 4:
            return None
        func_rva = struct.unpack_from('<I', rva_raw, 0)[0]
        if not func_rva:
            return None
        if exp_rva <= func_rva < exp_rva + exp_size:
            # Forwarded export ("KERNELBASE.LoadLibraryW"): follow it in the target.
            raw_fwd = read(base + func_rva, 128)
            if not raw_fwd:
                return None
            fwd = raw_fwd.split(b'\0', 1)[0].decode('ascii', 'replace')
            if '.' not in fwd:
                return None
            mod, fn = fwd.split('.', 1)
            if not mod.lower().endswith('.dll'):
                mod += '.dll'
            return _remote_export(handle, pid, mod, fn, depth + 1)
        return base + func_rva
    return None


def _module_loaded(pid, module_name):
    return bool(_remote_module_base(pid, module_name))


def inject_tunnel(pid, folder=None, timeout_ms=5000):
    """Inject the arch-matched tunnel DLL into a running process.

    Returns the process creation time on success, None otherwise (protected process,
    unsupported architecture, missing DLL, timeout). Never raises.
    """
    if os.name != 'nt' or type(pid) is not int or pid <= 4 or pid == os.getpid():
        return None
    try:
        ctypes, wintypes, k32 = _tunnel_api()[:3]
        access = 0x0002 | 0x0400 | 0x0008 | 0x0020 | 0x0010 | 0x100000
        handle = k32.OpenProcess(access, False, pid)
        if not handle:
            return None
        try:
            created = _process_create_time(k32, ctypes, wintypes, handle)
            arch = _process_arch(ctypes, wintypes, k32, handle)
            if not arch:
                return None
            dll = tunnel_dll(arch, folder)
            if not dll.is_file():
                return None
            if _remote_module_base(pid, dll.name):
                # Already injected (by launch() or an earlier scan): nothing to do, but
                # the process still counts as injected.
                return created if created is not None else 0
            load_lib = _remote_export(handle, pid, 'kernel32.dll', 'LoadLibraryW')
            if not load_lib:
                return None
            data = str(dll).encode('utf-16-le') + b'\0'
            size = len(data)
            mem = k32.VirtualAllocEx(handle, None, size, 0x3000, 0x04)  # COMMIT|RESERVE, RW
            if not mem:
                return None
            ok = False
            try:
                written = ctypes.c_size_t(0)
                if k32.WriteProcessMemory(handle, mem, data, size, ctypes.byref(written)) \
                        and written.value == size:
                    event = None
                    if hasattr(k32, 'CreateEventW'):
                        k32.CreateEventW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL,
                                                     wintypes.LPCWSTR)
                        k32.CreateEventW.restype = wintypes.HANDLE
                        k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
                        k32.WaitForSingleObject.restype = wintypes.DWORD
                        event_name = f'Local\\WarrpedTunnelReady_{pid}'
                        event = k32.CreateEventW(None, True, False, event_name)
                    thread = k32.CreateRemoteThread(handle, None, 0, ctypes.c_void_p(load_lib),
                                                    mem, 0, None)
                    if thread:
                        try:
                            waited = k32.WaitForSingleObject(thread, timeout_ms)
                            code = wintypes.DWORD(0)
                            k32.GetExitCodeThread(thread, ctypes.byref(code))
                            ok = waited == 0 and (code.value != 0 or _module_loaded(pid, dll.name))
                            if ok and event:
                                # Wait until the DLL worker thread has patched the IAT, so a
                                # suspended process resumes with the hook already installed.
                                k32.WaitForSingleObject(event, timeout_ms)
                        finally:
                            k32.CloseHandle(thread)
                    if event:
                        k32.CloseHandle(event)
            finally:
                k32.VirtualFreeEx(handle, mem, 0, 0x8000)  # MEM_RELEASE
            return (created if created is not None else 0) if ok else None
        finally:
            k32.CloseHandle(handle)
    except (OSError, ValueError, AttributeError, struct.error):
        return None


class TunnelWatcher(threading.Thread):
    """Injects the tunnel DLL into via_warp apps and keeps the policy file current.

    The DLL itself checks tunnel.conf on every connect: while the policy is enabled and
    lists the process executable, raw TCP connect() calls go through Warrped's apps
    listener; otherwise they fall back to a direct connect. That makes rule changes and
    proxy shutdown effective immediately for already-injected processes.
    """

    def __init__(self, cfg, port, folder=None, conf_path=None, log_path=None, interval=TUNNEL_INTERVAL):
        super().__init__(name='warrped-tunnel', daemon=True)
        self.cfg = {'apps': [dict(rule) for rule in cfg.get('apps', [])]}
        self.port = int(port)
        self.folder = Path(folder) if folder is not None else TUNNEL_DIR
        self.conf_path = Path(conf_path) if conf_path is not None else TUNNEL_CONF
        self.log_path = str(log_path) if log_path is not None else str(TUNNEL_LOG)
        self.interval = interval
        self.stop_event = threading.Event()
        self.allow = tunnel_allow_paths(cfg)
        self.allow_keys = {os.path.normcase(path) for path in self.allow}
        self.injected = {}
        self.skipped = set()
        self.available = os.name == 'nt' and any(tunnel_dll(arch, self.folder).is_file()
                                                 for arch in ('x64', 'x86'))

    def write_conf(self, enabled=True):
        return write_tunnel_conf(enabled, self.port, self.allow, log=self.log_path,
                                 log_all=True, path=self.conf_path)

    def add_allow(self, image):
        key = os.path.normcase(str(image))
        if key in self.allow_keys:
            return False
        self.allow.append(str(image))
        self.allow_keys.add(key)
        return True

    def _candidates(self, detailed, apps):
        """PIDs that need a full image lookup: rule-named exes plus their ancestor chains.

        The Toolhelp snapshot already carries every exe file name, so a first pass over the
        parent links rules out almost all processes without opening them; process_image()
        then runs only for the handful of candidates (and their ancestors, which app_route()
        looks up in the same images map).
        """
        wanted = set()
        for rule in apps:
            try:
                wanted.add(Path(str(rule['path'])).name.lower())
            except (KeyError, TypeError, ValueError):
                continue
        if not wanted:
            return set()
        memo = {}

        def matches(pid):
            if pid in memo:
                return memo[pid]
            trail, current, result = [], pid, False
            for _ in range(MAX_APP_ANCESTOR_DEPTH + 1):
                if current <= 4:
                    break
                if current in memo:
                    result = memo[current]
                    break
                item = detailed.get(current)
                if item is None:
                    break
                if item[1].lower() in wanted:
                    result = True
                    break
                trail.append(current)
                parent = item[0]
                if not parent or parent == current:
                    break
                current = parent
            memo[pid] = result
            for seen in trail:
                memo[seen] = result
            return result

        needed = set()
        for pid in detailed:
            if pid <= 4 or pid == os.getpid() or not matches(pid):
                continue
            current, depth = pid, 0
            while current > 4 and current not in needed and depth <= MAX_APP_ANCESTOR_DEPTH:
                needed.add(current)
                current = detailed.get(current, (0, ''))[0]
                depth += 1
        return needed

    def scan_once(self, snapshot=None, images=None):
        """One scan: inject into matching processes, return PIDs injected by this call."""
        apps = self.cfg.get('apps') or []
        if not apps:
            return []
        candidates = None
        if snapshot is None:
            detailed = _process_snapshot(details=True)
            snapshot = {pid: item[0] for pid, item in detailed.items()}
            if snapshot and images is None:
                candidates = self._candidates(detailed, apps)
        if not snapshot:
            return []
        if images is None:
            images = {pid: process_image(pid)
                      for pid in (candidates if candidates is not None else snapshot)}
        for pid in list(self.injected):
            if pid not in snapshot:
                self.injected.pop(pid, None)
                continue
            seen = process_create_time(pid)
            known = self.injected[pid]
            if seen is not None and known and seen != known:
                self.injected.pop(pid, None)
        self.skipped = {pid for pid in self.skipped if pid in snapshot}
        added = []
        for pid in (candidates if candidates is not None else snapshot):
            if pid <= 4 or pid == os.getpid() or pid in self.injected or pid in self.skipped:
                continue
            info = app_route(pid, apps, parents=snapshot, images=images)
            if info['mode'] != 'via_warp' or not info['image']:
                continue
            if self.add_allow(info['image']):
                self.write_conf(True)
            created = inject_tunnel(pid, self.folder)
            if created is None:
                self.skipped.add(pid)
                LOG.debug('Tunnel injection skipped pid=%s exe=%s', pid, _exe_label(info['image']))
                continue
            self.injected[pid] = created
            added.append(pid)
            LOG.info('Tunnel injected pid=%s exe=%s rule=app:%s@%s', pid, _exe_label(info['image']),
                     _exe_label(info['rule_image']), info['depth'])
        return added

    def run(self):
        while not self.stop_event.is_set():
            try:
                self.scan_once()
            except Exception:  # noqa: BLE001 - keep watching even if one scan hits an odd process
                LOG.exception('Tunnel scan failed')
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
        if self.is_alive():
            self.join(timeout=3)
        self.write_conf(False)


def _env_block(env):
    """CreateProcessW environment block: sorted key=value pairs, double NUL terminated."""
    items = sorted(env.items(), key=lambda pair: pair[0].upper())
    return ''.join(f'{key}={value}\0' for key, value in items) + '\0'


_TUNNEL_MBI = None
_TUNNEL_NTDLL = None


def _tunnel_mbi_class(ctypes, wintypes):
    global _TUNNEL_MBI
    if _TUNNEL_MBI is None:
        class MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                        ('AllocationProtect', wintypes.DWORD), ('RegionSize', ctypes.c_size_t),
                        ('State', wintypes.DWORD), ('Protect', wintypes.DWORD),
                        ('Type', wintypes.DWORD)]
        _TUNNEL_MBI = MEMORY_BASIC_INFORMATION
    return _TUNNEL_MBI


def _tunnel_ntdll():
    global _TUNNEL_NTDLL
    if _TUNNEL_NTDLL is None:
        ctypes, wintypes, _k32 = _tunnel_api()[:3]
        ntdll = ctypes.WinDLL('ntdll')
        ntdll.NtQueryInformationProcess.argtypes = (
            wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG))
        ntdll.NtQueryInformationProcess.restype = ctypes.c_long
        _TUNNEL_NTDLL = ntdll
    return _TUNNEL_NTDLL


def _remote_read(k32, ctypes, handle, addr, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
        return None
    return buf.raw if got.value == size else None


def _remote_write(k32, ctypes, handle, addr, data):
    written = ctypes.c_size_t(0)
    if not k32.WriteProcessMemory(handle, ctypes.c_void_p(addr), data, len(data),
                                  ctypes.byref(written)):
        return False
    return written.value == len(data)


def _remote_entry_state(k32, ctypes, wintypes, handle, arch, entry_len):
    """Image base, entry point bytes and page protection of a freshly created process."""
    ntdll = _tunnel_ntdll()
    retlen = wintypes.ULONG(0)
    if arch == 'x64':
        pbi = (ctypes.c_void_p * 6)()
        status = ntdll.NtQueryInformationProcess(handle, 0, ctypes.addressof(pbi),
                                                 ctypes.sizeof(pbi), ctypes.byref(retlen))
        if status != 0 or not pbi[1]:
            return None
        raw = _remote_read(k32, ctypes, handle, pbi[1] + 0x10, 8)
        if raw is None:
            return None
        image_base = struct.unpack('<Q', raw)[0]
    else:
        peb32 = ctypes.c_size_t(0)
        status = ntdll.NtQueryInformationProcess(handle, 26, ctypes.addressof(peb32),
                                                 ctypes.sizeof(peb32), ctypes.byref(retlen))
        if status != 0 or not peb32.value:
            return None
        raw = _remote_read(k32, ctypes, handle, peb32.value + 0x08, 4)
        if raw is None:
            return None
        image_base = struct.unpack('<I', raw)[0]
    if not image_base:
        return None
    dos = _remote_read(k32, ctypes, handle, image_base, 0x40)
    if not dos or dos[:2] != b'MZ':
        return None
    e_lfanew = struct.unpack_from('<I', dos, 0x3C)[0]
    nt = _remote_read(k32, ctypes, handle, image_base + e_lfanew, 0x100)
    if not nt or len(nt) < 0x40 or nt[:4] != b'PE\0\0':
        return None
    magic = struct.unpack_from('<H', nt, 24)[0]
    if (arch == 'x64' and magic != 0x20B) or (arch == 'x86' and magic != 0x10B):
        return None
    entry_rva = struct.unpack_from('<I', nt, 24 + 16)[0]
    if not entry_rva:
        return None
    entry = image_base + entry_rva
    original = _remote_read(k32, ctypes, handle, entry, entry_len)
    if original is None or not any(original):
        return None
    protect = 0x20  # PAGE_EXECUTE_READ
    mbi = _tunnel_mbi_class(ctypes, wintypes)()
    if k32.VirtualQueryEx(handle, ctypes.c_void_p(entry), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        aligned = entry & ~0xFFF
        valid = mbi.Protect in (0x02, 0x04, 0x06, 0x08, 0x10, 0x20, 0x40, 0x80)
        if valid and ((mbi.BaseAddress or 0) & ~0xFFF) == aligned and mbi.RegionSize:
            protect = mbi.Protect
    return {'image_base': image_base, 'entry': entry, 'original': original, 'protect': protect}


def _build_stub_blob(arch, base, state, dll, event_name, code, stub_offset):
    """Remote layout: thunk, stub code, StubParams, strings; all pointers are absolute."""
    x64 = arch == 'x64'
    thunk_len = 22 if x64 else 11
    params_off = (thunk_len + len(code) + 15) & ~15
    params_size = 96 if x64 else 64
    entries = (
        ('dll_path', str(dll), True),
        ('kernelbase_name', 'kernelbase.dll', True),
        ('load_library_name', 'LoadLibraryW', False),
        ('open_event_name', 'OpenEventW', False),
        ('wait_name', 'WaitForSingleObject', False),
        ('vprotect_name', 'VirtualProtect', False),
        ('event_name', event_name, True),
    )
    addresses, strings = {}, bytearray()
    cursor = params_off + params_size
    for key, text, wide in entries:
        raw = (text.encode('utf-16-le') + b'\0\0') if wide else (text.encode('ascii') + b'\0')
        addresses[key] = base + cursor + len(strings)
        strings += raw
    blob = bytearray(cursor + len(strings))
    stub_addr = base + thunk_len + stub_offset
    if x64:
        blob[:thunk_len] = (b'\x48\xb9' + struct.pack('<Q', base + params_off) +
                            b'\x48\xb8' + struct.pack('<Q', stub_addr) + b'\xff\xe0')
    else:
        # __stdcall stub(StubParams*): push arg; call stub (which does ret 4); ret to the OS.
        blob[:thunk_len] = (b'\x68' + struct.pack('<I', base + params_off) +
                            b'\xe8' + struct.pack('<i', stub_addr - (base + 10)) + b'\xc3')
    args = (state['entry'], addresses['dll_path'], addresses['kernelbase_name'],
            addresses['load_library_name'], addresses['open_event_name'],
            addresses['wait_name'], addresses['vprotect_name'], addresses['event_name'],
            state['protect'], len(state['original']), state['original'].ljust(24, b'\0'))
    fmt = '<QQQQQQQQII24s' if x64 else '<IIIIIIIIII24s'
    params = struct.pack(fmt, *args)
    if len(params) != params_size:
        raise ValueError('unexpected StubParams size')
    blob[thunk_len:thunk_len + len(code)] = code
    blob[params_off:params_off + params_size] = params
    blob[params_off + params_size:] = strings
    return bytes(blob)


def _restore_entry(k32, ctypes, wintypes, handle, state, entry_len):
    old = wintypes.DWORD(0)
    if k32.VirtualProtectEx(handle, ctypes.c_void_p(state['entry']), entry_len, 0x40,
                            ctypes.byref(old)):
        _remote_write(k32, ctypes, handle, state['entry'], state['original'])
        k32.VirtualProtectEx(handle, ctypes.c_void_p(state['entry']), entry_len,
                             state['protect'], ctypes.byref(old))


def _arm_suspended_tunnel(handle, pid, folder=None):
    """Patch a suspended process's entry point so it loads the tunnel DLL before its code runs.

    Returns a state dict (event, payload, ...) or None. The caller resumes the main thread,
    waits for the ready event, and frees the payload once the process has exited.
    """
    ctypes, wintypes, k32 = _tunnel_api()[:3]
    event = payload = None
    entry_writable = armed = False
    try:
        arch = _process_arch(ctypes, wintypes, k32, handle)
        if not arch:
            return None
        dll = tunnel_dll(arch, folder)
        stub = tunnel_stub(arch, folder)
        if not dll.is_file() or stub is None:
            return None
        code, stub_offset, entry_len = stub
        state = _remote_entry_state(k32, ctypes, wintypes, handle, arch, entry_len)
        if state is None:
            return None
        event_name = f'Local\\WarrpedTunnelReady_{pid}'
        event = k32.CreateEventW(None, True, False, event_name)
        if not event:
            return None
        k32.ResetEvent(event)
        probe_blob = _build_stub_blob(arch, 0, state, dll, event_name, code, stub_offset)
        payload = k32.VirtualAllocEx(handle, None, len(probe_blob), 0x3000, 0x04)
        if not payload:
            return None
        blob = _build_stub_blob(arch, payload, state, dll, event_name, code, stub_offset)
        if len(blob) != len(probe_blob) or not _remote_write(k32, ctypes, handle, payload, blob):
            return None
        old = wintypes.DWORD(0)
        if not k32.VirtualProtectEx(handle, ctypes.c_void_p(payload), len(blob), 0x20,
                                    ctypes.byref(old)):
            return None
        if not k32.VirtualProtectEx(handle, ctypes.c_void_p(state['entry']), entry_len, 0x40,
                                    ctypes.byref(old)):
            return None
        entry_writable = True
        if arch == 'x64':
            jump = b'\xff\x25\x00\x00\x00\x00' + struct.pack('<Q', payload)
        else:
            rel = payload - (state['entry'] + 5)
            if not -0x80000000 <= rel <= 0x7FFFFFFF:
                return None
            jump = b'\xe9' + struct.pack('<i', rel)
        if not _remote_write(k32, ctypes, handle, state['entry'], jump):
            return None
        armed = True
        return {'arch': arch, 'entry': state['entry'], 'entry_len': entry_len,
                'protect': state['protect'], 'original': state['original'],
                'payload': payload, 'event': event, 'event_name': event_name, 'dll': str(dll)}
    except (OSError, ValueError, AttributeError, struct.error):
        return None
    finally:
        if not armed:
            if entry_writable:
                _restore_entry(k32, ctypes, wintypes, handle, state, entry_len)
            if payload:
                k32.VirtualFreeEx(handle, ctypes.c_void_p(payload), 0, 0x8000)
            if event:
                k32.CloseHandle(event)


def spawn_tunneled(argv, env, folder=None, timeout_ms=5000):
    """Start argv suspended, arm the tunnel bootstrap, resume and wait for the exit code.

    The entry point is redirected to a small bootstrap stub that loads the tunnel DLL and
    waits until the IAT patch is in place, so even the very first connect() is hooked. If
    the bootstrap cannot be armed, the process still starts and a best-effort injection is
    tried once the loader has initialized. Raises OSError only when CreateProcessW or
    ResumeThread fails before the process could run.
    """
    ctypes, wintypes, k32, STARTUPINFOW, PROCESS_INFORMATION, _me = _tunnel_api()
    cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
    block = ctypes.create_unicode_buffer(_env_block(env))
    startup = STARTUPINFOW()
    startup.cb = ctypes.sizeof(STARTUPINFOW)
    info = PROCESS_INFORMATION()
    flags = 0x00000004 | 0x00000400  # CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
    ok = k32.CreateProcessW(str(argv[0]), cmdline, None, None, False, flags,
                            ctypes.cast(block, ctypes.c_void_p), None,
                            ctypes.byref(startup), ctypes.byref(info))
    if not ok:
        raise OSError(ctypes.get_last_error(), 'CreateProcessW failed')
    pid = info.dwProcessId
    armed = _arm_suspended_tunnel(info.hProcess, pid, folder)
    try:
        if k32.ResumeThread(info.hThread) == 0xFFFFFFFF:
            err = ctypes.get_last_error()
            if armed:
                _restore_entry(k32, ctypes, wintypes, info.hProcess, armed, armed['entry_len'])
                k32.VirtualFreeEx(info.hProcess, ctypes.c_void_p(armed['payload']), 0, 0x8000)
                k32.CloseHandle(armed['event'])
                armed = None
            k32.TerminateProcess(info.hProcess, 1)
            raise OSError(err, 'ResumeThread failed')
        if armed:
            handles = (wintypes.HANDLE * 2)(armed['event'], info.hProcess)
            wait = k32.WaitForMultipleObjects(2, handles, False, timeout_ms)
            if wait == 0:
                LOG.info('Tunnel DLL injected into pid=%s before entry', pid)
            elif wait == 1:
                LOG.warning('Process pid=%s exited before the tunnel handshake', pid)
            else:
                LOG.warning('Tunnel handshake timed out for pid=%s; continuing', pid)
        else:
            LOG.warning('Tunnel bootstrap unavailable for pid=%s; trying injection after start', pid)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and k32.WaitForSingleObject(info.hProcess, 0) != 0:
                if _remote_module_base(pid, 'kernel32.dll'):
                    break
                time.sleep(0.02)
            if k32.WaitForSingleObject(info.hProcess, 0) != 0:
                if inject_tunnel(pid, folder) is not None:
                    LOG.info('Tunnel DLL injected into pid=%s after start', pid)
                else:
                    LOG.warning('Tunnel DLL was not injected into pid=%s; continuing without it', pid)
        k32.WaitForSingleObject(info.hProcess, 0xFFFFFFFF)
        code = wintypes.DWORD(0)
        k32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        if armed:
            # Safe to release only once the process has exited: the stub uses the payload
            # until it transfers control to the real entry point right after the handshake.
            if k32.WaitForSingleObject(info.hProcess, 0) == 0:
                k32.VirtualFreeEx(info.hProcess, ctypes.c_void_p(armed['payload']), 0, 0x8000)
            k32.CloseHandle(armed['event'])
        k32.CloseHandle(info.hThread)
        k32.CloseHandle(info.hProcess)


WEBVIEW2_ENV = 'WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS'
_CHROMIUM_SNAPSHOTS = frozenset({'v8_context_snapshot.bin', 'snapshot_blob.bin'})


def chromium_kind(path):
    """'cef', 'electron' or 'chromium' when the exe bundles a Chromium runtime beside it, else None."""
    try:
        folder = Path(path).resolve().parent
        names = {entry.name.lower() for entry in folder.iterdir()}
    except (OSError, ValueError):
        return None
    if 'libcef.dll' in names:
        return 'cef'
    if 'resources.pak' in names and not _CHROMIUM_SNAPSHOTS.isdisjoint(names):
        return 'electron'
    if not {'chrome_elf.dll', 'msedge_elf.dll'}.isdisjoint(names) or \
            {'chrome_100_percent.pak', 'icudtl.dat'} <= names:
        return 'chromium'
    return None


def launch(cfg, path, args):
    resolved = Path(path).resolve()
    if not resolved.is_file() or resolved.suffix.lower() != '.exe':
        raise ValueError('Provide an existing executable .exe')
    mode = app_mode(resolved, cfg['apps'])
    env = os.environ.copy()
    for key in list(env):
        if key.lower() in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', WEBVIEW2_ENV.lower()):
            del env[key]
    argv = [str(resolved), *args]
    if mode == 'via_warp':
        proxy = f'http://127.0.0.1:{cfg["listeners"]["apps"]}'
        env.update(HTTP_PROXY=proxy, HTTPS_PROXY=proxy)
        browser_arg = f'--proxy-server={proxy}'
    elif mode is None:
        proxy = f'http://127.0.0.1:{cfg["listeners"]["domains"]}'
        env.update(HTTP_PROXY=proxy, HTTPS_PROXY=proxy)
        browser_arg = f'--proxy-server={proxy}'
    else:
        browser_arg = '--no-proxy-server'
    # WebView2 apps honour this env var; Electron/CEF/Chromium apps read the same switch from argv.
    env[WEBVIEW2_ENV] = browser_arg
    kind = chromium_kind(resolved)
    if kind:
        argv.append(browser_arg)
    LOG.info('Launch %s mode=%s%s', resolved, mode or 'policy', f' chromium={kind}' if kind else '')
    if mode == 'via_warp' and tunnel_available():
        try:
            return spawn_tunneled(argv, env)
        except OSError as exc:
            LOG.warning('Suspended launch failed (%s); starting without the tunnel DLL', exc)
    return subprocess.call(argv, env=env)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd', required=True)
    for cmd in ('list', 'status', 'rollback', 'doctor', 'verify'):
        sub.add_parser(cmd)
    pg = sub.add_parser('ping', help='2 gstatic ping tests: via WARP SOCKS5 and direct, with route proof')
    pg.add_argument('--samples', type=int, default=3, help='samples per arm (1-10, default 3)')
    pg.add_argument('--json', action='store_true', help='machine-readable output (used by the GUI)')
    ap = sub.add_parser('apply')
    ap.add_argument('--system-proxy', action='store_true',
                    help='point WinINET-aware apps (browsers) at the domains listener; restored on exit')
    a = sub.add_parser('add')
    a.add_argument('kind', choices=['app', 'domain'])
    a.add_argument('value')
    a.add_argument('mode', choices=sorted(MODES))
    r = sub.add_parser('remove')
    r.add_argument('kind', choices=['app', 'domain'])
    r.add_argument('value')
    df = sub.add_parser('default', help='show or set the default route for rules without a match')
    df.add_argument('mode', nargs='?', choices=sorted(MODES))
    l = sub.add_parser('launch')
    l.add_argument('path')
    l.add_argument('args', nargs=argparse.REMAINDER)
    args = p.parse_args()
    STATE.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s', handlers=[logging.StreamHandler(), logging.FileHandler(STATE / 'warrped.log', encoding='utf-8')])
    with contextlib.suppress(OSError):
        recover_system_proxy()
    if args.cmd in ('status', 'rollback'):
        control('status' if args.cmd == 'status' else 'stop')
        return 0
    cfg = load()
    if args.cmd == 'default':
        if args.mode is None:
            print(f'Default route: {default_mode(cfg["domains"])}')
            return 0
        cfg['domains'] = set_default_mode(cfg['domains'], args.mode)
        save(cfg)
        LOG.info('default route %s', args.mode)
        print(f'Default route: {args.mode}. Restart apply to load changes.')
        return 0
    if args.cmd in ('add', 'remove'):
        key, field = ('apps', 'path') if args.kind == 'app' else ('domains', 'name')
        norm = norm_exe if key == 'apps' else pattern
        val = norm(args.value)
        cfg[key] = [r for r in cfg[key] if norm(r[field]) != val]
        if args.cmd == 'add':
            cfg[key].append({field: val, 'mode': args.mode})
        save(cfg)
        LOG.info('%s %s %s', args.cmd, key, val)
        print('Saved. Restart apply to load changes.')
    elif args.cmd == 'list':
        print(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
    elif args.cmd == 'apply':
        apply(cfg, args.system_proxy)
    elif args.cmd == 'doctor':
        return doctor(cfg)
    elif args.cmd == 'verify':
        return verify(cfg)
    elif args.cmd == 'ping':
        return ping_cli(cfg, args.samples, as_json=args.json)
    elif args.cmd == 'launch':
        return launch(cfg, args.path, args.args)
    return 0


if __name__ == '__main__':
    for _stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            _stream.reconfigure(errors='replace')
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        print('Error:', exc)
        raise SystemExit(1)
