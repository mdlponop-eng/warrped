import contextlib
import io
import json
import os
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import call, patch

import warrped as w


class PolicyTests(unittest.TestCase):
    def test_domain_precedence(self):
        rules = [dict(name='*.example.com', mode='via_warp'),
                 dict(name='local.example.com', mode='direct'),
                 dict(name='*.dev.example.com', mode='direct')]
        self.assertEqual(w.domain_mode('EXAMPLE.COM', rules), 'via_warp')
        self.assertEqual(w.domain_mode('a.example.com', rules), 'via_warp')
        self.assertEqual(w.domain_mode('local.example.com', rules), 'direct')
        self.assertEqual(w.domain_mode('a.dev.example.com', rules), 'direct')
        self.assertEqual(w.domain_mode('badexample.com', rules), 'via_warp')

    def test_catch_all_rule(self):
        rules = [dict(name='*', mode='via_warp'),
                 dict(name='*.example.com', mode='direct')]
        self.assertEqual(w.domain_mode('example.org', rules), 'via_warp')
        self.assertEqual(w.domain_mode('example.com', rules), 'via_warp')
        self.assertEqual(w.domain_mode('a.example.com', rules), 'direct')
        self.assertEqual(w.domain_mode('local.example.com', rules + [dict(name='local.example.com', mode='via_warp')]),
                         'via_warp')
        self.assertEqual(w.domain_mode('anything.test', [dict(name='*', mode='direct')]), 'direct')

    def test_default_is_via_warp_and_catch_all_overrides_it(self):
        self.assertEqual(w.DEFAULT_MODE, 'via_warp')
        self.assertEqual(w.default_mode([]), 'via_warp')
        self.assertEqual(w.domain_mode('example.com', []), 'via_warp')
        allow = [dict(name='*', mode='direct'), dict(name='example.com', mode='via_warp')]
        self.assertEqual(w.default_mode(allow), 'direct')
        self.assertEqual(w.domain_mode('other.org', allow), 'direct')
        self.assertEqual(w.domain_mode('example.com', allow), 'via_warp')
        self.assertEqual(w.domain_mode('sub.example.com', allow), 'direct')
        self.assertEqual(w.default_mode([dict(name='*.example.com', mode='direct')]), 'via_warp')

    def test_set_default_mode(self):
        rules = [dict(name='example.com', mode='direct')]
        out = w.set_default_mode(rules, 'direct')
        self.assertEqual(out, [dict(name='example.com', mode='direct'), dict(name='*', mode='direct')])
        self.assertEqual(rules, [dict(name='example.com', mode='direct')])
        self.assertEqual(w.default_mode(out), 'direct')
        self.assertEqual(w.domain_mode('other.org', out), 'direct')
        self.assertEqual(w.domain_mode('example.com', out), 'direct')
        back = w.set_default_mode(out, 'via_warp')
        self.assertEqual(back, [dict(name='example.com', mode='direct')])
        self.assertEqual(w.default_mode(back), 'via_warp')
        replaced = w.set_default_mode([dict(name='*', mode='direct'), dict(name='a.test', mode='via_warp')], 'direct')
        self.assertEqual(replaced, [dict(name='a.test', mode='via_warp'), dict(name='*', mode='direct')])
        self.assertEqual(w.validate({'upstream': {'host': '127.0.0.1', 'port': 40000},
                                     'listeners': {'domains': 41000, 'apps': 41001},
                                     'apps': [], 'domains': replaced})['domains'], replaced)
        with self.assertRaises(ValueError):
            w.set_default_mode(rules, 'proxy')

    def test_authority(self):
        self.assertEqual(w.authority('[::1]:443'), ('::1', 443))
        self.assertEqual(w.authority('example.com:443'), ('example.com', 443))
        for value in ('user@example.com:443', 'example.com', 'example.com:0', 'example.com:443/path'):
            with self.assertRaises(ValueError):
                w.authority(value)

    def test_invalid_patterns(self):
        self.assertEqual(w.pattern('*'), '*')
        for value in ('**.example.com', '*.bad/name', 'a..b', 'bad\r\nname', '*.'):
            with self.assertRaises(ValueError):
                w.pattern(value)

    def test_domain_from_text(self):
        cases = {
            'https://www.Example.com:8443/path?q=1#frag': 'www.example.com',
            'http://example.com': 'example.com',
            '  example.com/path?x=1  ': 'example.com',
            'example.com:8080': 'example.com',
            'Example.COM.': 'example.com',
            '*.Example.com': '*.example.com',
            '"https://example.com/a"': 'example.com',
            'https://user:pass@sub.example.com/x\nhttps://other.com': 'sub.example.com',
            '*': '*',
            '  ': '',
            '': '',
            '*.': '',
            'not a domain': 'not a domain',
        }
        for text, expected in cases.items():
            self.assertEqual(w.domain_from_text(text), expected, text)
        self.assertEqual(w.domain_from_text(None), '')
        self.assertEqual(w.pattern(w.domain_from_text('https://пример.рф/путь')), 'xn--e1afmkfd.xn--p1ai')

    def test_upstream_connect(self):
        class Fake(socketserver.BaseRequestHandler):
            def handle(self):
                self.server.greeting = w.recv_exact(self.request, 3)
                self.request.sendall(b'\x05\x00')
                self.server.header = w.recv_exact(self.request, 5)
                size = self.server.header[4]
                self.server.target = w.recv_exact(self.request, size + 2)
                self.request.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50hello')
        with socketserver.TCPServer(('127.0.0.1', 0), Fake) as server:
            t = threading.Thread(target=server.handle_request)
            t.start()
            with w.connect('example.com', 443, 'via_warp',
                           dict(host='127.0.0.1', port=server.server_address[1])) as sock:
                self.assertEqual(w.recv_exact(sock, 5), b'hello')
            t.join(3)
            self.assertEqual(server.greeting, b'\x05\x01\x00')
            self.assertEqual(server.header, b'\x05\x01\x00\x03\x0b')
            self.assertEqual(server.target, b'example.com\x01\xbb')

    def test_no_fallback_when_upstream_fails(self):
        with patch.object(socket, 'create_connection', side_effect=OSError('offline')) as connect:
            with self.assertRaises(OSError):
                w.connect('example.com', 443, 'via_warp', dict(host='127.0.0.1', port=40000))
            connect.assert_called_once_with(('127.0.0.1', 40000), timeout=10)


class AppRuleTests(unittest.TestCase):
    def test_app_mode_matches_resolved_path(self):
        base = Path(sys.executable).resolve()
        apps = [{'path': sys.executable, 'mode': 'direct'},
                {'path': r'C:\Tools\warp.exe', 'mode': 'via_warp'}]
        self.assertEqual(w.app_mode(sys.executable, apps), 'direct')
        self.assertEqual(w.app_mode(base, apps), 'direct')
        self.assertEqual(w.app_mode(base.parent / '..' / base.parent.name / base.name, apps), 'direct')
        self.assertEqual(w.app_mode(str(base.parent / '.' / base.name), apps), 'direct')
        self.assertIsNone(w.app_mode(r'C:\Tools\other.exe', apps))
        self.assertIsNone(w.app_mode(None, apps))
        self.assertIsNone(w.app_mode('', apps))
        self.assertIsNone(w.app_mode(123, apps))
        self.assertIsNone(w.app_mode(base, []))
        messy = [{'path': None, 'mode': 'direct'}, {'mode': 'direct'}, {'path': base, 'mode': 'via_warp'}]
        self.assertEqual(w.app_mode(base, messy), 'via_warp')
        if os.name == 'nt':
            self.assertEqual(w.app_mode(sys.executable.upper(), apps), 'direct')

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_tcp_owner_pid_and_process_image_on_loopback(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(('127.0.0.1', 0))
            srv.listen(1)
            with socket.create_connection(srv.getsockname(), timeout=3) as client:
                conn, _ = srv.accept()
                with conn:
                    self.assertEqual(w.tcp_owner_pid(*client.getsockname(), *client.getpeername()), os.getpid())
        self.assertIsNone(w.tcp_owner_pid('127.0.0.1', 1, '127.0.0.1', 2))
        self.assertIsNone(w.tcp_owner_pid('not-an-ip', 1, '127.0.0.1', 2))
        base_python = getattr(sys, '_base_executable', sys.executable)
        self.assertEqual(os.path.normcase(w.process_image(os.getpid())), os.path.normcase(base_python))
        self.assertIsNone(w.process_image(0))
        self.assertIsNone(w.process_image(2 ** 31 - 1))
        self.assertIsNone(w.process_image('123'))

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_process_parents_snapshot_sees_current_process(self):
        parents = w.process_parents(fresh=True)
        self.assertEqual(parents.get(os.getpid()), os.getppid())
        self.assertGreater(len(parents), 1)

    def test_app_route_follows_ancestors_nearest_rule_wins(self):
        images = {30: r'C:\Apps\owner.exe', 20: r'C:\Apps\parent.exe', 10: r'C:\Apps\grand.exe'}
        parents = {30: 20, 20: 10, 10: 5}
        # The client's own rule wins without asking for a parent snapshot.
        apps = [{'path': images[20], 'mode': 'via_warp'},
                {'path': images[30], 'mode': 'direct'},
                {'path': images[10], 'mode': 'via_warp'}]
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value=parents) as snapshot:
            info = w.app_route(30, apps)
        self.assertEqual((info['mode'], info['pid'], info['image']), ('direct', 30, images[30]))
        self.assertEqual((info['rule_pid'], info['rule_image'], info['depth']), (30, images[30], 0))
        self.assertEqual(info['chain'], [(30, images[30])])
        snapshot.assert_not_called()
        # Parent beats grandparent; the nearest matching process wins.
        apps = [{'path': images[20], 'mode': 'via_warp'},
                {'path': images[10], 'mode': 'direct'}]
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value=parents):
            info = w.app_route(30, apps)
        self.assertEqual(info['mode'], 'via_warp')
        self.assertEqual((info['rule_pid'], info['rule_image'], info['depth']), (20, images[20], 1))
        self.assertEqual(info['chain'], [(30, images[30]), (20, images[20])])
        # Only the grandparent has a rule (typical WebView2 helper below the host app).
        apps = [{'path': images[10], 'mode': 'via_warp'}]
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value=parents):
            info = w.app_route(30, apps)
        self.assertEqual((info['mode'], info['depth']), ('via_warp', 2))
        self.assertEqual([pid for pid, _ in info['chain']], [30, 20, 10])

    def test_app_route_skips_unreadable_pids_and_stops_on_cycles(self):
        apps = [{'path': r'C:\Apps\owner.exe', 'mode': 'via_warp'},
                {'path': r'C:\Apps\parent.exe', 'mode': 'direct'}]
        images = {30: None, 20: r'C:\Apps\parent.exe'}
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 20}):
            info = w.app_route(30, apps)
        self.assertEqual((info['mode'], info['pid'], info['image']), ('direct', 30, None))
        self.assertEqual((info['rule_pid'], info['depth']), (20, 1))
        self.assertEqual(info['chain'], [(30, None), (20, images[20])])
        # A parent cycle or a self-parent must not loop; unknown parent ends the walk.
        images = {30: r'C:\Apps\other.exe', 20: r'C:\Apps\other2.exe'}
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 20, 20: 30}):
            info = w.app_route(30, apps)
        self.assertIsNone(info['mode'])
        self.assertEqual([pid for pid, _ in info['chain']], [30, 20])
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 30}):
            info = w.app_route(30, apps)
        self.assertIsNone(info['mode'])
        self.assertEqual([pid for pid, _ in info['chain']], [30])
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={}):
            info = w.app_route(30, apps)
        self.assertIsNone(info['mode'])
        self.assertEqual([pid for pid, _ in info['chain']], [30])

    def test_app_route_depth_limit_and_inputs(self):
        apps = [{'path': r'C:\Apps\never.exe', 'mode': 'direct'}]
        chain = {pid: pid + 1 for pid in range(100, 200)}
        with patch.object(w, 'process_image', return_value=r'C:\Apps\other.exe'), \
                patch.object(w, 'process_parents', return_value=chain):
            info = w.app_route(100, apps)
        self.assertIsNone(info['mode'])
        self.assertEqual(len(info['chain']), w.MAX_APP_ANCESTOR_DEPTH + 1)
        for pid, rules in ((None, apps), (0, apps), (100, []), (100, None)):
            with patch.object(w, 'process_image') as image, patch.object(w, 'process_parents') as parents:
                info = w.app_route(pid, rules)
            self.assertIsNone(info['mode'])
            self.assertEqual(info['chain'], [])
            image.assert_not_called()
            parents.assert_not_called()

    def test_app_route_refreshes_stale_parent_snapshot(self):
        apps = [{'path': r'C:\Apps\parent.exe', 'mode': 'via_warp'}]
        images = {30: r'C:\Apps\child.exe', 20: r'C:\Apps\parent.exe'}
        with patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', side_effect=[{}, {30: 20}]) as snapshot:
            info = w.app_route(30, apps)
        self.assertEqual((info['mode'], info['rule_pid'], info['depth']), ('via_warp', 20, 1))
        self.assertEqual(snapshot.call_args_list, [call(), call(fresh=True)])


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.exe = Path(self.tmp.name) / 'Tool.exe'
        self.exe.write_bytes(b'MZ')
        self.cfg = {'upstream': {'host': '127.0.0.1', 'port': 40000},
                    'listeners': {'domains': 41100, 'apps': 41101},
                    'apps': [{'path': str(self.exe), 'mode': 'direct'}],
                    'domains': []}
        self.base_env = {'KEEP_ME': '1', 'http_proxy': 'http://127.0.0.1:1', 'HTTPS_PROXY': 'http://127.0.0.1:2',
                         'all_proxy': 'socks5://127.0.0.1:3', 'NO_PROXY': 'localhost',
                         'WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS': '--from-parent'}

    def run_launch(self, args=('--flag',), extra=()):
        with patch.dict(os.environ, self.base_env, clear=True), \
                patch.object(w, 'tunnel_available', return_value=False), \
                patch.object(w.subprocess, 'call', return_value=7) as call, \
                self.assertLogs(w.LOG, level='INFO') as logs:
            rc = w.launch(self.cfg, str(self.exe), list(args))
        call.assert_called_once()
        argv, kwargs = call.call_args.args[0], call.call_args.kwargs
        self.assertEqual((rc, argv), (7, [str(self.exe.resolve()), *args, *extra]))
        return kwargs['env'], '\n'.join(logs.output)

    @staticmethod
    def proxy_vars(env):
        return {k: v for k, v in env.items() if k.lower() in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}

    def test_app_rule_via_warp_uses_apps_listener(self):
        self.cfg['apps'][0]['mode'] = 'via_warp'
        env, log = self.run_launch()
        self.assertEqual(self.proxy_vars(env), {'HTTP_PROXY': 'http://127.0.0.1:41101',
                                                'HTTPS_PROXY': 'http://127.0.0.1:41101'})
        self.assertEqual(env[w.WEBVIEW2_ENV], '--proxy-server=http://127.0.0.1:41101')
        self.assertEqual(env['KEEP_ME'], '1')
        self.assertIn('mode=via_warp', log)

    def test_app_rule_direct_clears_proxy_env(self):
        env, log = self.run_launch()
        self.assertEqual(self.proxy_vars(env), {})
        self.assertEqual(env[w.WEBVIEW2_ENV], '--no-proxy-server')
        self.assertEqual(env['KEEP_ME'], '1')
        self.assertIn('mode=direct', log)

    def test_app_without_rule_uses_domains_listener(self):
        self.cfg['apps'] = [{'path': r'C:\Tools\other.exe', 'mode': 'direct'}]
        env, log = self.run_launch(('--url', 'x y'))
        self.assertEqual(self.proxy_vars(env), {'HTTP_PROXY': 'http://127.0.0.1:41100',
                                                'HTTPS_PROXY': 'http://127.0.0.1:41100'})
        self.assertEqual(env[w.WEBVIEW2_ENV], '--proxy-server=http://127.0.0.1:41100')
        self.assertEqual(env['KEEP_ME'], '1')
        self.assertIn('mode=policy', log)

    def test_chromium_kind_detects_bundled_runtime(self):
        cases = (
            ('electron', ('resources.pak', 'v8_context_snapshot.bin'), 'electron'),
            ('cef', ('libcef.dll', 'resources.pak'), 'cef'),
            ('chromium', ('chrome_elf.dll', 'resources.pak'), 'chromium'),
            ('none', ('readme.txt',), None),
        )
        for name, files, expected in cases:
            folder = Path(self.tmp.name) / name
            folder.mkdir()
            exe = folder / 'app.exe'
            exe.write_bytes(b'MZ')
            for item in files:
                (folder / item).write_bytes(b'x')
            self.assertEqual(w.chromium_kind(exe), expected, name)

    def test_chromium_launch_adds_proxy_switch_to_argv(self):
        (Path(self.tmp.name) / 'resources.pak').write_bytes(b'x')
        (Path(self.tmp.name) / 'v8_context_snapshot.bin').write_bytes(b'x')
        self.cfg['apps'][0]['mode'] = 'via_warp'
        env, log = self.run_launch(('--flag',), ('--proxy-server=http://127.0.0.1:41101',))
        self.assertEqual(env[w.WEBVIEW2_ENV], '--proxy-server=http://127.0.0.1:41101')
        self.assertIn('chromium=electron', log)

    def test_chromium_launch_direct_disables_proxy(self):
        (Path(self.tmp.name) / 'libcef.dll').write_bytes(b'x')
        env, log = self.run_launch(extra=('--no-proxy-server',))
        self.assertEqual(env[w.WEBVIEW2_ENV], '--no-proxy-server')
        self.assertIn('chromium=cef', log)

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_app_rule_matches_path_case_insensitively(self):
        self.cfg['apps'][0]['path'] = str(self.exe).upper()
        env, log = self.run_launch()
        self.assertEqual(self.proxy_vars(env), {})
        self.assertIn('mode=direct', log)

    def test_rejects_missing_or_non_exe(self):
        txt = Path(self.tmp.name) / 'tool.txt'
        txt.write_text('x', encoding='utf-8')
        with patch.object(w.subprocess, 'call') as call:
            for path in (str(txt), str(Path(self.tmp.name) / 'missing.exe')):
                with self.assertRaises(ValueError):
                    w.launch(self.cfg, path, [])
            call.assert_not_called()

    def test_via_warp_launch_uses_tunnel_when_dll_available(self):
        self.cfg['apps'][0]['mode'] = 'via_warp'
        with patch.dict(os.environ, self.base_env, clear=True), \
                patch.object(w, 'tunnel_available', return_value=True), \
                patch.object(w, 'spawn_tunneled', return_value=9) as spawn, \
                patch.object(w.subprocess, 'call') as call, \
                self.assertLogs(w.LOG, level='INFO') as logs:
            rc = w.launch(self.cfg, str(self.exe), ['--flag'])
        self.assertEqual(rc, 9)
        call.assert_not_called()
        argv, env = spawn.call_args.args
        self.assertEqual(argv, [str(self.exe.resolve()), '--flag'])
        self.assertEqual(env['HTTPS_PROXY'], 'http://127.0.0.1:41101')
        self.assertEqual(env[w.WEBVIEW2_ENV], '--proxy-server=http://127.0.0.1:41101')
        self.assertIn('mode=via_warp', '\n'.join(logs.output))

    def test_tunnel_launch_failure_falls_back_to_subprocess(self):
        self.cfg['apps'][0]['mode'] = 'via_warp'
        with patch.dict(os.environ, self.base_env, clear=True), \
                patch.object(w, 'tunnel_available', return_value=True), \
                patch.object(w, 'spawn_tunneled', side_effect=OSError('denied')), \
                patch.object(w.subprocess, 'call', return_value=3) as call, \
                self.assertLogs(w.LOG, level='WARNING') as logs:
            rc = w.launch(self.cfg, str(self.exe), ['--flag'])
        self.assertEqual(rc, 3)
        call.assert_called_once()
        self.assertIn('Suspended launch failed', '\n'.join(logs.output))

    def test_direct_and_policy_launch_never_spawn_tunneled(self):
        with patch.dict(os.environ, self.base_env, clear=True), \
                patch.object(w, 'tunnel_available', return_value=True), \
                patch.object(w, 'spawn_tunneled') as spawn, \
                patch.object(w.subprocess, 'call', return_value=5):
            self.assertEqual(w.launch(self.cfg, str(self.exe), []), 5)
            self.cfg['apps'] = []
            self.assertEqual(w.launch(self.cfg, str(self.exe), []), 5)
        self.assertEqual(spawn.call_count, 0)


class StatsTests(unittest.TestCase):
    def test_counters(self):
        stats = w.Stats()
        stats.begin('via_warp')
        stats.begin('direct')
        stats.begin('via_warp')
        stats.end()
        stats.fail()
        self.assertEqual(stats.snapshot(),
                         {'active': 2, 'total': 4, 'via_warp': 2, 'direct': 1, 'failed': 1})
        for _ in range(5):
            stats.end()
        self.assertEqual(stats.snapshot()['active'], 0)

    def test_control_channel(self):
        ctl = w.Server(('127.0.0.1', 0), w.Control)
        ctl.token, ctl.stop_event, ctl.stats = 'secret', threading.Event(), w.Stats()
        ctl.stats.begin('via_warp')
        ctl.stats.fail()
        thread = threading.Thread(target=ctl.serve_forever, daemon=True)
        thread.start()
        try:
            port = ctl.server_address[1]
            with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
                s.sendall(json.dumps({'token': 'wrong', 'cmd': 'stop'}).encode() + b'\n')
                self.assertEqual(s.recv(64), b'')
            self.assertFalse(ctl.stop_event.is_set())
            with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
                s.sendall(json.dumps({'token': 'secret', 'cmd': 'status'}).encode() + b'\n')
                reply = s.makefile('rb').readline()
            self.assertTrue(reply.startswith(b'OK '))
            self.assertEqual(json.loads(reply[3:])['active'], 1)
            self.assertEqual(json.loads(reply[3:])['failed'], 1)
            with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
                s.sendall(json.dumps({'token': 'secret', 'cmd': 'stop'}).encode() + b'\n')
                self.assertEqual(s.recv(64), b'OK\n')
            self.assertTrue(ctl.stop_event.wait(2))
        finally:
            ctl.shutdown()
            ctl.server_close()
            thread.join(2)

    def test_proxy_counts_connections(self):
        class FakeSocks(socketserver.BaseRequestHandler):
            def handle(self):
                w.recv_exact(self.request, 3)
                self.request.sendall(b'\x05\x00')
                head = w.recv_exact(self.request, 4)
                if head[3] == 3:
                    w.recv_exact(self.request, w.recv_exact(self.request, 1)[0] + 2)
                elif head[3] == 1:
                    w.recv_exact(self.request, 6)
                else:
                    w.recv_exact(self.request, 18)
                self.request.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
                while data := self.request.recv(4096):
                    self.request.sendall(data)

        upstream = w.Server(('127.0.0.1', 0), FakeSocks)
        proxy = w.Server(('127.0.0.1', 0), w.Proxy)
        proxy.cfg = {'upstream': {'host': '127.0.0.1', 'port': upstream.server_address[1]},
                     'listeners': {'domains': 41000, 'apps': 41001}, 'apps': [],
                     'domains': [{'name': 'example.com', 'mode': 'via_warp'}]}
        proxy.mode, proxy.stats = 'policy', w.Stats()
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (upstream, proxy)]
        for t in threads:
            t.start()
        try:
            with socket.create_connection(('127.0.0.1', proxy.server_address[1]), timeout=3) as s:
                s.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
                self.assertTrue(w.read_headers(s).startswith(b'HTTP/1.1 200'))
                s.sendall(b'ping')
                self.assertEqual(w.recv_exact(s, 4), b'ping')
                snap = proxy.stats.snapshot()
                self.assertEqual((snap['active'], snap['via_warp'], snap['direct'], snap['failed'], snap['total']),
                                 (1, 1, 0, 0, 1))
            for _ in range(50):
                if proxy.stats.snapshot()['active'] == 0:
                    break
                time.sleep(0.05)
            self.assertEqual(proxy.stats.snapshot()['active'], 0)
        finally:
            for s in (proxy, upstream):
                s.shutdown()
                s.server_close()


class SessionTests(unittest.TestCase):
    def test_pid_alive(self):
        self.assertTrue(w._pid_alive(os.getpid()))
        self.assertFalse(w._pid_alive(0))
        self.assertFalse(w._pid_alive(None))
        self.assertFalse(w._pid_alive(2 ** 31 - 1))

    def test_session_alive_removes_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'session.json'
            with patch.object(w, 'SESSION', path):
                path.write_text(json.dumps({'pid': 2 ** 31 - 1, 'port': 1, 'token': 'x'}), encoding='utf-8')
                self.assertFalse(w.session_alive())
                self.assertFalse(path.exists())
                path.write_text(json.dumps({'pid': os.getpid(), 'port': 1, 'token': 'x'}), encoding='utf-8')
                self.assertTrue(w.session_alive())
                self.assertTrue(path.exists())

    def test_control_cleans_stale_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'session.json'
            path.write_text(json.dumps({'pid': 2 ** 31 - 1, 'port': 1, 'token': 'x'}), encoding='utf-8')
            buf = io.StringIO()
            with patch.object(w, 'SESSION', path), contextlib.redirect_stdout(buf):
                w.control('status')
            self.assertIn('stale session removed', buf.getvalue())
            self.assertFalse(path.exists())


class HttpParsingTests(unittest.TestCase):
    def test_http_origin(self):
        self.assertEqual(w.http_origin('http://Example.COM/a/b?x=1'),
                         ('example.com', 80, 'example.com', '/a/b?x=1'))
        self.assertEqual(w.http_origin('http://example.com:8080'),
                         ('example.com', 8080, 'example.com:8080', '/'))
        self.assertEqual(w.http_origin('http://[::1]:8080/p'),
                         ('::1', 8080, '[::1]:8080', '/p'))
        self.assertEqual(w.http_origin('http://127.0.0.1/'), ('127.0.0.1', 80, '127.0.0.1', '/'))
        self.assertEqual(w.http_origin('HTTP://example.com?q=1'),
                         ('example.com', 80, 'example.com', '/?q=1'))
        self.assertEqual(w.http_origin('http://пример.рф/'),
                         ('xn--e1afmkfd.xn--p1ai', 80, 'xn--e1afmkfd.xn--p1ai', '/'))
        for value in ('https://example.com/', 'example.com/path', 'http://', 'http://u:p@example.com/',
                      'http://example.com:0/', 'http://example.com:99999/', 'http://example.com/a\r\nb'):
            with self.assertRaises(ValueError, msg=value):
                w.http_origin(value)

    def test_parse_http_headers(self):
        self.assertEqual(w.parse_http_headers(b'\r\n'), ([], None, None, False))
        headers, kind, length, cont = w.parse_http_headers(
            b'Host: x\r\nContent-Length: 5\r\nX-Test: a b\r\n\r\n')
        self.assertEqual(headers, [('Host', 'x'), ('Content-Length', '5'), ('X-Test', 'a b')])
        self.assertEqual((kind, length, cont), ('length', 5, False))
        headers, kind, length, cont = w.parse_http_headers(
            b'Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n')
        self.assertEqual((kind, length, cont), ('chunked', None, True))
        for bad in (b'Host: x\r\n', b'Bad Name: x\r\n\r\n', b' Folded: x\r\n\r\n',
                    b'X: a\x00b\r\n\r\n', b'Content-Length: 1\r\nContent-Length: 2\r\n\r\n',
                    b'Content-Length: -1\r\n\r\n', b'Transfer-Encoding: gzip\r\n\r\n',
                    b'Transfer-Encoding: gzip, chunked\r\n\r\n',
                    b'Expect: something\r\n\r\n', b'A: 1\r\n\r\nB: 2\r\n\r\n'):
            with self.assertRaises(ValueError, msg=bad):
                w.parse_http_headers(bad)

    def test_build_origin_request(self):
        headers = [('Host', 'bad'), ('Proxy-Connection', 'keep-alive'), ('Connection', 'keep-alive'),
                   ('Proxy-Authorization', 'Basic x'), ('User-Agent', 't'), ('Expect', '100-continue'),
                   ('Transfer-Encoding', 'chunked'), ('Content-Length', '10'), ('X-Keep', '1')]
        out = w.build_origin_request('POST', '/p', 'HTTP/1.1', 'example.com:8080', headers, 'chunked', True)
        self.assertEqual(out, b'POST /p HTTP/1.1\r\nHost: example.com:8080\r\nConnection: close\r\n'
                              b'User-Agent: t\r\nTransfer-Encoding: chunked\r\nX-Keep: 1\r\n\r\n')
        out = w.build_origin_request('GET', '/', 'HTTP/1.0', 'example.com', headers, None, False)
        self.assertEqual(out, b'GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\nUser-Agent: t\r\nX-Keep: 1\r\n\r\n')


class HttpForwardingTests(unittest.TestCase):
    class Origin(socketserver.StreamRequestHandler):
        def handle(self):
            raw = w.read_headers(self.request)
            head, _, rest = raw.partition(b'\r\n\r\n')
            lines = head.decode('latin-1').split('\r\n')
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(':')
                headers[name.strip().lower()] = value.strip()
            body = b''
            if headers.get('transfer-encoding', '').lower() == 'chunked':
                chunks = bytearray()
                while True:
                    line = w._read_line(self.request)
                    size = int(line[:-2].split(b';', 1)[0].strip(), 16)
                    if size == 0:
                        while w._read_line(self.request) != b'\r\n':
                            pass
                        break
                    chunks.extend(w.recv_exact(self.request, size))
                    if w.recv_exact(self.request, 2) != b'\r\n':
                        raise OSError('Bad chunk terminator')
                body = bytes(chunks)
            elif 'content-length' in headers:
                size = int(headers['content-length'])
                body = rest + w.recv_exact(self.request, size - len(rest)) if size > len(rest) else rest[:size]
            elif rest:
                body = rest
            payload = json.dumps({'line': lines[0], 'headers': headers,
                                  'body': body.decode('latin-1')}).encode()
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '
                                 + str(len(payload)).encode() + b'\r\nConnection: close\r\n\r\n' + payload)

    class FakeSocks(socketserver.BaseRequestHandler):
        def handle(self):
            w.recv_exact(self.request, 3)
            self.request.sendall(b'\x05\x00')
            head = w.recv_exact(self.request, 4)
            if head[3] == 3:
                host = w.recv_exact(self.request, w.recv_exact(self.request, 1)[0]).decode()
                port = int.from_bytes(w.recv_exact(self.request, 2), 'big')
            elif head[3] == 1:
                host = socket.inet_ntoa(w.recv_exact(self.request, 4))
                port = int.from_bytes(w.recv_exact(self.request, 2), 'big')
            else:
                host = socket.inet_ntop(socket.AF_INET6, w.recv_exact(self.request, 16))
                port = int.from_bytes(w.recv_exact(self.request, 2), 'big')
            self.server.seen.append((host, port))
            self.request.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
            with socket.create_connection(self.server.target, timeout=5) as remote:
                w.relay(self.request, remote)

    def setUp(self):
        self.origin = w.Server(('127.0.0.1', 0), self.Origin)
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, daemon=True)
        self.origin_thread.start()
        self.upstream = w.Server(('127.0.0.1', 0), self.FakeSocks)
        self.upstream.seen = []
        self.upstream.target = ('127.0.0.1', self.origin.server_address[1])
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.upstream_thread.start()
        self.proxy = w.Server(('127.0.0.1', 0), w.Proxy)
        self.proxy.cfg = {'upstream': {'host': '127.0.0.1', 'port': self.upstream.server_address[1]},
                          'listeners': {'domains': 41000, 'apps': 41001}, 'apps': [],
                          'domains': [{'name': 'example.com', 'mode': 'via_warp'}]}
        self.proxy.mode, self.proxy.stats = 'policy', w.Stats()
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()
        self.port = self.proxy.server_address[1]

    def tearDown(self):
        for srv in (self.proxy, self.upstream, self.origin):
            srv.shutdown()
            srv.server_close()
        for t in (self.proxy_thread, self.upstream_thread, self.origin_thread):
            t.join(2)

    def wait_idle(self):
        for _ in range(100):
            if self.proxy.stats.snapshot()['active'] == 0:
                return
            time.sleep(0.02)

    def roundtrip(self, data):
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(data)
            chunks = []
            while True:
                part = s.recv(65536)
                if not part:
                    break
                chunks.append(part)
        return b''.join(chunks)

    @staticmethod
    def body(response):
        head, _, payload = response.partition(b'\r\n\r\n')
        return head, json.loads(payload)

    def test_get_via_warp(self):
        raw = self.roundtrip(b'GET http://example.com:8080/dir/page?q=1 HTTP/1.1\r\n'
                             b'Host: wrong.example\r\nProxy-Connection: keep-alive\r\nX-Test: 1\r\n\r\n')
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /dir/page?q=1 HTTP/1.1')
        self.assertEqual(data['headers']['host'], 'example.com:8080')
        self.assertEqual(data['headers']['connection'], 'close')
        self.assertNotIn('proxy-connection', data['headers'])
        self.assertEqual(data['headers']['x-test'], '1')
        self.assertEqual(self.upstream.seen, [('example.com', 8080)])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed'], snap['active']),
                         (1, 1, 0, 0, 0))

    def test_post_direct_ip_with_body(self):
        self.proxy.cfg['domains'] = [{'name': '*', 'mode': 'direct'}]
        raw = self.roundtrip(f'POST http://127.0.0.1:{self.origin.server_address[1]}/echo HTTP/1.1\r\n'.encode()
                             + b'Host: 127.0.0.1\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello')
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'POST /echo HTTP/1.1')
        self.assertEqual(data['body'], 'hello')
        self.assertEqual(self.upstream.seen, [])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_unmatched_domain_and_ip_default_to_via_warp(self):
        origin_port = self.origin.server_address[1]
        raw = self.roundtrip(b'GET http://unmatched.example:8080/p HTTP/1.1\r\nHost: unmatched.example\r\n\r\n')
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /p HTTP/1.1')
        raw = self.roundtrip(f'GET http://127.0.0.1:{origin_port}/ip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'.encode())
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /ip HTTP/1.1')
        self.assertEqual(self.upstream.seen, [('unmatched.example', 8080), ('127.0.0.1', origin_port)])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (2, 2, 0, 0))

    def test_app_rule_by_pid_overrides_domain_rule(self):
        origin_port = self.origin.server_address[1]
        self.proxy.cfg['domains'] = [{'name': 'localhost', 'mode': 'via_warp'}]
        self.proxy.cfg['apps'] = [{'path': sys.executable, 'mode': 'direct'}]
        with patch.object(w, 'tcp_owner_pid', return_value=os.getpid()) as lookup, \
                patch.object(w, 'process_image', return_value=sys.executable) as image:
            raw = self.roundtrip(f'GET http://localhost:{origin_port}/pid HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /pid HTTP/1.1')
        self.assertEqual(data['headers']['host'], f'localhost:{origin_port}')
        lookup.assert_called_once_with('127.0.0.1', lookup.call_args.args[1], '127.0.0.1', self.port)
        image.assert_called_once_with(os.getpid())
        self.assertEqual(self.upstream.seen, [])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_unmatched_or_unknown_app_falls_back_to_domain_policy(self):
        origin_port = self.origin.server_address[1]
        self.proxy.cfg['domains'] = [{'name': 'localhost', 'mode': 'via_warp'}]
        self.proxy.cfg['apps'] = [{'path': r'C:\Tools\somewhere-else.exe', 'mode': 'direct'}]
        cases = [(os.getpid(), sys.executable), (None, None), (os.getpid(), None)]
        for pid, image in cases:
            with patch.object(w, 'tcp_owner_pid', return_value=pid), \
                    patch.object(w, 'process_image', return_value=image):
                raw = self.roundtrip(f'GET http://localhost:{origin_port}/policy HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
            head, data = self.body(raw)
            self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
            self.assertEqual(data['line'], 'GET /policy HTTP/1.1')
        self.assertEqual(self.upstream.seen, [('localhost', origin_port)] * len(cases))
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (3, 3, 0, 0))

    def test_app_rule_by_pid_overrides_ip_default(self):
        origin_port = self.origin.server_address[1]
        self.proxy.cfg['domains'] = []
        self.proxy.cfg['apps'] = [{'path': sys.executable, 'mode': 'direct'}]
        with patch.object(w, 'tcp_owner_pid', return_value=os.getpid()) as lookup, \
                patch.object(w, 'process_image', return_value=sys.executable) as image:
            raw = self.roundtrip(f'GET http://127.0.0.1:{origin_port}/ip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'.encode())
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /ip HTTP/1.1')
        lookup.assert_called_once_with('127.0.0.1', lookup.call_args.args[1], '127.0.0.1', self.port)
        image.assert_called_once_with(os.getpid())
        self.assertEqual(self.upstream.seen, [])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_connect_app_rule_by_pid(self):
        origin_port = self.origin.server_address[1]
        self.proxy.cfg['apps'] = [{'path': sys.executable, 'mode': 'direct'}]
        with patch.object(w, 'tcp_owner_pid', return_value=os.getpid()), \
                patch.object(w, 'process_image', return_value=sys.executable):
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(f'CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n'.encode())
                self.assertEqual(w.read_headers(s), b'HTTP/1.1 200 Connection Established\r\n\r\n')
                s.sendall(b'GET /connect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
                chunks = []
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    chunks.append(part)
        head, _, payload = b''.join(chunks).partition(b'\r\n\r\n')
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), head)
        self.assertEqual(json.loads(payload)['line'], 'GET /connect HTTP/1.1')
        self.assertEqual(self.upstream.seen, [])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_app_rule_matches_parent_process_and_logs_source(self):
        origin_port = self.origin.server_address[1]
        child, parent = r'C:\Program Files\App\helper.exe', r'C:\Program Files\App\app.exe'
        self.proxy.cfg['apps'] = [{'path': parent, 'mode': 'direct'}]
        images = {30: child, 20: parent}
        with patch.object(w, 'tcp_owner_pid', return_value=30), \
                patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 20}), \
                self.assertLogs(w.LOG, level='INFO') as logs:
            raw = self.roundtrip(f'GET http://localhost:{origin_port}/parent HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /parent HTTP/1.1')
        self.assertEqual(self.upstream.seen, [])  # parent's direct rule overrides default via_warp
        self.assertIn(f'HTTP GET localhost:{origin_port} direct '
                      f'[domains:{self.port} pid=30 exe=helper.exe rule=app:app.exe@1 chain=helper.exe<app.exe]',
                      '\n'.join(logs.output))
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_app_rule_prefers_client_over_parent(self):
        origin_port = self.origin.server_address[1]
        child, parent = r'C:\Program Files\App\helper.exe', r'C:\Program Files\App\app.exe'
        self.proxy.cfg['domains'] = [{'name': 'example.com', 'mode': 'via_warp'}]
        self.proxy.cfg['apps'] = [{'path': parent, 'mode': 'via_warp'},
                                  {'path': child, 'mode': 'direct'}]
        images = {30: child, 20: parent}
        with patch.object(w, 'tcp_owner_pid', return_value=30), \
                patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 20}) as snapshot, \
                self.assertLogs(w.LOG, level='INFO') as logs:
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(f'CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n'.encode())
                self.assertEqual(w.read_headers(s), b'HTTP/1.1 200 Connection Established\r\n\r\n')
                s.sendall(b'GET /child HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
                chunks = []
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    chunks.append(part)
        head, _, payload = b''.join(chunks).partition(b'\r\n\r\n')
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), head)
        self.assertEqual(json.loads(payload)['line'], 'GET /child HTTP/1.1')
        self.assertIn(f'CONNECT 127.0.0.1:{origin_port} direct '
                      f'[domains:{self.port} pid=30 exe=helper.exe rule=app:helper.exe@0]',
                      '\n'.join(logs.output))
        self.assertEqual(self.upstream.seen, [])  # client's direct rule beats parent's via_warp
        snapshot.assert_not_called()
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 0, 1, 0))

    def test_log_explains_listener_and_rule_source(self):
        origin_port = self.origin.server_address[1]
        self.proxy.cfg['domains'] = [{'name': 'localhost', 'mode': 'direct'}]
        self.proxy.cfg['apps'] = [{'path': r'C:\Program Files\App\app.exe', 'mode': 'direct'}]
        images = {30: r'C:\Program Files\Browser\browser.exe',
                  10: r'C:\Program Files\Browser\launcher.exe'}
        with patch.object(w, 'tcp_owner_pid', return_value=30), \
                patch.object(w, 'process_image', side_effect=lambda pid: images.get(pid)), \
                patch.object(w, 'process_parents', return_value={30: 10, 10: 0}), \
                self.assertLogs(w.LOG, level='INFO') as logs:
            raw = self.roundtrip(b'GET http://example.com:8080/d1 HTTP/1.1\r\nHost: example.com\r\n\r\n')
            self.assertTrue(raw.startswith(b'HTTP/1.1 200 OK'))
            raw = self.roundtrip(f'GET http://localhost:{origin_port}/d2 HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
            self.assertTrue(raw.startswith(b'HTTP/1.1 200 OK'))
            with patch.object(w, 'tcp_owner_pid', return_value=None):
                raw = self.roundtrip(b'GET http://example.com:8080/d3 HTTP/1.1\r\nHost: example.com\r\n\r\n')
            self.assertTrue(raw.startswith(b'HTTP/1.1 200 OK'))
            self.proxy.mode = 'via_warp'
            try:
                raw = self.roundtrip(b'GET http://example.com:8080/d4 HTTP/1.1\r\nHost: example.com\r\n\r\n')
            finally:
                self.proxy.mode = 'policy'
            self.assertTrue(raw.startswith(b'HTTP/1.1 200 OK'))
        text = '\n'.join(logs.output)
        self.assertIn(f'GET example.com:8080 via_warp [domains:{self.port} pid=30 '
                      f'exe=browser.exe chain=browser.exe<launcher.exe rule=default]', text)
        self.assertIn(f'GET localhost:{origin_port} direct [domains:{self.port} pid=30 '
                      f'exe=browser.exe chain=browser.exe<launcher.exe rule=domain:localhost]', text)
        self.assertIn(f'GET example.com:8080 via_warp [domains:{self.port} rule=default]', text)
        self.assertIn(f'GET example.com:8080 via_warp [apps:{self.port}]', text)
        self.wait_idle()

    def test_pid_lookup_failure_falls_back_to_domain_policy(self):
        self.proxy.cfg['apps'] = [{'path': sys.executable, 'mode': 'direct'}]
        with patch.object(w, 'tcp_owner_pid', side_effect=OSError('no table')) as lookup:
            raw = self.roundtrip(b'GET http://example.com:8080/lookup HTTP/1.1\r\nHost: example.com\r\n\r\n')
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'GET /lookup HTTP/1.1')
        lookup.assert_called_once()
        self.assertEqual(self.upstream.seen, [('example.com', 8080)])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 1, 0, 0))

    def test_apps_port_ignores_pid_and_always_uses_warp(self):
        origin_port = self.origin.server_address[1]
        self.proxy.mode = 'via_warp'
        self.proxy.cfg['apps'] = [{'path': sys.executable, 'mode': 'direct'}]
        with patch.object(w, 'tcp_owner_pid') as lookup:
            raw = self.roundtrip(f'GET http://127.0.0.1:{origin_port}/apps HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'.encode())
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        lookup.assert_not_called()
        self.assertEqual(self.upstream.seen, [('127.0.0.1', origin_port)])
        self.wait_idle()
        snap = self.proxy.stats.snapshot()
        self.assertEqual((snap['total'], snap['via_warp'], snap['direct'], snap['failed']), (1, 1, 0, 0))

    def test_chunked_expect_continue_via_warp(self):
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(b'POST http://example.com:8080/up HTTP/1.1\r\nHost: wrong\r\n'
                      b'Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n')
            self.assertEqual(w.read_headers(s), b'HTTP/1.1 100 Continue\r\n\r\n')
            s.sendall(b'5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n')
            raw = b''
            while True:
                part = s.recv(65536)
                if not part:
                    break
                raw += part
        head, data = self.body(raw)
        self.assertTrue(head.startswith(b'HTTP/1.1 200 OK'), raw)
        self.assertEqual(data['line'], 'POST /up HTTP/1.1')
        self.assertEqual(data['body'], 'hello world')
        self.assertNotIn('expect', data['headers'])
        self.assertEqual(self.upstream.seen, [('example.com', 8080)])

    def test_bad_requests_and_upstream_failure(self):
        raw = self.roundtrip(b'GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')
        self.assertTrue(raw.startswith(b'HTTP/1.1 400 '), raw)
        raw = self.roundtrip(b'FOO http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')
        self.assertTrue(raw.startswith(b'HTTP/1.1 400 '), raw)
        raw = self.roundtrip(b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')
        self.assertTrue(raw.startswith(b'HTTP/1.1 200 '), raw)
        self.upstream.shutdown()
        self.upstream.server_close()
        self.upstream_thread.join(2)
        raw = self.roundtrip(b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')
        self.assertTrue(raw.startswith(b'HTTP/1.1 502 '), raw)
        snap = self.proxy.stats.snapshot()
        self.assertGreaterEqual(snap['failed'], 1)
        # tearDown must not fail on the already closed upstream.
        self.upstream = w.Server(('127.0.0.1', 0), self.FakeSocks)
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.upstream_thread.start()


class SystemProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.backup = Path(self.tmp.name) / 'sysproxy.json'
        self.state = Path(self.tmp.name)
        self.original = {
            'ProxyEnable': [4, 0],
            'ProxyServer': [1, '127.0.0.1:3067'],
            'ProxyOverride': [1, '<-loopback>;<local>;localhost;*.local;127.*'],
            'AutoConfigURL': None,
        }
        self.reg = {k: (list(v) if isinstance(v, list) else None) for k, v in self.original.items()}
        self.writes = 0
        self.notifications = 0

        def fake_read():
            return {k: (list(v) if isinstance(v, list) else None) for k, v in self.reg.items()}

        def fake_write(values):
            self.writes += 1
            self.reg = {k: (list(v) if isinstance(v, list) else None) for k, v in values.items()}

        def fake_notify():
            self.notifications += 1

        for p in (patch.object(w, 'SYS_BACKUP', self.backup), patch.object(w, 'STATE', self.state),
                  patch.object(w, '_sys_read', fake_read), patch.object(w, '_sys_write', fake_write),
                  patch.object(w, '_notify_wininet', fake_notify)):
            p.start()
            self.addCleanup(p.stop)

    def test_override_sanitizing(self):
        self.assertEqual(w._sys_override(''), '<local>')
        self.assertEqual(w._sys_override('<-loopback>'), '<local>')
        self.assertEqual(w._sys_override('<-loopback>;localhost;127.*'), 'localhost;127.*')
        self.assertEqual(w._sys_override('<local>;*.local'), '<local>;*.local')
        self.assertEqual(w._sys_override('intranet.local;LOCALHOST'), 'intranet.local;LOCALHOST')
        self.assertEqual(w._sys_override(None), '<local>')

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_enable_and_release(self):
        w.enable_system_proxy(41000)
        self.assertEqual(self.reg['ProxyEnable'], [4, 1])
        self.assertEqual(self.reg['ProxyServer'], [1, '127.0.0.1:41000'])
        self.assertEqual(self.reg['ProxyOverride'], [1, '<local>;localhost;*.local;127.*'])
        self.assertEqual(self.reg['AutoConfigURL'], None)
        saved = json.loads(self.backup.read_text(encoding='utf-8'))
        self.assertEqual(saved['pid'], os.getpid())
        self.assertEqual(saved['proxy'], '127.0.0.1:41000')
        self.assertEqual(saved['values'], self.original)
        self.assertEqual(self.notifications, 1)
        with self.assertRaises(ValueError):
            w.enable_system_proxy(41000)
        self.assertTrue(w.release_system_proxy())
        self.assertEqual(self.reg, self.original)
        self.assertFalse(self.backup.exists())
        self.assertFalse(w.release_system_proxy())

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_enable_clears_pac_and_restores_it(self):
        self.original['AutoConfigURL'] = [1, 'http://pac.example/proxy.pac']
        self.reg['AutoConfigURL'] = [1, 'http://pac.example/proxy.pac']
        w.enable_system_proxy(41000)
        self.assertEqual(self.reg['AutoConfigURL'], [1, ''])
        self.assertTrue(w.release_system_proxy())
        self.assertEqual(self.reg['AutoConfigURL'], [1, 'http://pac.example/proxy.pac'])

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_stale_backup_restored_on_recover_and_reused(self):
        # Simulate a crash: backup owned by a dead pid, registry still points to Warrped.
        self.reg = {'ProxyEnable': [4, 1], 'ProxyServer': [1, '127.0.0.1:41000'],
                    'ProxyOverride': [1, '<local>'], 'AutoConfigURL': None}
        self.backup.write_text(json.dumps({'pid': 2 ** 31 - 1, 'proxy': '127.0.0.1:41000',
                                           'values': self.original}), encoding='utf-8')
        self.assertIsNone(w.system_proxy_backup())
        self.assertTrue(w.recover_system_proxy())
        self.assertEqual(self.reg, self.original)
        self.assertFalse(self.backup.exists())
        self.backup.write_text(json.dumps({'pid': 2 ** 31 - 1, 'proxy': '127.0.0.1:41000',
                                           'values': self.original}), encoding='utf-8')
        w.enable_system_proxy(41000)
        self.assertEqual(self.reg['ProxyServer'], [1, '127.0.0.1:41000'])
        saved = json.loads(self.backup.read_text(encoding='utf-8'))
        self.assertEqual(saved['values'], self.original)
        self.assertEqual(saved['pid'], os.getpid())

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_recover_keeps_external_registry_change(self):
        self.reg = {'ProxyEnable': [4, 1], 'ProxyServer': [1, '127.0.0.1:9999'],
                    'ProxyOverride': [1, '<local>'], 'AutoConfigURL': None}
        self.backup.write_text(json.dumps({'pid': 2 ** 31 - 1, 'proxy': '127.0.0.1:41000',
                                           'values': self.original}), encoding='utf-8')
        before = {k: (list(v) if isinstance(v, list) else None) for k, v in self.reg.items()}
        self.assertFalse(w.recover_system_proxy())
        self.assertEqual(self.reg, before)
        self.assertFalse(self.backup.exists())

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_live_owner_blocks_recover_and_second_enable(self):
        w.enable_system_proxy(41000)
        self.assertIsNotNone(w.system_proxy_backup())
        self.assertFalse(w.recover_system_proxy())
        self.assertTrue(self.backup.exists())
        with self.assertRaises(ValueError):
            w.enable_system_proxy(41000)
        self.assertTrue(w.release_system_proxy())
        self.assertEqual(self.reg, self.original)

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_enable_failure_rolls_back(self):
        def broken_write(values):
            if values['ProxyServer'] and values['ProxyServer'][1] == '127.0.0.1:41000':
                raise OSError('registry denied')
            self.reg = {k: (list(v) if isinstance(v, list) else None) for k, v in values.items()}

        with patch.object(w, '_sys_write', broken_write):
            with self.assertRaises(OSError):
                w.enable_system_proxy(41000)
        self.assertEqual(self.reg['ProxyServer'], [1, '127.0.0.1:3067'])
        self.assertEqual(self.reg['ProxyEnable'], [4, 0])
        self.assertFalse(self.backup.exists())


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class RealRegistryTests(unittest.TestCase):
    """Exercise the real winreg code paths (QueryValueEx returns (data, type))."""

    def setUp(self):
        import uuid
        import winreg
        self.winreg = winreg
        self.path = r'Software\WarrpedUnitTest-' + uuid.uuid4().hex[:12]
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, 'ProxyEnable', 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, 'ProxyServer', 0, winreg.REG_SZ, '127.0.0.1:3067')
            winreg.SetValueEx(key, 'ProxyOverride', 0, winreg.REG_SZ, 'localhost')
        self.addCleanup(self._cleanup)
        p = patch.object(w, 'SYS_REG_PATH', self.path)
        p.start()
        self.addCleanup(p.stop)

    def _cleanup(self):
        with contextlib.suppress(OSError):
            self.winreg.DeleteKey(self.winreg.HKEY_CURRENT_USER, self.path)

    def test_read_write_roundtrip_with_winreg_semantics(self):
        winreg = self.winreg
        expected = {'ProxyEnable': [winreg.REG_DWORD, 0],
                    'ProxyServer': [winreg.REG_SZ, '127.0.0.1:3067'],
                    'ProxyOverride': [winreg.REG_SZ, 'localhost'],
                    'AutoConfigURL': None}
        self.assertEqual(w._sys_read(), expected)
        w._sys_write({'ProxyEnable': [winreg.REG_DWORD, 1],
                      'ProxyServer': [winreg.REG_SZ, '127.0.0.1:41000'],
                      'ProxyOverride': [winreg.REG_SZ, '<local>'],
                      'AutoConfigURL': [winreg.REG_SZ, '']})
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.path, 0, winreg.KEY_QUERY_VALUE) as key:
            self.assertEqual(winreg.QueryValueEx(key, 'ProxyEnable'), (1, winreg.REG_DWORD))
            self.assertEqual(winreg.QueryValueEx(key, 'ProxyServer'), ('127.0.0.1:41000', winreg.REG_SZ))
            self.assertEqual(winreg.QueryValueEx(key, 'ProxyOverride'), ('<local>', winreg.REG_SZ))
            self.assertEqual(winreg.QueryValueEx(key, 'AutoConfigURL'), ('', winreg.REG_SZ))
        w._sys_write(expected)
        self.assertEqual(w._sys_read(), expected)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.path, 0, winreg.KEY_QUERY_VALUE) as key:
            self.assertEqual(winreg.QueryValueEx(key, 'ProxyEnable'), (0, winreg.REG_DWORD))
            self.assertEqual(winreg.QueryValueEx(key, 'ProxyServer'), ('127.0.0.1:3067', winreg.REG_SZ))
            with self.assertRaises(FileNotFoundError):
                winreg.QueryValueEx(key, 'AutoConfigURL')

    def test_enable_release_with_real_registry(self):
        winreg = self.winreg
        original = w._sys_read()
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / 'sysproxy.json'
            with patch.object(w, 'SYS_BACKUP', backup), patch.object(w, 'STATE', Path(tmp)), \
                    patch.object(w, '_notify_wininet', lambda: None):
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.path, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, 'ProxyOverride', 0, winreg.REG_SZ,
                                      '<-loopback>;localhost;127.*')
                original = w._sys_read()
                w.enable_system_proxy(41000)
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.path, 0, winreg.KEY_QUERY_VALUE) as key:
                    self.assertEqual(winreg.QueryValueEx(key, 'ProxyEnable'), (1, winreg.REG_DWORD))
                    self.assertEqual(winreg.QueryValueEx(key, 'ProxyServer'), ('127.0.0.1:41000', winreg.REG_SZ))
                    self.assertEqual(winreg.QueryValueEx(key, 'ProxyOverride'), ('localhost;127.*', winreg.REG_SZ))
                self.assertTrue(w.release_system_proxy())
                self.assertEqual(w._sys_read(), original)


class AutostartRegistryTests(unittest.TestCase):
    """Exercise HKCU ...\\Run helpers with a throwaway value name in the real key."""

    def setUp(self):
        import uuid
        self.winreg = __import__('winreg')
        self.name = 'WarrpedUnitTest-' + uuid.uuid4().hex[:12]
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        with contextlib.suppress(OSError):
            w.delete_run_value(self.name)

    def test_roundtrip_with_winreg_semantics(self):
        winreg = self.winreg
        real_before = w.run_value()
        cmd = r'"C:\Apps\Warrped\Warrped.exe" --tray --connect'
        self.assertIsNone(w.run_value(self.name))
        self.assertFalse(w.delete_run_value(self.name))
        w.set_run_value(cmd, self.name)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, w.RUN_REG_PATH, 0, winreg.KEY_QUERY_VALUE) as key:
            self.assertEqual(winreg.QueryValueEx(key, self.name), (cmd, winreg.REG_SZ))
        self.assertEqual(w.run_value(self.name), cmd)
        other = r'"C:\Portable\Warrped\Warrped.exe" --tray --connect'
        w.set_run_value(other, self.name)
        self.assertEqual(w.run_value(self.name), other)
        self.assertTrue(w.delete_run_value(self.name))
        self.assertIsNone(w.run_value(self.name))
        self.assertFalse(w.delete_run_value(self.name))
        self.assertEqual(w.run_value(), real_before)

    def test_rejects_empty_command(self):
        with self.assertRaises(ValueError):
            w.set_run_value('', self.name)
        with self.assertRaises(ValueError):
            w.set_run_value('   ', self.name)
        self.assertIsNone(w.run_value(self.name))


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.exe1 = self.dir / 'App One.exe'
        self.exe2 = self.dir / 'child.exe'
        self.exe1.write_bytes(b'MZ')
        self.exe2.write_bytes(b'MZ')
        self.cfg = {'upstream': {'host': '127.0.0.1', 'port': 40000},
                    'listeners': {'domains': 41100, 'apps': 41101},
                    'apps': [{'path': str(self.exe1), 'mode': 'via_warp'},
                             {'path': str(self.exe2), 'mode': 'direct'}],
                    'domains': []}

    def test_dll_paths_and_availability(self):
        self.assertEqual(w.tunnel_dll('x64', self.dir).name, 'warrped_tunnel_x64.dll')
        self.assertEqual(w.tunnel_dll('x86', self.dir).name, 'warrped_tunnel_x86.dll')
        self.assertFalse(w.tunnel_available(self.dir / 'missing'))
        folder = self.dir / 'dll'
        folder.mkdir()
        (folder / 'warrped_tunnel_x64.dll').write_bytes(b'MZ')
        self.assertEqual(w.tunnel_available(folder), os.name == 'nt')

    def test_tunnel_config_format_and_atomic_write(self):
        conf = self.dir / 'state' / 'tunnel.conf'
        self.assertTrue(w.write_tunnel_conf(True, 41101, [self.exe1, str(self.exe1).upper(), '', self.exe2],
                                            log=r'C:\logs\tunnel.log', log_all=True, path=conf))
        self.assertEqual(conf.read_text(encoding='utf-8').splitlines(),
                         ['enabled=1', 'port=41101', f'allow={self.exe1}|{self.exe2}',
                          r'log=C:\logs\tunnel.log', 'log_all=1'])
        self.assertFalse((conf.parent / 'tunnel.conf.tmp').exists())
        self.assertTrue(w.write_tunnel_conf(False, 0, [], path=conf))
        self.assertEqual(conf.read_text(encoding='utf-8').splitlines()[:3],
                         ['enabled=0', 'port=0', 'allow='])
        with patch.object(w.os, 'replace', side_effect=OSError('locked')):
            self.assertFalse(w.write_tunnel_conf(True, 41101, [self.exe1], path=conf))
        self.assertFalse(w.write_tunnel_conf(True, 41101, [self.exe1], path=self.exe1 / 'bad.conf'))

    def test_allow_paths_only_for_via_warp_rules(self):
        self.assertEqual(w.tunnel_allow_paths(self.cfg), [str(self.exe1)])
        self.assertEqual(w.tunnel_allow_paths({'apps': []}), [])
        self.assertEqual(w.tunnel_allow_paths({'apps': [{'path': 'x.exe', 'mode': 'direct'}]}), [])

    def test_env_block_is_sorted_and_double_nul_terminated(self):
        self.assertEqual(w._env_block({'b': '2', 'A': '1'}), 'A=1\0b=2\0\0')

    @staticmethod
    def wide_at(blob, base, addr):
        """UTF-16LE NUL-terminated string at an absolute remote address inside blob."""
        raw = blob[addr - base:]
        end = 0
        while raw[end:end + 2] != b'\0\0':
            end += 2
        return raw[:end].decode('utf-16-le')

    @staticmethod
    def ascii_at(blob, base, addr):
        return blob[addr - base:].split(b'\0')[0].decode('ascii')

    def test_tunnel_stub_blobs_and_metadata(self):
        for arch, entry_len in (('x64', 14), ('x86', 5)):
            code, offset, length = w.tunnel_stub(arch)
            self.assertEqual(length, entry_len)
            self.assertGreater(len(code), offset)
            meta = json.loads((w.TUNNEL_DIR / f'stub_{arch}.json').read_text(encoding='utf-8'))
            self.assertEqual((meta['arch'], offset), (arch, meta['stub_offset']))
        self.assertIsNone(w.tunnel_stub('arm64'))
        self.assertIsNone(w.tunnel_stub('x64', self.dir / 'missing'))
        bad = self.dir / 'bad'
        bad.mkdir()
        (bad / 'stub_x64.bin').write_bytes(b'\x90' * 32)
        (bad / 'stub_x64.json').write_text('{"arch":"x86","stub_offset":8}', encoding='utf-8')
        self.assertIsNone(w.tunnel_stub('x64', bad))

    def test_build_stub_blob_layout_x64(self):
        state = {'entry': 0x140001000, 'original': bytes(range(14)), 'protect': 0x20}
        dll = Path(r'C:\Apps\warrped_tunnel_x64.dll')
        base, code = 0x10000000, b'\x90' * 40
        blob = w._build_stub_blob('x64', base, state, dll, r'Local\WarrpedTunnelReady_77', code, 10)
        self.assertEqual(blob[:2], b'\x48\xb9')
        params_addr = struct.unpack_from('<Q', blob, 2)[0]
        self.assertEqual(blob[10:12], b'\x48\xb8')
        stub_addr = struct.unpack_from('<Q', blob, 12)[0]
        self.assertEqual(blob[20:22], b'\xff\xe0')
        params_off = (22 + len(code) + 15) & ~15
        self.assertEqual(params_addr, base + params_off)
        self.assertEqual(stub_addr, base + 22 + 10)
        self.assertEqual(blob[22:22 + len(code)], code)
        fields = struct.unpack_from('<QQQQQQQQII24s', blob, params_off)
        self.assertEqual(fields[0], state['entry'])
        self.assertEqual(fields[8:10], (0x20, 14))
        self.assertEqual(fields[10][:14], state['original'])
        self.assertEqual(fields[10][14:], b'\0' * 10)

        self.assertEqual(self.wide_at(blob, base, fields[1]), str(dll))
        self.assertEqual(self.wide_at(blob, base, fields[2]), 'kernelbase.dll')
        self.assertEqual(self.ascii_at(blob, base, fields[3]), 'LoadLibraryW')
        self.assertEqual(self.ascii_at(blob, base, fields[4]), 'OpenEventW')
        self.assertEqual(self.ascii_at(blob, base, fields[5]), 'WaitForSingleObject')
        self.assertEqual(self.ascii_at(blob, base, fields[6]), 'VirtualProtect')
        self.assertEqual(self.wide_at(blob, base, fields[7]), r'Local\WarrpedTunnelReady_77')

    def test_build_stub_blob_layout_x86(self):
        state = {'entry': 0x401000, 'original': bytes(range(5)), 'protect': 0x40}
        dll = Path(r'C:\Apps\warrped_tunnel_x86.dll')
        base, code = 0x20000000, b'\x90' * 32
        blob = w._build_stub_blob('x86', base, state, dll, r'Local\WarrpedTunnelReady_78', code, 8)
        params_off = (11 + len(code) + 15) & ~15
        self.assertEqual(blob[:1], b'\x68')
        self.assertEqual(struct.unpack_from('<I', blob, 1)[0], base + params_off)
        self.assertEqual(blob[5:6], b'\xe8')
        rel = struct.unpack_from('<i', blob, 6)[0]
        self.assertEqual(base + 10 + rel, base + 11 + 8)
        self.assertEqual(blob[10:11], b'\xc3')
        self.assertEqual(blob[11:11 + len(code)], code)
        fields = struct.unpack_from('<IIIIIIIIII24s', blob, params_off)
        self.assertEqual(fields[0], state['entry'])
        self.assertEqual(fields[8:10], (0x40, 5))
        self.assertEqual(fields[10][:5], state['original'])
        self.assertEqual(self.wide_at(blob, base, fields[1]), str(dll))
        self.assertEqual(self.ascii_at(blob, base, fields[3]), 'LoadLibraryW')
        self.assertEqual(self.wide_at(blob, base, fields[7]), r'Local\WarrpedTunnelReady_78')

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_process_snapshot_details_include_image_names(self):
        plain = w._process_snapshot()
        detailed = w._process_snapshot(details=True)
        pid = os.getpid()
        self.assertIn(pid, detailed)
        self.assertEqual(plain.get(pid), detailed[pid][0])
        self.assertEqual(detailed[pid][1].lower(), Path(sys.executable).name.lower())

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_scan_prefilter_opens_only_rule_chains(self):
        folder = self.dir / 'dll'
        folder.mkdir()
        (folder / 'warrped_tunnel_x64.dll').write_bytes(b'MZ')
        conf = self.dir / 'tunnel.conf'
        detailed = {
            1: (0, 'System'), 4: (0, 'System'),
            10: (1, 'APP ONE.EXE'),            # rule exe1 (via_warp)
            20: (10, 'msedgewebview2.exe'),    # helper child: via_warp at depth 1
            30: (1, 'explorer.exe'),
            40: (30, 'unrelated.exe'),         # no rule anywhere in the chain
            50: (1, 'svchost.exe'),            # unrelated service
            60: (1, 'APP ONE.EXE'),            # same basename, different path: no rule
            70: (30, 'child.exe'),             # rule exe2 (direct): named in rules, no injection
        }
        full = {1: r'C:\Windows\System32\ntoskrnl.exe', 4: None,
                10: str(self.exe1), 20: r'C:\Tools\helper.exe',
                30: r'C:\Windows\explorer.exe', 40: r'C:\Tools\unrelated.exe',
                50: r'C:\Windows\System32\svchost.exe',
                60: r'C:\Other\App One.exe', 70: str(self.exe2)}
        looked = []

        def fake_image(pid):
            looked.append(pid)
            return full.get(pid)

        def fake_inject(pid, folder=None, timeout_ms=5000):
            return 1000 + pid

        watcher = w.TunnelWatcher(self.cfg, 41101, folder=folder, conf_path=conf,
                                  log_path=str(self.dir / 'tunnel.log'), interval=60)
        with patch.object(w, '_process_snapshot', return_value=detailed) as snapshot, \
                patch.object(w, 'process_image', side_effect=fake_image), \
                patch.object(w, 'inject_tunnel', side_effect=fake_inject) as inject, \
                patch.object(w, 'process_create_time', return_value=None):
            added = watcher.scan_once()
        snapshot.assert_called_once_with(details=True)
        self.assertEqual(sorted(added), [10, 20])
        self.assertEqual([c.args[0] for c in inject.call_args_list], [10, 20])
        # Only chains with a rule-named exe are opened; unrelated processes never are.
        # System pids (<= 4) such as pid 1 are never inspected by app_route() either.
        self.assertEqual(sorted(set(looked)), [10, 20, 30, 60, 70])
        for pid in (1, 4, 40, 50):
            self.assertNotIn(pid, looked)
        allowed = {os.path.normcase(p) for p in watcher.allow}
        self.assertEqual(allowed, {os.path.normcase(str(self.exe1)),
                                   os.path.normcase(r'C:\Tools\helper.exe')})

    @unittest.skipUnless(os.name == 'nt' and w.tunnel_available(), 'Windows with bundled tunnel DLLs only')
    def test_spawn_tunneled_injects_dll_before_entry(self):
        env = os.environ.copy()
        env['WARPPED_TUNNEL_POLICY'] = str(self.dir / 'missing-tunnel.conf')  # keep the hook passive
        cmd = os.environ.get('COMSPEC', r'C:\Windows\System32\cmd.exe')
        with self.assertLogs(w.LOG, level='INFO') as logs:
            rc = w.spawn_tunneled([cmd, '/c', 'exit', '7'], env, timeout_ms=5000)
        self.assertEqual(rc, 7)
        self.assertIn('Tunnel DLL injected into pid=', '\n'.join(logs.output))
        self.assertIn('before entry', '\n'.join(logs.output))

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_spawn_tunneled_without_dll_still_runs_child(self):
        cmd = os.environ.get('COMSPEC', r'C:\Windows\System32\cmd.exe')
        with self.assertLogs(w.LOG, level='INFO') as logs:
            rc = w.spawn_tunneled([cmd, '/c', 'exit', '5'], os.environ.copy(),
                                  folder=self.dir, timeout_ms=300)
        self.assertEqual(rc, 5)
        self.assertIn('Tunnel bootstrap unavailable', '\n'.join(logs.output))

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_watcher_injects_chain_and_tracks_children(self):
        folder = self.dir / 'dll'
        folder.mkdir()
        (folder / 'warrped_tunnel_x64.dll').write_bytes(b'MZ')
        conf = self.dir / 'tunnel.conf'
        snap = {10: 1, 20: 10, 30: 1, 40: 30, 100: 1, 4: 0}
        images = {10: str(self.exe1), 20: r'C:\Tools\helper.exe', 30: r'C:\Other\x.exe',
                  40: str(self.exe2), 100: r'C:\Windows\explorer.exe',
                  4: r'C:\Windows\System32\ntoskrnl.exe'}
        watcher = w.TunnelWatcher(self.cfg, 41101, folder=folder, conf_path=conf,
                                  log_path=str(self.dir / 'tunnel.log'), interval=60)
        self.assertTrue(watcher.available)
        calls = []

        def fake_inject(pid, folder=None, timeout_ms=5000):
            calls.append(pid)
            return 1000 + pid

        with patch.object(w, 'inject_tunnel', side_effect=fake_inject), \
                patch.object(w, 'process_create_time', return_value=None):
            added = watcher.scan_once(snapshot=snap, images=images)
        self.assertEqual(sorted(added), [10, 20])
        self.assertEqual(sorted(calls), [10, 20])
        self.assertEqual(sorted(watcher.injected), [10, 20])
        self.assertIn(os.path.normcase(r'C:\Tools\helper.exe'), watcher.allow_keys)
        lines = conf.read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[0], 'enabled=1')
        self.assertEqual(lines[1], 'port=41101')
        allow = lines[2][len('allow='):].split('|')
        self.assertIn(os.path.normcase(str(self.exe1)), {os.path.normcase(p) for p in allow})
        self.assertIn(os.path.normcase(r'C:\Tools\helper.exe'), {os.path.normcase(p) for p in allow})
        self.assertNotIn(os.path.normcase(str(self.exe2)), {os.path.normcase(p) for p in allow})

        with patch.object(w, 'inject_tunnel', side_effect=fake_inject), \
                patch.object(w, 'process_create_time', return_value=None):
            self.assertEqual(watcher.scan_once(snapshot=snap, images=images), [])
        self.assertEqual(sorted(calls), [10, 20])

        # PID reuse: same pid but a new creation time is injected again; 20 still matches.
        watcher.injected[10] = 5

        def created(pid):
            return 1020 if pid == 20 else 999

        with patch.object(w, 'inject_tunnel', side_effect=fake_inject), \
                patch.object(w, 'process_create_time', side_effect=created):
            added = watcher.scan_once(snapshot=snap, images=images)
        self.assertEqual(added, [10])
        self.assertEqual(watcher.injected, {10: 1010, 20: 1020})
        self.assertEqual(sorted(calls), [10, 10, 20])

        # Processes that exited are forgotten.
        watcher.injected[10] = 1010
        with patch.object(w, 'inject_tunnel', side_effect=fake_inject), \
                patch.object(w, 'process_create_time', side_effect=created):
            watcher.scan_once(snapshot={k: v for k, v in snap.items() if k not in (10, 20)}, images=images)
        self.assertEqual(watcher.injected, {})
        watcher.stop()
        self.assertIn('enabled=0', conf.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_watcher_skips_failed_injections_until_process_exits(self):
        folder = self.dir / 'dll'
        folder.mkdir()
        (folder / 'warrped_tunnel_x64.dll').write_bytes(b'MZ')
        conf = self.dir / 'tunnel.conf'
        snap = {10: 1}
        images = {10: str(self.exe1)}
        watcher = w.TunnelWatcher(self.cfg, 41101, folder=folder, conf_path=conf,
                                  log_path=str(self.dir / 'tunnel.log'), interval=60)
        calls = []

        def fail_inject(pid, folder=None, timeout_ms=5000):
            calls.append(pid)
            return None

        with patch.object(w, 'inject_tunnel', side_effect=fail_inject):
            self.assertEqual(watcher.scan_once(snapshot=snap, images=images), [])
            self.assertEqual(watcher.scan_once(snapshot=snap, images=images), [])
            self.assertEqual(calls, [10])
            self.assertEqual(watcher.scan_once(snapshot={1: 0}, images={}), [])
            self.assertEqual(watcher.skipped, set())
            self.assertEqual(watcher.scan_once(snapshot=snap, images=images), [])
        self.assertEqual(calls, [10, 10])
        self.assertEqual(watcher.injected, {})

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_watcher_without_rules_or_snapshot_does_nothing(self):
        folder = self.dir / 'dll'
        folder.mkdir()
        (folder / 'warrped_tunnel_x64.dll').write_bytes(b'MZ')
        watcher = w.TunnelWatcher({'apps': []}, 41101, folder=folder,
                                  conf_path=self.dir / 'tunnel.conf', interval=60)
        with patch.object(w, 'inject_tunnel') as inject:
            self.assertEqual(watcher.scan_once(snapshot={10: 1}, images={10: str(self.exe1)}), [])
            self.assertEqual(watcher.scan_once(snapshot={}, images={}), [])
            inject.assert_not_called()


class ApplyTunnelTests(unittest.TestCase):
    def test_apply_runs_watcher_between_start_and_stop(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        cfg = {'upstream': {'host': '127.0.0.1', 'port': 40000},
               'listeners': {'domains': 0, 'apps': 0}, 'apps': [], 'domains': []}
        events = []

        class FakeWatcher:
            def __init__(self, cfg, port):
                events.append(('init', port))
                self.available = True
                self.allow = [r'C:\Apps\One.exe']

            def write_conf(self, enabled=True):
                events.append(('conf', enabled))
                return True

            def scan_once(self):
                events.append(('scan',))

            def start(self):
                events.append(('start',))

            def stop(self):
                events.append(('stop',))

        results = []
        with patch.object(w, 'STATE', base), patch.object(w, 'SESSION', base / 'session.json'), \
                patch.object(w, 'TunnelWatcher', FakeWatcher), \
                patch.object(w, 'release_system_proxy', return_value=False), \
                patch('builtins.print'):
            thread = threading.Thread(target=lambda: results.append(w.apply(cfg)), daemon=True)
            thread.start()
            for _ in range(250):
                if (base / 'session.json').exists() and events and events[-1] == ('start',):
                    break
                time.sleep(0.02)
            self.assertTrue(w.session_alive())
            w.control('stop')
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(results, [None])
        self.assertEqual([e[0] for e in events], ['init', 'conf', 'scan', 'start', 'stop'])

    def test_apply_skips_watcher_when_unavailable_or_conf_fails(self):
        cases = [('unavailable', False, True, []),
                 ('conf_fails', True, False, [('conf', True)])]
        for name, available, conf_ok, expected in cases:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            base = Path(tmp.name)
            cfg = {'upstream': {'host': '127.0.0.1', 'port': 40000},
                   'listeners': {'domains': 0, 'apps': 0}, 'apps': [], 'domains': []}
            events = []

            class FakeWatcher:
                def __init__(self, cfg, port):
                    self.available = available
                    self.allow = []

                def write_conf(self, enabled=True):
                    events.append(('conf', enabled))
                    return conf_ok

                def scan_once(self):
                    events.append(('scan',))

                def start(self):
                    events.append(('start',))

                def stop(self):
                    events.append(('stop',))

            with patch.object(w, 'STATE', base), patch.object(w, 'SESSION', base / 'session.json'), \
                    patch.object(w, 'TunnelWatcher', FakeWatcher), \
                    patch.object(w, 'release_system_proxy', return_value=False), \
                    patch('builtins.print'):
                thread = threading.Thread(target=w.apply, args=(cfg,), daemon=True)
                thread.start()
                for _ in range(250):
                    if (base / 'session.json').exists():
                        break
                    time.sleep(0.02)
                self.assertTrue(w.session_alive())
                w.control('stop')
                thread.join(5)
                self.assertFalse(thread.is_alive())
            self.assertEqual(events, expected, name)

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_apply_listens_on_ipv4_and_ipv6_loopback(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
                probe.bind(('::1', 0))
        except OSError:
            self.skipTest('IPv6 loopback is unavailable')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        ports = []
        for _ in range(2):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('127.0.0.1', 0))
                ports.append(s.getsockname()[1])
        cfg = {'upstream': {'host': '127.0.0.1', 'port': 1},  # closed port -> 502 after the route
               'listeners': {'domains': ports[0], 'apps': ports[1]}, 'apps': [], 'domains': []}

        class FakeWatcher:
            available = False
            allow = []

            def __init__(self, cfg, port):
                pass

            def write_conf(self, enabled=True):
                return False

            def scan_once(self):
                pass

            def start(self):
                pass

            def stop(self):
                pass

        with patch.object(w, 'STATE', base), patch.object(w, 'SESSION', base / 'session.json'), \
                patch.object(w, 'TunnelWatcher', FakeWatcher), \
                patch.object(w, 'release_system_proxy', return_value=False), \
                patch('builtins.print'), self.assertLogs(w.LOG, level='INFO') as logs:
            thread = threading.Thread(target=w.apply, args=(cfg,), daemon=True)
            thread.start()
            for _ in range(250):
                if (base / 'session.json').exists() and w.session_alive():
                    break
                time.sleep(0.02)
            try:
                for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
                    with socket.socket(family, socket.SOCK_STREAM) as client:
                        client.settimeout(5)
                        client.connect((host, ports[0]))
                        client.sendall(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n')
                        reply = client.recv(4096)
                    self.assertTrue(reply.startswith(b'HTTP/1.1 502 Bad Gateway'), (host, reply))
            finally:
                w.control('stop')
                thread.join(5)
        self.assertFalse(thread.is_alive())
        output = '\n'.join(logs.output)
        line = f'CONNECT example.com:443 via_warp [domains:{ports[0]} rule=default]'
        self.assertEqual(output.count(line), 2, output)


class PingTests(unittest.TestCase):
    """gstatic ping tests: two arms (WARP SOCKS5 / direct), each with route proof, no network."""

    UP = {'host': '127.0.0.1', 'port': 40000}

    class _FakeSock:
        def __init__(self, tag):
            self.tag = tag

        def close(self):
            pass

    def _drive(self, plans, samples=2, cfg=None):
        """Run ping_gstatic with fake HTTPS responses keyed by (transport, host).

        plans[(tag, host)] is a FIFO list of (status, body, ms) tuples or exceptions.
        Returns (result, seen) where seen records every transport opened.
        """
        plans = {k: list(v) for k, v in plans.items()}
        seen = []

        def fake_socks(host, port, upstream):
            seen.append(('socks', host, port, upstream.get('host'), upstream.get('port')))
            return self._FakeSock('socks')

        def fake_tcp(addr, timeout=None):
            seen.append(('tcp', addr[0], addr[1]))
            return self._FakeSock('tcp')

        def fake_https_get(opener, host, path, timeout=10):
            raw = opener()
            tag = raw.tag
            raw.close()
            queue = plans.get((tag, host))
            if not queue:
                raise AssertionError(f'unexpected HTTPS GET {host}{path} via {tag}')
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with patch.object(w, 'socks_connect', fake_socks), \
                patch.object(w.socket, 'create_connection', fake_tcp), \
                patch.object(w, '_https_get', fake_https_get):
            result = w.ping_gstatic(cfg or {'upstream': self.UP}, samples)
        return result, seen

    @staticmethod
    def _plan(samples, ping_ms=100.0, sock_warp='on', tcp_warp='off'):
        trace = lambda warp: f'warp={warp}\nip=203.0.113.9\ncolo=HEL\nloc=RU\n'.encode()
        return {
            ('socks', w.PING_HOST): [(204, b'', ping_ms + i * 10) for i in range(samples)],
            ('socks', w.TRACE_HOST): [(200, trace(sock_warp), 5.0)],
            ('tcp', w.PING_HOST): [(204, b'', ping_ms - 20 + i * 10) for i in range(samples)],
            ('tcp', w.TRACE_HOST): [(200, trace(tcp_warp), 5.0)],
        }

    def test_ping_gstatic_both_arms_ok(self):
        result, seen = self._drive(self._plan(2, ping_ms=100.0))
        self.assertTrue(result['ok'])
        self.assertEqual(result['samples'], 2)
        self.assertEqual(result['host'], 'www.gstatic.com')
        self.assertEqual(result['url'], 'https://www.gstatic.com/generate_204')
        warp, direct = result['via_warp'], result['direct']
        self.assertEqual(warp['label'], 'Через WARP')
        self.assertEqual(direct['label'], 'Напрямую')
        self.assertTrue(warp['ok'] and direct['ok'])
        self.assertEqual(warp['transport'], 'SOCKS5 127.0.0.1:40000')
        self.assertEqual(direct['transport'], 'без прокси')
        # ping_ms=100: Warp samples round to 100.0 and 110.0; direct -20 -> 80.0 and 90.0
        self.assertEqual(warp['samples'], [100.0, 110.0])
        self.assertEqual((warp['avg'], warp['min']), (105.0, 100.0))
        self.assertEqual(direct['samples'], [80.0, 90.0])
        self.assertEqual((direct['avg'], direct['min']), (85.0, 80.0))
        for arm in (warp, direct):
            self.assertEqual((arm['http'], arm['bytes'], arm['error']), (204, 0, ''))
        self.assertEqual(warp['route'], {'ok': True, 'warp': 'on', 'ip': '203.0.113.9',
                                         'colo': 'HEL', 'loc': 'RU', 'error': ''})
        self.assertTrue(direct['route']['ok'])
        self.assertEqual(direct['route']['warp'], 'off')
        # 2 pings + 1 trace per arm; each arm used its own transport (SOCKS5 upstream vs raw TCP)
        self.assertEqual(seen.count(('socks', w.PING_HOST, 443, '127.0.0.1', 40000)), 2)
        self.assertEqual(seen.count(('socks', w.TRACE_HOST, 443, '127.0.0.1', 40000)), 1)
        self.assertEqual(seen.count(('tcp', w.PING_HOST, 443)), 2)
        self.assertEqual(seen.count(('tcp', w.TRACE_HOST, 443)), 1)
        self.assertEqual(len(seen), 6)

    def test_ping_gstatic_flags_bad_route_and_missing_samples(self):
        # Direct arm answers gstatic, but its trace says warp=on -> not direct.
        result, _ = self._drive(self._plan(2, tcp_warp='on'))
        self.assertFalse(result['ok'])
        self.assertTrue(result['via_warp']['ok'])
        direct = result['direct']
        self.assertEqual(len(direct['samples']), 2)
        self.assertFalse(direct['route']['ok'])
        self.assertFalse(direct['ok'])
        self.assertEqual(w.ping_verdict(direct), 'не напрямую (warp=on)')

        # WARP arm fails on the 2nd sample: keeps the 1st, records the error, ok=False.
        plan = self._plan(2)
        plan[('socks', w.PING_HOST)][1] = OSError('timed out')
        result, _ = self._drive(plan)
        self.assertFalse(result['ok'])
        warp = result['via_warp']
        self.assertEqual(warp['samples'], [100.0])
        self.assertEqual((warp['avg'], warp['min']), (100.0, 100.0))
        self.assertEqual(warp['error'], 'timed out')
        self.assertTrue(warp['route']['ok'])
        self.assertFalse(warp['ok'])

    def test_ping_gstatic_rejects_non_204_and_reports_empty_arm(self):
        plan = self._plan(2)
        plan[('socks', w.PING_HOST)] = [(200, b'no-content?', 40.0)]
        plan[('tcp', w.PING_HOST)] = [OSError('unreachable')]
        result, _ = self._drive(plan)
        self.assertFalse(result['ok'])
        warp, direct = result['via_warp'], result['direct']
        self.assertEqual((warp['http'], warp['bytes']), (200, 11))
        self.assertEqual(warp['samples'], [])
        self.assertIsNone(warp['avg'])
        self.assertIn('HTTP 200', warp['error'])
        self.assertEqual((direct['samples'], direct['avg'], direct['min']), ([], None, None))
        self.assertEqual(direct['error'], 'unreachable')
        self.assertFalse(direct['ok'])

    def test_ping_samples_are_clamped(self):
        result, seen = self._drive(self._plan(10), samples=99)
        self.assertEqual(result['samples'], 10)
        self.assertEqual(seen.count(('socks', w.PING_HOST, 443, '127.0.0.1', 40000)), 10)
        result, seen = self._drive(self._plan(1), samples=0)
        self.assertEqual(result['samples'], 1)
        self.assertEqual(seen.count(('tcp', w.PING_HOST, 443)), 1)

    def test_ping_verdict(self):
        self.assertEqual(w.ping_verdict({'mode': 'via_warp', 'route': {'ok': True, 'warp': 'on'}}),
                         'WARP подтверждён')
        self.assertEqual(w.ping_verdict({'mode': 'via_warp', 'route': {'ok': False, 'warp': 'off'}}),
                         'WARP не подтверждён (warp=off)')
        self.assertEqual(w.ping_verdict({'mode': 'via_warp', 'route': {'ok': False, 'error': 'boom'}}),
                         'маршрут не проверен')
        self.assertEqual(w.ping_verdict({'mode': 'direct', 'route': {'ok': True, 'warp': 'off'}}),
                         'напрямую подтверждено')
        self.assertEqual(w.ping_verdict({'mode': 'direct', 'route': {'ok': False, 'warp': 'on'}}),
                         'не напрямую (warp=on)')
        self.assertEqual(w.ping_verdict({'mode': 'direct', 'route': {'ok': False, 'error': 'dns'}}),
                         'маршрут не проверен')

    def test_ping_route_trace_errors(self):
        plan = self._plan(1)
        plan[('socks', w.TRACE_HOST)] = [OSError('tls reset')]
        plan[('tcp', w.TRACE_HOST)] = [(503, b'', 5.0)]
        result, _ = self._drive(plan, samples=1)
        self.assertFalse(result['via_warp']['route']['ok'])
        self.assertEqual(result['via_warp']['route']['error'], 'tls reset')
        self.assertEqual(w.ping_verdict(result['via_warp']), 'маршрут не проверен')
        self.assertEqual(result['direct']['route']['error'], 'trace HTTP 503')
        self.assertFalse(result['ok'])

    def test_ping_cli_text_and_json(self):
        def setup(plans):
            queues = {k: list(v) for k, v in plans.items()}

            def fake_https_get(opener, host, path, timeout=10):
                raw_sock = opener()
                tag = raw_sock.tag
                raw_sock.close()
                item = queues[(tag, host)].pop(0)
                if isinstance(item, Exception):
                    raise item
                return item
            return fake_https_get

        with patch.object(w, 'socks_connect', lambda h, p, u: self._FakeSock('socks')), \
                patch.object(w.socket, 'create_connection', lambda a, timeout=None: self._FakeSock('tcp')):
            with patch.object(w, '_https_get', setup(self._plan(2))):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = w.ping_cli({'upstream': self.UP}, samples=2)
            out = buf.getvalue()
            self.assertEqual(code, 0)
            self.assertIn('gstatic https://www.gstatic.com/generate_204', out)
            self.assertIn('Через WARP (SOCKS5 127.0.0.1:40000)', out)
            self.assertIn('Напрямую (без прокси)', out)
            self.assertIn('среднее 105.0 мс', out)
            self.assertIn('HTTP 204 · 0 байт', out)
            self.assertIn('warp=on ip=203.0.113.9 colo=HEL → WARP подтверждён', out)
            self.assertIn('warp=off ip=203.0.113.9 colo=HEL → напрямую подтверждено', out)
            self.assertIn('Ping OK: оба маршрута подтверждены.', out)

            # Direct arm's trace reports warp=on -> not direct -> exit code 1, still valid JSON.
            fail_plan = self._plan(2, tcp_warp='on')
            with patch.object(w, '_https_get', setup(fail_plan)):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = w.ping_cli({'upstream': self.UP}, samples=2, as_json=True)
            self.assertEqual(code, 1)
            parsed = json.loads(buf.getvalue())
            self.assertFalse(parsed['ok'])
            self.assertFalse(parsed['direct']['route']['ok'])
            self.assertEqual(parsed['via_warp']['avg'], 105.0)

            with patch.object(w, '_https_get', setup(self._plan(2, tcp_warp='on'))):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = w.ping_cli({'upstream': self.UP}, samples=2)
            out = buf.getvalue()
            self.assertEqual(code, 1)
            self.assertIn('→ не напрямую (warp=on)', out)
            self.assertIn('Ping FAILED: gstatic или маршрут не подтверждены.', out)


class CliDefaultTests(unittest.TestCase):
    def _run(self, td, argv):
        with patch.object(w, 'CONFIG', Path(td) / 'config.yaml'), \
                patch.object(w, 'STATE', Path(td)), \
                patch.object(w, 'recover_system_proxy', lambda *a, **k: False), \
                patch.object(w.logging, 'basicConfig', lambda **k: None), \
                patch.object(w, 'LOG', w.logging.getLogger('warrped-test')), \
                patch.object(sys, 'argv', ['warrped.py', *argv]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = w.main()
            return code, buf.getvalue()

    def test_cli_default_show_and_set(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = {'upstream': {'host': '127.0.0.1', 'port': 40000},
                   'listeners': {'domains': 41000, 'apps': 41001},
                   'apps': [], 'domains': [{'name': 'example.com', 'mode': 'direct'}]}
            (Path(td) / 'config.yaml').write_text(w.yaml.safe_dump(cfg, sort_keys=False), encoding='utf-8')
            code, out = self._run(td, ['default'])
            self.assertEqual(code, 0)
            self.assertIn('Default route: via_warp', out)
            code, out = self._run(td, ['default', 'direct'])
            self.assertEqual(code, 0)
            self.assertIn('Default route: direct', out)
            saved = w.yaml.safe_load((Path(td) / 'config.yaml').read_text(encoding='utf-8'))
            self.assertEqual(saved['domains'], [{'name': 'example.com', 'mode': 'direct'},
                                                {'name': '*', 'mode': 'direct'}])
            code, out = self._run(td, ['default'])
            self.assertIn('Default route: direct', out)
            code, out = self._run(td, ['default', 'via_warp'])
            saved = w.yaml.safe_load((Path(td) / 'config.yaml').read_text(encoding='utf-8'))
            self.assertEqual(saved['domains'], [{'name': 'example.com', 'mode': 'direct'}])
            code, out = self._run(td, ['add', 'domain', '*', 'direct'])
            code, out = self._run(td, ['remove', 'domain', '*'])
            saved = w.yaml.safe_load((Path(td) / 'config.yaml').read_text(encoding='utf-8'))
            self.assertEqual(saved['domains'], [{'name': 'example.com', 'mode': 'direct'}])


if __name__ == '__main__':
    unittest.main()
