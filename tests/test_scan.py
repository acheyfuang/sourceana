"""Runs the scanner against local servers. Nothing here touches the internet."""
import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.server import AWS_KEY, STRIPE_KEY, make_server
from sourceana.cli import main
from sourceana.report import build_html, build_json, build_text
from sourceana.scanner import Scan, Scanner
from sourceana.sourcemap import read_sources
from sourceana.web import Client, parse_headers


def start(server):
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    return f'http://127.0.0.1:{server.server_port}/'


class Site:
    """A server that serves a dict of pages and records the requests."""

    def __init__(self, pages):
        self.pages = pages
        self.requests = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.requests.append((self.path, dict(self.headers)))
                body, headers = site.pages.get(self.path.split('?')[0], (None, {}))
                status = 404 if body is None else 302 if 'Location' in headers else 200
                body = (body or '').encode()
                self.send_response(status)
                for name, value in {'Content-Type': 'text/html', 'Content-Length': len(body), **headers}.items():
                    self.send_header(name, str(value))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = start(self.server)

    @property
    def paths(self):
        return [path for path, _ in self.requests]


JS = {'Content-Type': 'text/javascript'}


def run_scan(url, headers='', skip=(), same_host=False, **options):
    scan = Scan()
    client = Client(url, parse_headers(headers), skip=skip)
    Scanner(scan, client, same_host, log=lambda message: None).run(url, **options)
    return scan


class ScanTestCase(unittest.TestCase):
    def site(self, pages):
        site = Site(pages)
        self.addCleanup(site.server.server_close)
        self.addCleanup(site.server.shutdown)
        return site


class HeaderTests(ScanTestCase):
    def test_parse_headers(self):
        self.assertEqual(parse_headers('Cookie: a=1; b=x:y; Authorization: Bearer X'),
                         {'Cookie': 'a=1; b=x:y', 'Authorization': 'Bearer X'})

    def test_headers_stay_on_the_target(self):
        other = self.site({'/cdn.js': ('x=1', JS), '/hop.js': ('x=1', JS)})
        site = self.site({
            '/': (f'<script src="/a.js"></script><script src="{other.url}cdn.js"></script>'
                  '<script src="/hop.js"></script><a href="/next">n</a>', {'Set-Cookie': 'a=changed'}),
            '/a.js': ('x=1', JS),
            '/hop.js': ('', {'Location': f'{other.url}hop.js'}),
            '/next': ('hello', {}),
        })
        run_scan(site.url, headers='Cookie: a=1; b=2; X-Key: abc', crawl=True)

        self.assertIn('/next', site.paths)
        for path, headers in site.requests:
            self.assertEqual((headers.get('Cookie'), headers.get('X-Key')), ('a=1; b=2', 'abc'), path)
        self.assertEqual(sorted(other.paths), ['/cdn.js', '/hop.js'])
        for path, headers in other.requests:
            self.assertNotIn('X-Key', headers, path)
            self.assertNotIn('b=2', headers.get('Cookie', ''), path)

    def test_no_headers_after_https_downgrade(self):
        client = Client('https://example.com/')
        self.assertTrue(client.can_send_headers('https://example.com/a'))
        self.assertFalse(client.can_send_headers('http://example.com/a'))


class CrawlTests(ScanTestCase):
    def test_skip(self):
        site = self.site({
            '/': ('<a href="/account/Logout">1</a><a href="/i.php?action=logout">2</a><a href="/log%6Fut2">3</a>'
                  '<a href="/go">4</a><a href="/team">5</a><script src="/logout.js"></script>', {}),
            '/go': ('', {'Location': '/logout'}),
            '/team': ('team', {}),
            '/sitemap.xml': ('<loc>/logout-all</loc>', {'Content-Type': 'text/xml'}),
        })
        scan = run_scan(site.url, skip=['LOGOUT'], crawl=True)
        self.assertEqual(set(site.paths), {'/', '/go', '/team', '/robots.txt', '/sitemap.xml'})
        self.assertEqual(len(scan.pages[0].skipped), 4)

    def test_limits(self):
        pages = {f'/{n}': (f'<a href="/{n + 1}">next</a>', {}) for n in range(10)}
        site = self.site({**pages, '/': pages['/0']})
        self.assertEqual(len(run_scan(site.url, crawl=True, max_depth=3).pages), 4)
        self.assertEqual(len(run_scan(site.url, crawl=True, max_depth=9, max_pages=2).pages), 2)
        self.assertEqual(len(run_scan(site.url).pages), 1)

    def test_shared_files_are_downloaded_once(self):
        page = '<script src="/a.js"></script><a href="/">home</a><a href="/two">2</a><a href="/two#x">2</a>'
        site = self.site({'/': (page, {}), '/two': (page, {}), '/a.js': ('x=1', JS)})
        run_scan(site.url, crawl=True, max_depth=3)
        self.assertEqual(site.paths.count('/a.js'), 1)
        self.assertEqual(site.paths.count('/two'), 1)
        self.assertEqual(site.paths.count('/'), 1)

    def test_relative_links_after_redirect(self):
        site = self.site({
            '/': ('<a href="/docs/">docs</a>', {}),
            '/docs': ('', {'Location': '/docs/'}),
            '/docs/': ('<a href="deep">deep</a>', {}),
            '/docs/deep': ('deep', {}),
        })
        run_scan(site.url, crawl=True, max_depth=2)
        self.assertIn('/docs/deep', site.paths)

    def test_crawl_stays_on_the_host(self):
        other = self.site({'/': ('bob@example.com', {})})
        site = self.site({'/': (f'<a href="/out">o</a><a href="{other.url}">x</a>', {}),
                          '/out': ('', {'Location': other.url})})
        scan = run_scan(site.url, crawl=True)
        self.assertEqual(other.paths, [])
        self.assertIn('another host', scan.pages[1].error)

    def test_same_host(self):
        other = self.site({'/cdn.js': ('x=1', JS)})
        site = self.site({'/': (f'<script src="{other.url}cdn.js"></script>', {})})
        run_scan(site.url, same_host=True)
        self.assertEqual(other.paths, [])

    def test_not_found_page_is_not_a_file(self):
        site = self.site({'/': ('<a href="/.env">e</a><a href="/index.php.bak">b</a>', {}),
                          '/.env': ('<!DOCTYPE html><p>password: hunter2</p>', {}),
                          '/index.php.bak': ('<html><?php $password = "hunter2"; ?>', {})})
        scan = run_scan(site.url)
        exposed = [finding.text for finding in scan.findings.values() if finding.kind == 'Exposed file']
        self.assertEqual(exposed, [f'{site.url}index.php.bak'])

    def test_bad_links_and_dead_servers(self):
        site = self.site({'/': ('<a href="http://[bad">1</a><a href="javascript:alert(1)">2</a>'
                                '<script src="http://127.0.0.1:1/x.js"></script><a>3</a>', {}),
                          '/loop': ('', {'Location': '/loop'})})
        self.assertTrue(run_scan(site.url).files[0].error)
        self.assertIn('redirects', run_scan(site.url + 'loop').pages[0].error)
        self.assertTrue(run_scan('http://127.0.0.1:1/').pages[0].error)


class SourceMapTests(ScanTestCase):
    MAP = {'sources': ['webpack://app/./src/a.js', 'node_modules/x.js', None, 'b.js'],
           'sourcesContent': ['// password: hunter2', 'password="library1"', None]}

    def test_read_sources(self):
        self.assertEqual(read_sources(json.dumps(self.MAP)), [('src/a.js', '// password: hunter2'), ('b.js', None)])
        self.assertEqual(len(read_sources(json.dumps({'sections': [{'map': self.MAP}]}))), 2)

    def test_broken_maps(self):
        for text in ('', 'null', '[]', '{}', '{"sources": 5}', '{"sections": [1, {}]}', '[' * 100_000):
            with self.subTest(text[:20]), self.assertRaises(ValueError):
                read_sources(text)

    def test_inline_header_and_missing_maps(self):
        data = base64.b64encode(json.dumps(self.MAP).encode()).decode()
        site = self.site({
            '/': ('<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script>', {}),
            '/a.js': (f'x=1\n//# sourceMappingURL=data:application/json;base64,{data}', JS),
            '/b.js': ('x=1', {**JS, 'SourceMap': '/b.map'}),
            '/b.map': (json.dumps(self.MAP), {'Content-Type': 'application/json'}),
            '/c.js': ('x=1\n//# sourceMappingURL=missing.map', JS),
        })
        scan = run_scan(site.url)
        maps = [finding.text for finding in scan.findings.values() if finding.kind == 'Source map']
        self.assertEqual(maps, [f'{site.url}a.js', f'{site.url}b.map'])
        self.assertIn(('Possible secret', 'password = hunter2'), scan.findings)
        self.assertNotIn(('Possible secret', 'password = library1'), scan.findings)


class ReportTests(ScanTestCase):
    def test_hostile_page(self):
        attack = '<img src=x onerror=alert(1)>'
        site = self.site({
            '/': (f'<title>&lt;script&gt;alert(1)&lt;/script&gt;</title><!-- {attack} password: "><script>x1 -->'
                  '<a href="javascript:alert(1)">j</a><form action="/&quot;&gt;&lt;script&gt;">'
                  '<input name="&lt;script&gt;"></form><script src="/a.js"></script>\x1b[31m', {}),
            '/a.js': (f'</pre><script>alert(2)</script>{attack} api_key="</code><script>1" "/api/<b>"', JS),
        })
        scan = run_scan(site.url)
        html = build_html(scan)
        self.assertNotIn('<script', html)
        self.assertNotIn('<img', html)
        self.assertNotIn('href="javascript:', html)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html)
        self.assertNotIn('\x1b', build_text(scan))
        json.loads(build_json(scan))

    def test_big_minified_file(self):
        script = 'var a=1;' * 200_000 + 'password="hunter2";' + 'var a=1;' * 200_000
        site = self.site({'/': ('<script src="/a.js"></script>', {}), '/a.js': (script, JS)})
        html = build_html(run_scan(site.url))
        self.assertIn('<mark>hunter2</mark>', html)
        self.assertLess(len(html), 50_000)

    def test_links_to_lines_exist(self):
        server = make_server()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        html = build_html(run_scan(start(server), crawl=True))
        targets = set(part.split('"')[0] for part in html.split('href="#')[1:])
        self.assertGreater(len(targets), 5)
        for target in targets:
            self.assertIn(f'id="{target}"', html)


class DemoTests(unittest.TestCase):
    """The whole tool, from the command line, on the demo shop."""

    @classmethod
    def setUpClass(cls):
        cls.server = make_server()
        cls.url = start(cls.server)
        cls.folder = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.folder.cleanup()

    def path(self, name):
        return os.path.join(self.folder.name, name)

    def run_cli(self, *args):
        output = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        with contextlib.redirect_stdout(output):
            main(args)
        output.seek(0)
        return output.read()

    def test_findings(self):
        self.run_cli('-u', self.url, '-c', '--skip', 'logout', '--json', self.path('a.json'), '-o', self.path('a.html'))
        with open(self.path('a.json'), encoding='utf-8') as f:
            results = json.load(f)
        findings = {finding['text']: finding for finding in results['findings']}

        self.assertEqual(findings[STRIPE_KEY]['locations'], [f'{self.url}static/app.js.map > src/config.js:8'])
        self.assertEqual(findings[AWS_KEY]['locations'], [f'{self.url}backup/site.conf:5'])
        self.assertIn('password = Winter2025!', findings)
        self.assertIn('press@shop.example.com', findings)  # only reachable through the sitemap
        self.assertIn('/api/internal/users/export', results['endpoints'])
        self.assertIn(f'{self.url}admin/', results['disallowed'])
        self.assertTrue(os.path.getsize(self.path('a.html')))

    def test_compare(self):
        self.run_cli('-u', self.url, '-c', '--json', self.path('old.json'))
        with open(self.path('old.json'), encoding='utf-8') as f:
            old = json.load(f)
        old['findings'] = [finding for finding in old['findings'] if finding['text'] != AWS_KEY]
        old['findings'].append({'type': 'Email', 'text': 'gone@example.com'})
        with open(self.path('old.json'), 'w', encoding='utf-8') as f:
            json.dump(old, f)

        output = self.run_cli('-u', self.url, '-c', '--compare', self.path('old.json'))
        self.assertIn('1 new, 1 no longer seen', output)
        self.assertIn(f'{AWS_KEY} (new)', output)
        self.assertIn('Email: gone@example.com', output)

    def test_url_list(self):
        with open(self.path('urls.txt'), 'w') as f:
            f.write(f'{self.url}account\n\n{self.url}missing\n')
        output = self.run_cli('-f', self.path('urls.txt'))
        self.assertIn('Winter2025!', output)
        self.assertIn('HTTP 404', output)

    def test_bad_arguments(self):
        with open(self.path('bad.json'), 'w') as f:
            f.write('[]')
        for args in ([], ['-c', '-f', 'x'], ['-u', 'x', '-f', 'x'], ['-u', 'x', '--skip', ''],
                     ['-u', 'x', '-o', self.path('nope/report.html')], ['-u', 'x', '-H', 'nonsense'],
                     ['-u', 'x', '--compare', self.path('bad.json')], ['-f', self.path('nope.txt')]):
            with self.subTest(args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                self.run_cli(*args)
            self.assertNotEqual(error.exception.code, 0)


if __name__ == '__main__':
    unittest.main()
