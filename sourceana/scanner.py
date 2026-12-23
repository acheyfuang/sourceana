"""Crawl a target and collect the results."""
import re
import time
from collections import deque
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import urljoin, urlparse

from .page import check_cookies, check_headers, check_page, clean_url, join, parse_html, parse_page
from .search import SEVERITIES, find_endpoints, line_number, line_starts, search
from .sourcemap import decode_data_url, find_map_url, read_sources
from .web import FetchError

# Files that usually aren't meant to be public
EXPOSED_EXTENSIONS = ('.bak', '.old', '.conf', '.ini', '.env', '.log', '.sql')

# A copy of a page can be HTML. For the rest, HTML means a "not found" page.
MAY_BE_HTML = ('.bak', '.old', '.txt', '.log')


@dataclass
class Document:
    """Text that was searched. The number links findings to it in the report."""
    number: int
    name: str
    content: str


@dataclass
class Location:
    source: str
    line: int = None
    document: Document = None

    def __str__(self):
        return f'{self.source}:{self.line}' if self.line else self.source


@dataclass
class Finding:
    kind: str
    severity: str
    text: str
    name: str = ''
    value: str = ''
    locations: list = field(default_factory=list)
    is_new: bool = False


@dataclass
class Page:
    url: str
    status: int = None
    error: str = ''
    title: str = ''
    links: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    document: Document = None  # only set if something was found in the page


@dataclass
class File:
    url: str
    status: int = None
    error: str = ''
    document: Document = None
    map_url: str = ''
    sources: list = field(default_factory=list)  # (name, Document or None)


@dataclass
class Scan:
    started: float = field(default_factory=time.time)
    targets: list = field(default_factory=list)
    pages: list = field(default_factory=list)
    files: list = field(default_factory=list)
    findings: dict = field(default_factory=dict)   # (kind, text) -> Finding
    endpoints: dict = field(default_factory=dict)  # endpoint -> [source]
    comments: dict = field(default_factory=dict)   # comment -> [page URL]
    forms: list = field(default_factory=list)      # (page URL, Form)
    disallowed: list = field(default_factory=list)
    documents: list = field(default_factory=list)
    checked_hosts: set = field(default_factory=set)
    gone: list = None  # findings missing since the compared scan

    def add_finding(self, kind, severity, text, location, name='', value=''):
        finding = self.findings.setdefault((kind, text), Finding(kind, severity, text, name, value or text))
        if str(location) not in map(str, finding.locations):
            finding.locations.append(location)

    def add_document(self, name, content):
        """Search a text and return its Document, plus whether anything matched."""
        document = Document(len(self.documents) + 1, name, content)
        self.documents.append(document)
        starts = line_starts(content)
        matches = search(content)
        for match in matches:
            location = Location(name, line_number(starts, match.start), document)
            self.add_finding(match.kind, match.severity, match.text, location, match.name, match.value)
        return document, bool(matches)

    def add_endpoints(self, script, host, source):
        for endpoint in find_endpoints(script, host):
            sources = self.endpoints.setdefault(endpoint, [])
            if source not in sources:
                sources.append(source)

    def sorted_findings(self):
        return sorted(self.findings.values(),
                      key=lambda f: (SEVERITIES.index(f.severity), f.kind, not f.is_new, f.text))

    def compare(self, old_findings):
        """Mark findings that weren't in an earlier scan, and list the ones that went away."""
        old = {(finding['type'], finding['text']) for finding in old_findings}
        for key, finding in self.findings.items():
            finding.is_new = key not in old
        self.gone = sorted(old - set(self.findings))


class Scanner:
    """Scans one target. Several scanners can add to the same Scan."""

    def __init__(self, scan, client, same_host=False, page_delay=0, file_delay=0, log=print):
        self.scan = scan
        self.client = client
        self.same_host = same_host
        self.page_delay = page_delay
        self.file_delay = file_delay
        self.log = log
        self.host = None       # set by the first page, after redirects
        self.root = ''
        self.files = {}        # URL -> File, so shared scripts are downloaded once
        self.scanned = set()   # final URLs of the pages so far

    def run(self, url, crawl=False, max_depth=1, max_pages=200):
        self.scan.targets.append(url)
        queue = deque([(url, 0)])
        seen = {clean_url(url)}
        page_count = 0

        def add_pages(links, depth):
            for link in sorted(links):
                if link not in seen:
                    seen.add(link)
                    queue.append((link, depth))

        while queue:
            if page_count == max_pages:
                self.log(f'[i] Stopped at {max_pages} pages, {len(queue)} left. Use --max-pages to raise the limit.')
                break
            page_url, depth = queue.popleft()
            if page_count and self.page_delay:
                time.sleep(self.page_delay)
            page_count += 1
            self.log(f'[{page_count}/{page_count + len(queue)}] {page_url}')

            links = self.scan_page(page_url)
            if crawl and depth < max_depth:
                add_pages(links, depth + 1)
                if depth == 0 and self.host:
                    add_pages(self.read_robots_and_sitemap(), 1)

    def scan_page(self, url):
        """Scan a page and return the internal links on it."""
        page = Page(url)
        self.scan.pages.append(page)
        try:
            response = self.client.get(url, stay_on=self.host)
        except FetchError as e:
            page.error = str(e)
            self.log(f'    {e}')
            return set()

        page.status = response.status
        if self.host is None:
            self.host = urlparse(response.url).netloc
            self.root = urljoin(response.url, '/')
            if self.host != self.client.target.netloc:
                self.log(f'[i] {self.client.target.netloc} redirects to {self.host}, scanning that instead.')
                if self.client.headers:
                    self.log(f'[i] Custom headers were not sent there. To send them, start from {response.url}')
        if not response.ok:
            page.error = f'HTTP {response.status}'
            self.log(f'    {page.error}')
            return set()
        if clean_url(response.url) in self.scanned:
            page.error = f'Redirects to {response.url}, already scanned'
            return set()
        self.scanned.add(clean_url(response.url))

        kind = response.content_type
        if kind and not kind.startswith('text/') and not re.search(r'html|json|javascript|xml', kind):
            page.error = f'Not searched, content type is {kind}'
            return set()
        document, matched = self.scan.add_document(response.url, response.text)
        page.document = document if matched else None
        if kind and 'html' not in kind:
            return set()

        soup = parse_html(response.text)
        parsed = parse_page(soup, response.url, self.client.should_skip)
        page.title = parsed.title
        page.links = sorted(parsed.links)
        page.skipped = sorted(parsed.skipped)
        self.scan.forms += [(response.url, form) for form in parsed.forms]
        for comment in parsed.comments:
            pages = self.scan.comments.setdefault(comment, [])
            if response.url not in pages:
                pages.append(response.url)
        for script in parsed.scripts:
            self.scan.add_endpoints(script, urlparse(response.url).hostname, response.url)

        problems = [*check_cookies(response), *check_page(parsed, response.url)]
        if self.host not in self.scan.checked_hosts:
            self.scan.checked_hosts.add(self.host)
            problems += check_headers(response, soup)
        for kind, severity, text in problems:
            self.scan.add_finding(kind, severity, text, Location(response.url))

        for file_url in sorted(parsed.files):
            self.scan_file(file_url)
        return parsed.pages

    def scan_file(self, url):
        if url in self.files:
            return
        if self.same_host and urlparse(url).netloc != self.host:
            return
        if self.files and self.file_delay:
            time.sleep(self.file_delay)

        file = self.files[url] = File(url)
        self.scan.files.append(file)
        try:
            response = self.client.get(url, stay_on=self.host if self.same_host else None)
        except FetchError as e:
            file.error = str(e)
            return
        file.status = response.status
        if not response.ok:
            file.error = f'HTTP {response.status}'
            return

        path = urlparse(url).path.lower()
        is_html = response.text.lstrip()[:15].lower().startswith(('<!doctype html', '<html'))
        if is_html and not path.endswith(MAY_BE_HTML):
            file.error = 'Returned an HTML page, probably "not found"'
            return

        file.document, _ = self.scan.add_document(url, response.text)
        if path.endswith(EXPOSED_EXTENSIONS):
            self.scan.add_finding('Exposed file', 'medium', url, Location(url))
        if path.endswith(('.js', '.mjs')) or 'javascript' in response.content_type:
            self.scan.add_endpoints(response.text, urlparse('//' + self.host).hostname, url)
            self.read_source_map(file, response)

    def read_source_map(self, file, response):
        link = find_map_url(response.text, response.headers)
        if not link:
            return
        try:
            if link.startswith('data:'):
                file.map_url = 'inline'
                text = decode_data_url(link)
            else:
                map_url = join(response.url, link)
                if not map_url or self.client.should_skip(map_url):
                    return
                if self.same_host and urlparse(map_url).netloc != self.host:
                    return
                if self.file_delay:
                    time.sleep(self.file_delay)
                map_response = self.client.get(map_url, stay_on=self.host if self.same_host else None)
                if not map_response.ok:
                    return
                file.map_url = map_url
                text = map_response.text
            sources = read_sources(text)
        except (FetchError, ValueError):
            file.map_url = ''  # missing or broken, so there is nothing to report
            return

        label = file.url if file.map_url == 'inline' else file.map_url
        readable = 0
        for name, content in sources:
            document = None
            if content is not None:
                readable += 1
                source = f'{label} > {name}'
                document, matched = self.scan.add_document(source, content)
                document = document if matched else None
                self.scan.add_endpoints(content, urlparse('//' + self.host).hostname, source)
            file.sources.append((name, document))
        if readable:
            self.scan.add_finding('Source map', 'medium', label, Location(file.url))

    def read_robots_and_sitemap(self):
        """List what robots.txt hides, and return the pages in the sitemap."""
        sitemaps = []
        robots = self.get_text(urljoin(self.root, 'robots.txt'))
        for line in robots.splitlines():
            name, _, value = line.partition('#')[0].partition(':')
            name, value = name.strip().lower(), value.strip()
            if name == 'disallow' and value and value != '/':
                url = join(self.root, value)
                if url and url not in self.scan.disallowed:
                    self.scan.disallowed.append(url)
            elif name == 'sitemap':
                sitemaps.append(join(self.root, value))

        pages = set()
        for sitemap in sitemaps[:5] or [urljoin(self.root, 'sitemap.xml')]:
            if not sitemap or urlparse(sitemap).netloc != self.host:
                continue
            # A regex is enough here, and avoids parsing untrusted XML
            for link in re.findall(r'<loc>\s*([^<\s]+)\s*</loc>', self.get_text(sitemap)):
                link = join(self.root, unescape(link))
                if link and urlparse(link).netloc == self.host and not link.endswith('.xml') \
                        and not self.client.should_skip(link):
                    pages.add(clean_url(link))
        return pages

    def get_text(self, url):
        if self.client.should_skip(url):
            return ''
        try:
            response = self.client.get(url, stay_on=self.host)
        except FetchError:
            return ''
        return response.text if response.ok and 'html' not in response.content_type else ''
