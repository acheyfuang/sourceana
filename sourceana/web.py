"""HTTP requests: redirects, custom headers, skipped URLs and size limits."""
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin, urlparse

import requests
import urllib3

USER_AGENT = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/100.0.4896.127 Safari/537.36'
)
MAX_REDIRECTS = 10
MAX_BYTES = 10 * 1024 * 1024


class FetchError(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    text: str
    cookies: list = field(default_factory=list)  # raw Set-Cookie headers

    @property
    def ok(self):
        return 200 <= self.status < 300

    @property
    def content_type(self):
        return self.headers.get('Content-Type', '').split(';')[0].strip().lower()


def parse_headers(header_string):
    """Turn "Cookie: a=1; b=2; Authorization: Bearer x" into a dict.

    Cookies use semicolons too, so a part only starts a new header if it
    looks like "Name:". Anything else belongs to the header before it.
    """
    headers = {}
    current = None
    for part in header_string.split(';'):
        part = part.strip()
        match = re.match(r'([A-Za-z0-9-]+)\s*:\s*(.*)', part)
        if match:
            current = match.group(1)
            headers[current] = match.group(2)
        elif part and current:
            headers[current] += f'; {part}'
    return headers


def decode(data, response):
    """Decode a body. Without a declared charset, try UTF-8 before Latin-1."""
    if 'charset' in response.headers.get('Content-Type', '').lower():
        try:
            return data.decode(response.encoding or 'utf-8', 'replace')
        except LookupError:
            pass
    try:
        return data.decode('utf-8', 'replace' if len(data) >= MAX_BYTES else 'strict')
    except UnicodeDecodeError:
        return data.decode('latin-1')


class Client:
    """Makes the requests for one target."""

    def __init__(self, target_url, headers=None, verify_ssl=True, skip=()):
        self.target = urlparse(target_url)
        self.headers = headers or {}
        self.verify_ssl = verify_ssl
        self.skip = [word.lower() for word in skip]
        self.session = requests.Session()

    def should_skip(self, url):
        """True if the path or query contains one of the skip words."""
        parsed = urlparse(url)
        location = unquote(f'{parsed.path}?{parsed.query}').lower()
        return any(word in location for word in self.skip)

    def can_send_headers(self, url):
        """Custom headers may hold a session, so keep them on the target host."""
        parsed = urlparse(url)
        downgraded = self.target.scheme == 'https' and parsed.scheme != 'https'
        return parsed.netloc == self.target.netloc and not downgraded

    def get(self, url, stay_on=None, timeout=15):
        """Fetch a URL. With stay_on, refuse redirects that leave that host."""
        try:
            # Redirects are followed by hand so the checks run on every hop
            for _ in range(MAX_REDIRECTS + 1):
                headers = {'User-Agent': USER_AGENT}
                if self.can_send_headers(url):
                    headers.update(self.headers)

                with self.session.get(url, headers=headers, timeout=timeout, verify=self.verify_ssl,
                                      allow_redirects=False, stream=True) as response:
                    location = self.session.get_redirect_target(response)
                    if not location:
                        return self._read(url, response)

                url = urljoin(url, location)
                if self.should_skip(url):
                    raise FetchError(f'Redirects to a skipped URL: {url}')
                if stay_on and urlparse(url).netloc != stay_on:
                    raise FetchError(f'Redirects to another host: {url}')
        except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, ValueError) as e:
            raise FetchError(str(e)) from e
        raise FetchError(f'More than {MAX_REDIRECTS} redirects')

    def _read(self, url, response):
        data = bytearray()
        for chunk in response.iter_content(65536):
            data += chunk
            if len(data) >= MAX_BYTES:
                del data[MAX_BYTES:]
                break
        cookies = response.raw.headers.getlist('Set-Cookie')
        return Response(url, response.status_code, response.headers, decode(bytes(data), response), cookies)
