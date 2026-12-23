"""Pull links, comments, scripts and forms out of a page, and check the response."""
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, Comment

# Files worth downloading and searching
INTERESTING_EXTENSIONS = ('.js', '.mjs', '.txt', '.bak', '.old', '.conf', '.ini', '.json',
                          '.yaml', '.yml', '.env', '.log', '.sql')

# Files the crawler shouldn't treat as pages
STATIC_EXTENSIONS = INTERESTING_EXTENSIONS + (
    '.css', '.map', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.woff', '.woff2',
    '.ttf', '.mp3', '.mp4', '.webm', '.pdf', '.zip', '.gz', '.rar', '.7z', '.exe', '.dmg',
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.csv',
)

LINK_TAGS = {'a': 'href', 'area': 'href', 'iframe': 'src', 'script': 'src', 'link': 'href',
             'img': 'src', 'form': 'action'}
PAGE_TAGS = ('a', 'area', 'iframe')


@dataclass
class Form:
    action: str
    method: str
    fields: list
    has_password: bool


@dataclass
class ParsedPage:
    title: str = ''
    comments: list = field(default_factory=list)
    scripts: list = field(default_factory=list)  # inline JavaScript
    forms: list = field(default_factory=list)
    links: set = field(default_factory=set)
    skipped: set = field(default_factory=set)
    files: set = field(default_factory=set)      # to download
    pages: set = field(default_factory=set)      # to crawl
    insecure: set = field(default_factory=set)   # scripts and frames loaded over http


def clean_url(url):
    return url.split('#')[0].rstrip('/')


def join(base, link):
    """urljoin that returns None for links that can't be parsed."""
    try:
        url = urljoin(base, link.strip())
        urlparse(url)
        return url
    except ValueError:
        return None


def parse_page(soup, url, should_skip):
    page = ParsedPage()
    host = urlparse(url).netloc
    base_tag = soup.find('base', href=True)
    base = (join(url, base_tag['href']) if base_tag else None) or url

    if soup.title:
        page.title = ' '.join(soup.title.get_text().split())
    page.comments = [c.strip() for c in soup.find_all(string=lambda text: isinstance(text, Comment)) if c.strip()]
    page.scripts = [tag.get_text() for tag in soup.find_all('script', src=False)]

    for tag_name, attr in LINK_TAGS.items():
        for tag in soup.find_all(tag_name):
            link = tag.get(attr)
            if not link or link.startswith('#'):
                continue
            link = join(base, link)
            if not link:
                continue

            page.links.add(link)
            parsed = urlparse(link)
            if parsed.scheme not in ('http', 'https'):
                continue
            if should_skip(link):
                page.skipped.add(link)
                continue

            path = parsed.path.lower()
            if path.endswith(INTERESTING_EXTENSIONS):
                page.files.add(link.split('#')[0])
            elif tag_name == 'script':
                page.files.add(link.split('#')[0])
            elif tag_name in PAGE_TAGS and parsed.netloc == host and not path.endswith(STATIC_EXTENSIONS):
                page.pages.add(clean_url(link))

            if tag_name in ('script', 'iframe') and url.startswith('https:') and parsed.scheme == 'http':
                page.insecure.add(link)

    for tag in soup.find_all('form'):
        inputs = tag.find_all(['input', 'select', 'textarea'])
        page.forms.append(Form(
            action=join(base, tag.get('action') or '') or url,
            method=(tag.get('method') or 'get').upper(),
            fields=[field_tag['name'] for field_tag in inputs if field_tag.get('name')],
            has_password=any((field_tag.get('type') or '').lower() == 'password' for field_tag in inputs),
        ))
    return page


def check_headers(response, soup):
    """Yield (kind, severity, text) for headers that are missing or say too much."""
    headers = response.headers
    policy = headers.get('Content-Security-Policy', '')
    has_policy = policy or soup.find('meta', attrs={'http-equiv': lambda v: v and v.lower() == 'content-security-policy'})

    if not has_policy:
        yield 'Missing header', 'low', 'Content-Security-Policy'
    if headers.get('X-Content-Type-Options', '').strip().lower() != 'nosniff':
        yield 'Missing header', 'low', 'X-Content-Type-Options'
    if 'X-Frame-Options' not in headers and 'frame-ancestors' not in policy.lower():
        yield 'Missing header', 'low', 'X-Frame-Options'
    if response.url.startswith('https:') and 'Strict-Transport-Security' not in headers:
        yield 'Missing header', 'low', 'Strict-Transport-Security'

    for name in ('Server', 'X-Powered-By', 'X-AspNet-Version'):
        value = headers.get(name, '')
        if any(character.isdigit() for character in value):
            yield 'Software version', 'info', f'{name}: {value}'
    generator = soup.find('meta', attrs={'name': 'generator'})
    if generator and generator.get('content'):
        yield 'Software version', 'info', f"generator: {generator['content']}"


def check_cookies(response):
    for cookie in response.cookies:
        first, *attributes = cookie.split(';')
        names = {attribute.split('=')[0].strip().lower() for attribute in attributes}
        missing = [flag for flag in ('HttpOnly', 'SameSite') if flag.lower() not in names]
        if response.url.startswith('https:') and 'secure' not in names:
            missing.append('Secure')
        if missing:
            yield 'Cookie flags', 'low', f"{first.split('=')[0].strip()}: no {', '.join(missing)}"


def check_page(page, url):
    for form in page.forms:
        if form.has_password and form.action.startswith('http:'):
            yield 'Password sent over HTTP', 'medium', form.action
        if form.has_password and form.method == 'GET':
            yield 'Password sent in URL', 'medium', form.action
    for link in page.insecure:
        yield 'Loaded over HTTP', 'medium', link
    if page.title.lower().startswith('index of /'):
        yield 'Directory listing', 'medium', url


def parse_html(text):
    return BeautifulSoup(text, 'html.parser')
