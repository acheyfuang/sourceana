"""Regex search for secrets, contact details, addresses and API endpoints.

None of the patterns match across a line break, so a match always has one line
number. Most start with a lookbehind: without it, a long unbroken string in a
minified file makes the regex engine retry from every character.
"""
import ipaddress
import re
from bisect import bisect_right
from dataclasses import dataclass
from urllib.parse import urlparse

SEVERITIES = ('high', 'medium', 'low', 'info')

# Order matters: when two rules match the same text, the first one wins
RULES = [
    ('Private key', 'high', r'-----BEGIN (?:[A-Z]{2,10} ){0,2}PRIVATE KEY-----'),
    ('Password in URL', 'high', r'(?<![\w+.-])[a-z][\w+.-]{1,20}://[^\s:/@\'"<>]{1,100}:[^\s/@\'"<>]{1,100}@[\w.-]+'),
    ('AWS access key', 'high', r'(?<!\w)(?:AKIA|ASIA)[A-Z0-9]{16}(?!\w)'),
    ('GitHub token', 'high', r'(?<!\w)(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})'),
    ('Slack token', 'high', r'(?<!\w)xox[abprs]-[A-Za-z0-9-]{10,}'),
    ('Slack webhook', 'high', r'https://hooks\.slack\.com/services/T\w+/B\w+/\w+'),
    ('Stripe live key', 'high', r'(?<!\w)[sr]k_live_[A-Za-z0-9]{10,}'),
    ('Stripe test key', 'low', r'(?<!\w)[sr]k_test_[A-Za-z0-9]{10,}'),
    ('Google API key', 'medium', r'(?<![\w-])AIza[\w-]{35}(?![\w-])'),
    ('JSON Web Token', 'medium', r'(?<![\w-])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*'),
    ('Cloud storage', 'info',
     r'(?<![\w.-])(?:[\w.-]+\.s3[\w.-]*\.amazonaws\.com|storage\.googleapis\.com/[\w.-]+'
     r'|[\w-]+\.blob\.core\.windows\.net|[\w.-]+\.firebaseio\.com)'),
    ('Email', 'info', r'(?<![\w.%+-])[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
    ('Phone number', 'info',
     r'(?<![\w.])(?!0123456789)'
     r'(?:\+\d{1,3}[ -]?(?:\(\d{1,4}\)[ -]?)?\d[\d -]{6,12}\d'  # +66 81 234 5678
     r'|\(\d{3}\) ?\d{3}-\d{4}|\d{3}-\d{3}-\d{4}'               # (555) 010-2345
     r'|0\d{1,2}[ -]?\d{3}[ -]?\d{3,4})(?![\w.])'),             # 081 234 5678
]
RULES = [(kind, severity, re.compile(pattern)) for kind, severity, pattern in RULES]

IP_PATTERN = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)')

# Matches api_key = "value", "token": "value" and PASSWORD=value.
# Unquoted values have to end the line, tag or comment, otherwise ordinary
# JavaScript like `token = getToken()` gets reported.
SECRET_PATTERN = re.compile(
    r'''(?<![\w-])
        ([\w-]{0,40}?(?:(?:api|access|private)[_-]?key|secret|password|passwd|token|auth)
         |(?:[\w-]{0,40}[_-])?key)
        ['"]?[ \t]*[:=][ \t]*
        (?:"([^"\r\n]{4,300})"
          |'([^'\r\n]{4,300})'
          |([^\s'"`<>(){};,&=][^\s'"`<>(){};,&]{3,300})(?=[ \t\r]*(?:$|-->|<|&)))''',
    re.IGNORECASE | re.MULTILINE | re.VERBOSE,
)
STRONG_NAME = re.compile(r'(?:(?:api|access|private)[_-]?key|secret|password|passwd)$', re.IGNORECASE)
PLACEHOLDER = re.compile(
    r'true|false|null|none|undefined|x+|\*+|\.+|<.*>|\$?\{.*\}|%.*%|your[\w-]*|example|placeholder'
    r'|(?:process|import\.meta)\.env.*',
    re.IGNORECASE,
)

IMAGE_NAME = re.compile(r'\.(?:png|jpe?g|gif|svg|webp|css|js)$', re.IGNORECASE)

ENDPOINT_PATTERN = re.compile(r'''["'`]((?:https?://[\w.-]+(?::\d+)?)?/[\w.~:/?=&%${}\[\]+-]{1,200})["'`]''')
ASSET_PATH = re.compile(r'\.(?:png|jpe?g|gif|svg|webp|ico|css|js|mjs|map|woff2?|ttf|mp4|html?)$', re.IGNORECASE)


@dataclass
class Match:
    kind: str
    severity: str
    value: str
    start: int
    end: int
    name: str = ''  # the variable a secret was assigned to

    @property
    def text(self):
        return f'{self.name} = {self.value}' if self.name else self.value


def _known_formats(text):
    for kind, severity, pattern in RULES:
        for match in pattern.finditer(text):
            if kind == 'Email' and IMAGE_NAME.search(match.group()):
                continue  # logo@2x.png
            yield Match(kind, severity, match.group(), *match.span())


def _named_secrets(text):
    for match in SECRET_PATTERN.finditer(text):
        # Group 1 is the name, the last matched group is the value
        name, value = match.group(1), match.group(match.lastindex)

        # A value with spaces is nearly always a label or an error message
        if re.search(r'\s', value) or value.lower() == name.lower() or PLACEHOLDER.fullmatch(value):
            continue
        if 'csrf' in name.lower() or 'xsrf' in name.lower():
            continue  # meant to be in the page

        # "key", "token" and "auth" are common words, so ask for more there
        if not STRONG_NAME.search(name) and (len(value) < 8 or not re.search(r'\d', value)):
            continue

        # password: "Passwort" could be a translated label
        severity = 'low' if value.isalpha() else 'medium'
        yield Match('Possible secret', severity, value, *match.span(match.lastindex), name)


def _ip_addresses(text):
    for match in IP_PATTERN.finditer(text):
        try:
            address = ipaddress.IPv4Address(match.group())
        except ValueError:
            continue
        if address.is_unspecified:
            continue
        if address.is_private and not address.is_loopback:
            yield Match('Internal IP address', 'low', match.group(), *match.span())
        else:
            yield Match('IP address', 'info', match.group(), *match.span())


def search(text):
    """Return every match in the text, in order and without overlaps."""
    taken = bytearray(len(text))
    matches = []
    for rule in (_known_formats, _named_secrets, _ip_addresses):
        for match in rule(text):
            if 1 in taken[match.start:match.end]:
                continue
            taken[match.start:match.end] = b'\x01' * (match.end - match.start)
            matches.append(match)
    return sorted(matches, key=lambda match: match.start)


def line_starts(text):
    return [0] + [match.end() for match in re.finditer('\n', text)]


def line_number(starts, position):
    return bisect_right(starts, position)


def site_name(host):
    """Return the part of a hostname that its subdomains share.

    A guess that covers example.com and example.co.uk, not a full suffix list.
    """
    labels = host.split('.')
    if host.replace('.', '').isdigit() or len(labels) < 3:
        return host
    has_long_suffix = len(labels[-1]) == 2 and labels[-2] in ('co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'go', 'or', 'in')
    return '.'.join(labels[-3 if has_long_suffix else -2:])


def find_endpoints(script, host):
    """Return quoted paths in a script, plus full URLs on the same site."""
    site = site_name(host)
    endpoints = set()
    for value in ENDPOINT_PATTERN.findall(script):
        try:
            parsed = urlparse(value)
            hostname = parsed.hostname
        except ValueError:
            continue
        if value.startswith('http') and hostname != site and not (hostname or '').endswith('.' + site):
            continue
        # Drop assets, and things like "/g" and "//" that aren't paths
        if ASSET_PATH.search(parsed.path) or not re.search(r'[A-Za-z]\w', parsed.path):
            continue
        endpoints.add(value)
    return endpoints
