"""Write the results as an HTML report or JSON.

Everything that came from the target goes through escape() before it reaches
the HTML. The report also carries a content security policy that blocks
scripts, in case something is ever missed.
"""
import json
import time
from html import escape
from urllib.parse import urlparse

from . import __version__
from .search import SEVERITIES, line_number, line_starts, search

LONG_LINE = 400       # longer lines are cut down to the parts around a match
LONG_FILE = 400       # longer files only show the lines with a match
CONTEXT = 100         # characters to keep on each side of a match

NOTES = {
    'AWS access key': 'Rotate the key and check what it was used for.',
    'Cloud storage': 'Check that the bucket isn\'t open to the public.',
    'Cookie flags': 'HttpOnly keeps scripts from reading a cookie, Secure keeps it off plain HTTP, '
                    'and SameSite limits cross-site requests.',
    'Directory listing': 'Anyone can browse the files in this folder.',
    'Exposed file': 'Backup, config and log files usually shouldn\'t be reachable.',
    'GitHub token': 'Revoke the token. It may give access to private code.',
    'Google API key': 'Often meant to be public, but check that it is restricted.',
    'Internal IP address': 'Shows how the internal network is laid out.',
    'JSON Web Token': 'Check whether it is still valid and what it gives access to.',
    'Loaded over HTTP': 'Someone on the network could change this content.',
    'Missing header': 'A browser protection that isn\'t switched on.',
    'Password in URL': 'Contains a working login if the service is reachable.',
    'Password sent in URL': 'The password ends up in browser history and server logs.',
    'Password sent over HTTP': 'The password can be read by anyone on the network.',
    'Possible secret': 'Matched by variable name, so check each one by hand.',
    'Private key': 'Replace the key pair.',
    'Slack token': 'Revoke the token.',
    'Slack webhook': 'Anyone with this URL can post to the channel.',
    'Software version': 'Look the version up for known vulnerabilities.',
    'Source map': 'The original source code can be read from this file.',
    'Stripe live key': 'Roll the key in the Stripe dashboard.',
    'Stripe test key': 'Can\'t move real money, but shouldn\'t be published.',
}

CSS = """
body { margin: 0; font: 15px/1.55 "Segoe UI", Helvetica, Arial, sans-serif; color: #1c2526; }
header, main { padding: 0 max(28px, calc(50vw - 500px)); }
header { background: #14302e; color: #fff; padding-top: 38px; padding-bottom: 32px; }
header p { margin: 0; color: #b4c8c4; }
h1 { font: 600 32px/1.25 Consolas, Menlo, monospace; margin: 4px 0 12px; overflow-wrap: anywhere; }
main { padding-bottom: 80px; }
h2 { font-size: 21px; font-weight: 600; margin: 48px 0 10px; }
h2 + p { margin-top: 0; }
a { color: #0f6157; text-underline-offset: 3px; text-decoration-color: #a9c7c2; }
a:hover { text-decoration-color: currentColor; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; }
th, td { text-align: left; vertical-align: baseline; padding: 7px 20px 7px 0; border-top: 1px solid #e3e8e7; }
th:last-child, td:last-child { padding-right: 0; }
thead th { border-top: 0; font-size: 13px; font-weight: 400; color: #5b6b69; }
tbody th { font-weight: 600; vertical-align: top; }
tbody.group { border-top: 1px solid #8fa3a0; }
tbody.group tr:first-child > * { border-top: 0; }
tr.about td { padding-bottom: 0; }
tr.about + tr td { border-top: 0; }
td, li, p { overflow-wrap: anywhere; }
td p { margin: 0; }
.where { width: 34%; }
.kind { width: 210px; }
.narrow { width: 90px; }
.quiet, .note { color: #5b6b69; }
.severity { display: block; font-size: 13px; font-weight: 400; color: #5b6b69; }
.high { color: #a3261c; font-weight: 600; }
.medium { color: #8a5200; font-weight: 600; }
.new { font: 600 12px/1 "Segoe UI", Helvetica, Arial, sans-serif; color: #fff; background: #0f6157; padding: 2px 6px; margin-left: 6px; }
code, pre { font: 13.5px/1.6 Consolas, Menlo, monospace; }
mark { background: #ffe97a; color: inherit; padding: 1px 2px; }
pre { margin: 6px 0; padding: 12px 16px; background: #f3f6f5; overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
pre + p { margin: 0 0 20px; }
pre.source { padding-left: 0; }
.line { display: block; min-height: 1.6em; padding-left: 64px; text-indent: -64px; }
.line i { display: inline-block; width: 48px; margin-right: 16px; text-indent: 0; text-align: right; font-style: normal; color: #5b6b69; user-select: none; }
.line:target { background: #dcebe7; }
ul { margin: 4px 0; padding-left: 20px; }
summary { cursor: pointer; }
details { margin: 4px 0; }
@media print { header { background: none; color: #000; } header p { color: #444; } tr { break-inside: avoid; } mark { print-color-adjust: exact; } }
"""


def count(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def link(url, text=None):
    # Scanned pages can contain javascript: links, so only link to http(s)
    if urlparse(url).scheme in ('http', 'https'):
        return f'<a href="{escape(url)}" target="_blank" rel="noreferrer">{escape(text or url)}</a>'
    return escape(text or url)


def details(summary, body):
    return f'<details><summary>{summary}</summary>{body}</details>'


def bullets(items):
    return '<ul>' + ''.join(f'<li>{item}</li>' for item in items) + '</ul>'


def highlight(text, start, end, matches):
    """Escape part of a text, with the matches marked."""
    parts = []
    position = start
    for match in matches:
        if match.end <= position or match.start >= end:
            continue
        match_start, match_end = max(match.start, position), min(match.end, end)
        parts.append(escape(text[position:match_start]))
        parts.append(f'<mark>{escape(text[match_start:match_end])}</mark>')
        position = match_end
    parts.append(escape(text[position:end]))
    return ''.join(parts)


def render_line(text, start, end, matches):
    """Highlight one line. Minified files can have lines of several megabytes."""
    if end - start <= LONG_LINE:
        return highlight(text, start, end, matches)

    windows = []
    for match in matches:
        left, right = max(start, match.start - CONTEXT), min(end, match.end + CONTEXT)
        if windows and left <= windows[-1][1]:
            windows[-1][1] = max(right, windows[-1][1])
        else:
            windows.append([left, right])
    windows = windows or [[start, start + 2 * CONTEXT]]

    result = ' … '.join(highlight(text, left, right, matches) for left, right in windows)
    return ('… ' if windows[0][0] > start else '') + result + (' …' if windows[-1][1] < end else '')


def render_document(document, matches_only=False):
    text = document.content
    starts = line_starts(text)
    by_line = {}
    for match in search(text):
        by_line.setdefault(line_number(starts, match.start), []).append(match)

    matches_only = matches_only or len(starts) > LONG_FILE
    if matches_only and not by_line:
        return f'<p class="quiet">{count(len(starts), "line")}, no matches.</p>'

    lines = []
    for number in sorted(by_line) if matches_only else range(1, len(starts) + 1):
        start = starts[number - 1]
        end = starts[number] - 1 if number < len(starts) else len(text)
        if number == len(starts) and start == end:
            break  # the empty string after the last line break
        content = render_line(text, start, end, by_line.get(number, []))
        lines.append(f'<span class="line" id="d{document.number}-{number}"><i>{number}</i>{content}</span>')
    return f'<pre class="source">{"".join(lines)}</pre>'


def short_name(source):
    """Shorten a source to what's needed to recognize it: the path, or the recovered file."""
    if ' > ' in source:
        return source.split(' > ', 1)[1]
    parsed = urlparse(source)
    return parsed.path + (f'?{parsed.query}' if parsed.query else '') or '/'


def location_link(location):
    text = short_name(location.source) + (f':{location.line}' if location.line else '')
    if location.document:
        return (f'<a href="#d{location.document.number}-{location.line}" '
                f'title="{escape(location.source)}">{escape(text)}</a>')
    return link(location.source, text)


def limited(items, limit=4):
    text = '<br>'.join(items[:limit])
    return text + (f'<br><span class="quiet">and {len(items) - limit} more</span>' if len(items) > limit else '')


def findings_section(scan):
    if not scan.findings:
        return '<h2>Findings</h2><p>Nothing found.</p>'

    groups = {}
    for finding in scan.sorted_findings():
        groups.setdefault((finding.severity, finding.kind), []).append(finding)

    rows = ['<h2>Findings</h2>',
            '<table><thead><tr><th class="kind">Type</th><th>Value</th><th class="where">Where</th></tr></thead>']
    for (severity, kind), findings in groups.items():
        note = NOTES.get(kind)
        height = len(findings) + (1 if note else 0)
        heading = (f'<th rowspan="{height}">{escape(kind)}'
                   f'<span class="severity {severity}">{severity.capitalize()}</span></th>')
        rows.append('<tbody class="group">')
        if note:
            rows.append(f'<tr class="about">{heading}<td colspan="2" class="note">{escape(note)}</td></tr>')
            heading = ''
        for finding in findings:
            value = escape(finding.value)
            if finding.name:
                value = f'{escape(finding.name)} = <mark>{value}</mark>'
            elif severity in ('high', 'medium') and any(location.line for location in finding.locations):
                value = f'<mark>{value}</mark>'
            new = '<span class="new">New</span>' if finding.is_new else ''
            where = limited([location_link(location) for location in finding.locations])
            rows.append(f'<tr>{heading}<td><code>{value}</code>{new}</td><td>{where}</td></tr>')
            heading = ''
        rows.append('</tbody>')
    rows.append('</table>')
    return '\n'.join(rows)


def comparison_section(scan):
    if scan.gone is None:
        return ''
    new = sum(finding.is_new for finding in scan.findings.values())
    parts = ['<h2>Since the last scan</h2>', f'<p>{count(new, "new finding")}, {len(scan.gone)} no longer seen.</p>']
    if scan.gone:
        parts.append(bullets(f'{escape(kind)}: <code>{escape(text)}</code>' for kind, text in scan.gone))
        parts.append('<p class="quiet">A finding can also disappear because its page wasn\'t scanned this time.</p>')
    return '\n'.join(parts)


def endpoints_section(scan):
    if not scan.endpoints:
        return ''
    rows = ['<h2>Endpoints in scripts</h2>', '<p class="note">Listed only, none of these were requested.</p>',
            '<table><thead><tr><th>Endpoint</th><th class="where">Where</th></tr></thead><tbody>']
    for endpoint, sources in sorted(scan.endpoints.items()):
        where = limited([escape(short_name(source)) for source in sources])
        rows.append(f'<tr><td><code>{escape(endpoint)}</code></td><td>{where}</td></tr>')
    rows.append('</tbody></table>')
    return '\n'.join(rows)


def forms_section(scan):
    if not scan.forms:
        return ''
    # The same search box is often on every page
    forms = {}
    for page_url, form in scan.forms:
        forms.setdefault((form.method, form.action, tuple(form.fields)), []).append(page_url)
    rows = ['<h2>Forms</h2>', '<table><thead><tr><th class="narrow">Method</th><th>Action</th><th>Fields</th>'
            '<th class="where">Where</th></tr></thead><tbody>']
    for (method, action, fields), pages in forms.items():
        pages = [link(page, short_name(page)) for page in dict.fromkeys(pages)]
        rows.append(f'<tr><td>{escape(method)}</td><td>{escape(short_name(action))}</td>'
                    f'<td><code>{escape(", ".join(fields))}</code></td><td>{limited(pages)}</td></tr>')
    rows.append('</tbody></table>')
    return '\n'.join(rows)


def comments_section(scan):
    if not scan.comments:
        return ''
    parts = ['<h2>HTML comments</h2>']
    for comment, pages in scan.comments.items():
        where = ', '.join(link(page, short_name(page)) for page in pages[:4])
        more = f' and {len(pages) - 4} more' if len(pages) > 4 else ''
        parts.append(f'<pre>{highlight(comment, 0, len(comment), search(comment))}</pre>'
                     f'<p class="quiet">{where}{more}</p>')
    return '\n'.join(parts)


def robots_section(scan):
    if not scan.disallowed:
        return ''
    return ('<h2>Hidden by robots.txt</h2>'
            '<p class="note">Paths the site asks search engines to stay out of.</p>'
            + bullets(link(url) for url in scan.disallowed))


def pages_section(scan):
    rows = ['<h2>Pages</h2>', '<table><thead><tr><th>URL</th><th class="where">Title</th>'
            '<th class="narrow">Status</th></tr></thead><tbody>']
    for page in scan.pages:
        cell = [link(page.url)]
        if page.error:
            cell.append(f'<p class="quiet">{escape(page.error)}</p>')
        if page.document:
            cell.append(details('Matches in the page source', render_document(page.document, matches_only=True)))
        if page.links:
            skipped = set(page.skipped)
            items = [link(url) + (' (skipped)' if url in skipped else '') for url in page.links]
            cell.append(details(count(len(items), 'link'), bullets(items)))
        rows.append(f'<tr><td>{"".join(cell)}</td><td>{escape(page.title)}</td><td>{page.status or "-"}</td></tr>')
    rows.append('</tbody></table>')
    return '\n'.join(rows)


def files_section(scan):
    if not scan.files:
        return ''
    rows = ['<h2>Files</h2>', '<table><thead><tr><th>URL</th><th class="narrow">Status</th></tr></thead><tbody>']
    for file in scan.files:
        cell = [link(file.url)]
        if file.error:
            cell.append(f'<p class="quiet">{escape(file.error)}</p>')
        if file.document:
            cell.append(details('Content', render_document(file.document)))
        if file.sources:
            items = [escape(name) + (render_document(document) if document else '')
                     for name, document in file.sources]
            cell.append(details(f'{count(len(items), "original file")} listed in the source map', bullets(items)))
        rows.append(f'<tr><td>{"".join(cell)}</td><td>{file.status or "-"}</td></tr>')
    rows.append('</tbody></table>')
    return '\n'.join(rows)


def severity_summary(scan):
    totals = [(sum(f.severity == severity for f in scan.findings.values()), severity) for severity in SEVERITIES]
    return ', '.join(f'{total} {severity}' for total, severity in totals if total) or 'none'


def build_html(scan):
    hosts = list(dict.fromkeys(urlparse(url).netloc for url in scan.targets))
    title = hosts[0] if len(hosts) == 1 else count(len(hosts), 'site')
    date = time.strftime('%d %B %Y, %H:%M', time.localtime(scan.started))
    sections = [section(scan) for section in (
        comparison_section, findings_section, endpoints_section, forms_section,
        comments_section, robots_section, pages_section, files_section,
    )]
    body = '\n'.join(section for section in sections if section)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Source analysis: {escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<header>
<p>Source analysis</p>
<h1>{escape(title)}</h1>
<p>{date}. {count(len(scan.pages), 'page')} and {count(len(scan.files), 'file')} scanned.</p>
<p>Findings: {severity_summary(scan)}.</p>
</header>
<main>
{body}
</main>
</body>
</html>
"""


def build_json(scan):
    return json.dumps({
        'version': __version__,
        'date': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(scan.started)),
        'targets': scan.targets,
        'findings': [{
            'type': finding.kind,
            'severity': finding.severity,
            'text': finding.text,
            'locations': [str(location) for location in finding.locations],
        } for finding in scan.sorted_findings()],
        'endpoints': {endpoint: sources for endpoint, sources in sorted(scan.endpoints.items())},
        'forms': [{'page': page, 'method': form.method, 'action': form.action, 'fields': form.fields}
                  for page, form in scan.forms],
        'comments': [{'text': text, 'pages': pages} for text, pages in scan.comments.items()],
        'disallowed': scan.disallowed,
        'pages': [{'url': page.url, 'status': page.status, 'error': page.error, 'title': page.title,
                   'links': page.links, 'skipped': page.skipped} for page in scan.pages],
        'files': [{'url': file.url, 'status': file.status, 'error': file.error, 'source_map': file.map_url,
                   'original_files': [name for name, _ in file.sources]} for file in scan.files],
    }, indent=2)


def build_text(scan):
    """The plain version for the terminal."""
    lines = []

    def section(title, items):
        if items:
            lines.extend(['', title, '-' * len(title), *items])

    items = []
    for finding in scan.sorted_findings():
        new = ' (new)' if finding.is_new else ''
        items.append(f'[{finding.severity}] {finding.kind}: {finding.text}{new}')
        items.extend(f'    {location}' for location in finding.locations[:3])
        if len(finding.locations) > 3:
            items.append(f'    and {len(finding.locations) - 3} more')
    section('Findings', items or ['Nothing found.'])
    section('No longer seen', [f'{kind}: {text}' for kind, text in scan.gone or []])
    section('Endpoints in scripts', sorted(scan.endpoints))
    section('Forms', [f'{form.method} {form.action} ({", ".join(form.fields)})' for _, form in scan.forms])
    section('HTML comments', list(scan.comments))
    section('Hidden by robots.txt', scan.disallowed)

    skipped = {url for page in scan.pages for url in page.skipped}
    links = sorted({url for page in scan.pages for url in page.links})
    section('Links', [url + (' (skipped)' if url in skipped else '') for url in links])
    section('Original files from source maps', [name for file in scan.files for name, _ in file.sources])
    # Keep a scanned site from sending control codes to the terminal
    return ''.join(c if c == '\n' or c.isprintable() else ' ' for c in '\n'.join(lines))
