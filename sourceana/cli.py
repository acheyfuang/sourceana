import argparse
import json
import os
import sys
import time

import urllib3

from . import __version__
from .report import build_html, build_json, build_text, severity_summary
from .scanner import Scan, Scanner
from .web import Client, parse_headers


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog='sourceana',
        description="Find what a website gives away in its own source code.",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""examples:
  python -m sourceana -u https://example.com
  python -m sourceana -u https://example.com -c --max-depth 2 -o report.html
  python -m sourceana -u https://example.com -c -H "Cookie: session=abc" --skip logout delete
  python -m sourceana -u https://example.com -c --json new.json --compare old.json -o report.html
""",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('-u', '--url', help="target URL")
    target.add_argument('-f', '--file', help="file with one URL per line")
    parser.add_argument('--version', action='version', version=__version__)

    crawling = parser.add_argument_group('crawling')
    crawling.add_argument('-c', '--crawl', action='store_true', help="follow internal links, robots.txt and the sitemap (needs -u)")
    crawling.add_argument('--max-depth', type=int, default=1, help="how deep to crawl (default: 1)")
    crawling.add_argument('--max-pages', type=int, default=200, help="stop after this many pages (default: 200)")
    crawling.add_argument('-s', '--skip', nargs='+', action='extend', default=[], metavar='WORD',
                          help="don't request links containing these words, e.g. --skip logout delete")
    crawling.add_argument('--same-host', action='store_true', help="don't download files from other hosts")

    requests = parser.add_argument_group('requests')
    requests.add_argument('-H', '--header', default='', help="custom headers, separated by semicolons")
    requests.add_argument('-k', '--insecure', action='store_true', help="skip SSL certificate verification")
    requests.add_argument('-d', '--delay', type=float, default=0, help="seconds to wait between pages")
    requests.add_argument('-id', '--internal-delay', type=float, default=0, help="seconds to wait between file downloads")

    output = parser.add_argument_group('output')
    output.add_argument('-o', '--output-file', help="save an HTML report")
    output.add_argument('--json', help="save the results as JSON")
    output.add_argument('--compare', metavar='JSON', help="show what changed since an earlier --json file")

    args = parser.parse_args(argv)
    if args.crawl and not args.url:
        parser.error("-c/--crawl needs a starting URL (-u)")
    if not all(word.strip() for word in args.skip):
        parser.error("-s/--skip words can't be empty")
    if args.max_depth < 0 or args.max_pages < 1 or args.delay < 0 or args.internal_delay < 0:
        parser.error("depth, pages and delays can't be negative")

    # Find out about a mistyped path before the scan, not after it
    for path in (args.output_file, args.json):
        folder = os.path.dirname(path) if path else ''
        if folder and not os.path.isdir(folder):
            parser.error(f"folder '{folder}' doesn't exist")
    return args


def full_url(url):
    """Turn example.com into https://example.com/"""
    url = url if '://' in url else f'https://{url}'
    return url + '/' if url.count('/') == 2 else url


def read_urls(path):
    try:
        with open(path, encoding='utf-8') as f:
            urls = [line.strip() for line in f if line.strip()]
    except (OSError, UnicodeDecodeError) as e:
        sys.exit(f"[-] Could not read '{path}': {e}")
    if not urls:
        sys.exit(f"[-] '{path}' is empty.")
    return urls


def read_findings(path):
    try:
        with open(path, encoding='utf-8') as f:
            findings = json.load(f)['findings']
        # Check the fields now, so a wrong file doesn't fail after the scan
        return [{'type': finding['type'], 'text': finding['text']} for finding in findings]
    except (OSError, ValueError, KeyError, TypeError) as e:
        sys.exit(f"[-] '{path}' is not a sourceana JSON file: {e}")


def save(path, content):
    try:
        with open(path, 'w', encoding='utf-8', errors='replace') as f:
            f.write(content)
    except OSError as e:
        sys.exit(f"[-] Could not write '{path}': {e}")
    print(f'[+] Saved {path}')


def main(argv=None):
    args = parse_args(argv)
    urls = [args.url] if args.url else read_urls(args.file)
    urls = [full_url(url) for url in urls]
    old_findings = read_findings(args.compare) if args.compare else None
    headers = parse_headers(args.header)

    if args.header and not headers:
        sys.exit('[-] Headers need a name and a value, like "Cookie: session=abc"')
    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    # Pages can contain characters an older Windows console can't show
    sys.stdout.reconfigure(errors='replace')

    scan = Scan()
    try:
        for i, url in enumerate(urls):
            client = Client(url, headers, not args.insecure, args.skip)
            scanner = Scanner(scan, client, args.same_host, args.delay, args.internal_delay)
            scanner.run(url, args.crawl, args.max_depth, args.max_pages)
            if args.delay and i < len(urls) - 1:
                time.sleep(args.delay)
    except KeyboardInterrupt:
        print('\n[i] Stopped early, keeping what was found so far.')

    if old_findings is not None:
        scan.compare(old_findings)
    if args.output_file:
        save(args.output_file, build_html(scan))
    if args.json:
        save(args.json, build_json(scan))
    if not args.output_file and not args.json:
        print(build_text(scan))

    print(f'\n[+] {len(scan.pages)} page(s), {len(scan.files)} file(s). Findings: {severity_summary(scan)}')
    if scan.gone is not None:
        new = sum(finding.is_new for finding in scan.findings.values())
        print(f'[+] Since the last scan: {new} new, {len(scan.gone)} no longer seen')
