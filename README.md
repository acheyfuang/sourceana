# Sourceana

Sourceana finds what a website gives away in its own source code. It reads the pages, scripts and files a site already serves, and reports leaked keys, forgotten comments, hidden API routes and exposed config files, each with the file and line it came from.

![Report for the demo shop, listing leaked keys and passwords by severity](docs/report.png)

*Report from the demo shop included in this repo. All the keys and passwords are fake.*

I built the [first version](old/source_analyzer.py) in November 2025 as a single script. In December 2026, while putting my older projects on GitHub, I came back to it, fixed its bugs and extended it. Source maps, endpoints, severity levels, scan comparison and the tests are from that second round.

## Install

You need Python 3.10 or newer.

1. Clone or download this repository.
2. Open a terminal in its folder, the one with `pyproject.toml` in it.
3. Install it, along with the two libraries it uses:

```
python -m pip install .
```

You can now run `sourceana` from any folder. To check, run `sourceana --version`. If your terminal can't find the command, use `python -m sourceana` instead. It does the same thing.

## Try it

The repo comes with a small demo shop that has typical mistakes in it. Start it from the same folder:

```
python demo/server.py
```

It only runs on your own computer. Leave it running, and in a second terminal:

```
sourceana -u http://127.0.0.1:8000 -c --skip logout -o report.html
```

Then open `report.html`.

## What it looks for

- **Secrets:** private keys, passwords in URLs, AWS, GitHub, Slack, Stripe and Google keys, JSON Web Tokens, and anything assigned to a name like `password` or `api_key`
- **Original source code:** if a script has a source map, sourceana reads the original files from it and searches those too, including the comments that were removed from the minified version
- **API endpoints** mentioned in scripts
- **Exposed files** such as `.env`, `.bak`, `.conf`, `.log` and `.sql`, when a page links to them
- **HTML comments, forms, emails, phone numbers and IP addresses**
- **Weak settings:** missing security headers, cookies without `HttpOnly` or `SameSite`, passwords sent over plain HTTP
- **Paths listed in `robots.txt`**, and pages that are only in the sitemap (with `-c`)

It only makes normal GET requests, for pages and files the site itself refers to, plus `robots.txt` and `sitemap.xml` when crawling. It doesn't guess file names, submit forms or call the endpoints it finds.

## Examples

Scan one page and print the results:

```
sourceana -u https://example.com
```

Crawl while logged in, without hitting the logout page:

```
sourceana -u https://example.com -c -H "Cookie: session=abc; theme=dark" --skip logout delete -o report.html
```

Scan again later and see what changed:

```
sourceana -u https://example.com -c --json january.json
sourceana -u https://example.com -c --compare january.json -o report.html
```

## Options

| Option | Description |
| --- | --- |
| `-u`, `--url` | Target URL |
| `-f`, `--file` | File with one URL per line |
| `-c`, `--crawl` | Follow internal links, `robots.txt` and the sitemap (needs `-u`) |
| `--max-depth` | How deep to crawl, default 1 |
| `--max-pages` | Stop after this many pages, default 200 |
| `-s`, `--skip` | Don't request links containing these words |
| `--same-host` | Don't download files from other hosts |
| `-H`, `--header` | Custom headers, separated by semicolons |
| `-k`, `--insecure` | Skip SSL certificate verification |
| `-d`, `--delay` | Seconds to wait between pages |
| `-id`, `--internal-delay` | Seconds to wait between file downloads |
| `-o`, `--output-file` | Save an HTML report |
| `--json` | Save the results as JSON |
| `--compare` | Show what changed since an earlier `--json` file |

`--skip` checks the path and query of each link and ignores case, so `logout` matches `/account/Logout` and `/index.php?action=logout`. Skipped links are still listed. The URLs you pass with `-u` or `-f` are always scanned.

Custom headers only go to the host you're scanning, even when a page loads scripts from a CDN or redirects somewhere else. With `-f`, every host in the list gets them.

## How the code is organized

The code is in the `sourceana` folder. Running the command starts `main()` in `cli.py`. The `old` folder has the 2025 script, bugs included. Only some leftover comments were removed. The tool doesn't use it.

| File | What it does |
| --- | --- |
| `cli.py` | Command line options |
| `scanner.py` | Crawls the site and collects the results |
| `web.py` | Requests, redirects, and where custom headers may go |
| `page.py` | Reads links, comments and forms from HTML, and checks headers and cookies |
| `search.py` | The patterns for secrets, addresses and endpoints |
| `sourcemap.py` | Reads source maps |
| `report.py` | HTML, JSON and terminal output |

The report treats everything from the scanned site as hostile. All of it is escaped, and the report blocks scripts from running.

To run the tests, which only use local servers:

```
python -m unittest discover tests
```

## Limitations

- It doesn't run JavaScript, so it won't see links that scripts add in the browser.
- "Possible secret" is based on variable names. Expect some false positives and check them by hand.
- It doesn't test whether a key still works.
- Files are only read up to 10 MB.
- Reports and JSON files contain the secrets that were found. `.gitignore` keeps them out of this repo, but be careful where you send them.

Only scan sites you own or have permission to test.
