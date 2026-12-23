import requests
from bs4 import BeautifulSoup, Comment
from urllib.parse import urljoin, urlparse
import argparse
import sys
import time
import json
import re

# Import necessary modules to suppress the warning for 'verify=False'
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Define extensions for files that should have their content fetched for analysis
INTERESTING_EXTENSIONS = ['.js', '.txt', '.bak', '.conf', '.json', '.yaml', '.yml', '.env', '.log']

# Define regex patterns for sensitive data (Emails, Mobile Numbers, IPs, and Secrets)
IDENTITY_PATTERNS = {
    "Email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    # Common global mobile number pattern (basic, highly general: supports +XX XXX XXXX format)
    "Mobile Number": r"\+?\d{1,3}[\s-]?\(?\d{2,}\)?[\s-]?\d{3}[\s-]?\d{4,9}",
    # IPv4 Address detection (covers 192.168.1.1 or 10.0.0.1)
    "IPv4 Address": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
    # Generic API/Secret Key search (looks for common keywords followed by an equals sign or colon)
    # This pattern searches for words like API_KEY, SECRET, PASS, TOKEN, followed by any characters, often capturing credentials.
    "API/Secret Key": r"(api_key|secret|password|token|auth|key|secret_key)\s*[:=]\s*['\"]?(.*?)['\"]?",
}

def search_for_identities(content):
    """
    Searches content for sensitive identities using regex patterns defined in IDENTITY_PATTERFS.
    """
    found_identities = {}
    
    for identity_type, pattern in IDENTITY_PATTERNS.items():
        # Search for all matches
        matches = re.findall(pattern, content, re.IGNORECASE)
        
        if identity_type == "API/Secret Key":
            # For the API/Secret Key pattern, matches is a list of tuples (keyword, value).
            # We want to format the output as "keyword=value"
            unique_matches = set()
            for keyword, value in matches:
                # Basic cleaning to remove surrounding quotes
                value = value.strip().strip("'\"")
                if value and len(value) > 3: # Only capture if value exists and is reasonably long
                     unique_matches.add(f"{keyword.upper()}={value}")
            if unique_matches:
                 found_identities[identity_type] = sorted(list(unique_matches))
        else:
            # For other patterns (Email, IP, Mobile), matches is a list of strings
            if matches:
                found_identities[identity_type] = sorted(list(set(matches)))
            
    return found_identities


def fetch_content_data(file_url, verify_ssl, custom_headers):
    """
    Attempts to fetch the content of an interesting file and returns the data.
    
    Args:
        file_url (str): The absolute URL of the file to fetch.
        verify_ssl (bool): Flag to determine if SSL verification should be performed.
        custom_headers (dict): A dictionary of headers to include in the request.

    Returns:
        dict: A dictionary containing the file URL, status code, and content (if successful).
    """
    try:
        # Combine default User-Agent with any custom headers
        default_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.127 Safari/537.36'
        }
        headers = {**default_headers, **custom_headers}
        
        file_response = requests.get(file_url, headers=headers, timeout=5, verify=verify_ssl)
        
        return {
            'url': file_url,
            'status': file_response.status_code,
            'content': file_response.text if file_response.status_code == 200 else None
        }

    except requests.exceptions.RequestException as e:
        return {
            'url': file_url,
            'status': 'ERROR',
            'content': f"Failed to fetch: {e}"
        }


def generate_html_report(all_results, output_file):
    """
    Generates a single, self-contained HTML report from the collected results.
    """
    print(f"\n[i] Generating HTML report: {output_file}")
    
    html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Source Analyzer Report</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Inter', sans-serif; background-color: #f7fafc; }
        .code-block { background-color: #1f2937; color: #f9fafb; padding: 1rem; border-radius: 0.5rem; overflow-x: auto; white-space: pre; }
        .comment-block { background-color: #fef3c7; color: #92400e; padding: 0.75rem; border-left: 4px solid #f59e0b; border-radius: 0.5rem; }
        .status-success { color: #10b981; }
        .status-error { color: #ef4444; }
        .status-other { color: #f97316; }
    </style>
</head>
<body class="p-8">
    <div class="max-w-7xl mx-auto">
        <h1 class="text-4xl font-bold mb-6 text-gray-800">Source Analyzer Report</h1>
        <p class="text-gray-600 mb-8">Generated on: {timestamp}</p>
        
        {content_placeholder}

    </div>
</body>
</html>
    """
    
    report_content = []
    
    for result in all_results:
        # --- Start of Single URL Block ---
        url_block = f"""
        <div class="bg-white shadow-xl rounded-lg p-6 mb-10 border-t-8 border-indigo-600">
            <h2 class="text-2xl font-semibold mb-4 text-gray-900 break-words">Target URL: <a href="{result['url']}" target="_blank" class="text-indigo-600 hover:text-indigo-500">{result['url']}</a></h2>
            <p class="mb-4">HTTP Status: <span class="font-bold text-lg {('status-success' if result['status'] == 200 else 'status-error')}">{result['status']}</span></p>

            <!-- Identities Section -->
            <h3 class="text-xl font-semibold mt-6 mb-3 text-gray-800">Sensitive Identities Found ({sum(len(v) for v in result['identities'].values())})</h3>
            
            {'' if result['identities'] else '<p class="text-gray-500 italic">No sensitive identities found (Email/Mobile/IP/Secrets).</p>'}
            
            <div class="space-y-4">
                {
                    ''.join([
                        f'''
                        <div class="bg-red-50 p-3 rounded-md border border-red-200">
                            <p class="font-bold text-red-800">{identity_type}:</p>
                            <ul class="list-disc list-inside ml-4 text-red-700">
                                {
                                    ''.join([f'<li>{identity}</li>' for identity in identities])
                                }
                            </ul>
                        </div>
                        ''' 
                        for identity_type, identities in result['identities'].items()
                    ])
                }
            </div>

            <!-- Comments Section -->
            <h3 class="text-xl font-semibold mt-8 mb-3 text-gray-800">HTML Comments ({len(result['comments'])})</h3>
            {'<p class="text-gray-500 italic">No HTML comments found.</p>' if not result['comments'] else ''}
            <div class="space-y-3">
                {''.join(f'<div class="comment-block">{comment}</div>' for comment in result['comments'])}
            </div>

            <!-- Found Files Section -->
            <h3 class="text-xl font-semibold mt-8 mb-3 text-gray-800">Static File Paths & Links ({len(result['found_files'])})</h3>
            <ul class="list-disc list-inside space-y-1 ml-4 text-gray-700">
                {''.join(f'<li><a href="{file}" target="_blank" class="text-blue-600 hover:underline break-all">{file}</a></li>' for file in result['found_files'])}
                {'<p class="text-gray-500 italic">No relevant file paths or links found.</p>' if not result['found_files'] else ''}
            </ul>

            <!-- Fetched Content Section -->
            <h3 class="text-xl font-semibold mt-8 mb-3 text-gray-800">Fetched Interesting File Content ({len(result['fetched_content'])})</h3>
        """

        if result['fetched_content']:
            for file_data in result['fetched_content']:
                status_class = "status-success"
                if file_data['status'] not in [200, 'ERROR']:
                    status_class = "status-other"
                elif file_data['status'] == 'ERROR':
                    status_class = "status-error"

                url_block += f"""
                <div class="bg-gray-50 rounded-lg p-4 mb-4 border border-gray-200">
                    <p class="font-medium text-gray-800 mb-2 break-words">File: <a href="{file_data['url']}" target="_blank" class="text-purple-600 hover:underline">{file_data['url']}</a></p>
                    <p class="text-sm mb-3">Status: <span class="font-bold {status_class}">{file_data['status']}</span></p>
                """
                
                if file_data['content'] and file_data['status'] == 200:
                    # Escape HTML characters for display in the code block
                    escaped_content = file_data['content'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    
                    # Use <details> and <summary> for collapsible content in the HTML report
                    content_lines = escaped_content.splitlines()
                    
                    url_block += f"""
                    <details class="mt-2">
                        <summary class="cursor-pointer font-semibold text-sm text-gray-700 hover:text-indigo-600 focus:outline-none select-none p-2 bg-gray-100 rounded-md border border-gray-200">
                            Click to View Full File Content ({len(content_lines)} lines)
                        </summary>
                        <div class="pt-2">
                            <pre class="code-block">{escaped_content}</pre>
                        </div>
                    </details>
                    """
                elif file_data['status'] == 'ERROR':
                     url_block += f"""
                    <p class="text-red-500 text-sm">Error: {file_data['content']}</p>
                    """
                
                url_block += "</div>"
        else:
            url_block += '<p class="text-gray-500 italic">No interesting files found to fetch content from.</p>'
        
        url_block += "</div>" # Close single URL block
        report_content.append(url_block)

    # Final assembly of the report
    final_html = html_template.replace("{timestamp}", time.ctime())
    final_html = final_html.replace("{content_placeholder}", "\n".join(report_content))

    # Write the report to the file
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(final_html)
        print(f"\n[+] Successfully generated HTML report at: {output_file}")
    except IOError as e:
        sys.stderr.write(f"[-] Error writing output file '{output_file}': {e}\n")


def parse_custom_headers(header_string):
    """
    Parses a single header string (e.g., "Cookie: val; Auth: val2") into a dictionary.
    """
    headers = {}
    if not header_string:
        return headers
    
    # Split the string by semi-colon (common for multiple header key-value pairs)
    pairs = header_string.split(';')
    
    for pair in pairs:
        if ':' in pair:
            try:
                key, value = pair.split(':', 1)
                headers[key.strip()] = value.strip()
            except ValueError:
                # Ignore malformed header pairs
                continue
    
    return headers


def analyze_source(url, verify_ssl, internal_delay, custom_header_string, report_mode=False):
    """
    Fetches the raw HTML source of the given URL, extracts file links,
    and identifies HTML comments, sensitive identities, and potentially sensitive file contents.
    
    Args:
        url (str): The target URL.
        verify_ssl (bool): Flag to determine if SSL verification should be performed.
        internal_delay (float): Delay in seconds between fetching interesting files.
        custom_header_string (str): Raw string of custom headers (e.g., "Cookie: abc; Auth: 123").
        report_mode (bool): If True, suppresses console output and returns data structure.

    Returns:
        dict: A dictionary containing all findings for the URL, including discovered_links.
    """
    
    custom_headers = parse_custom_headers(custom_header_string)
    
    # Print basic status header only if not in report mode
    if not report_mode:
        print(f"\n[+] Starting analysis of: {url}")
        print(f"[i] SSL Verification: {'DISABLED' if not verify_ssl else 'ENABLED'}")
        if custom_headers:
            print(f"[i] Custom Headers Applied: {', '.join(custom_headers.keys())}")
        print("=" * 60)
    
    # Conditionally suppress warnings only when verification is disabled
    if not verify_ssl:
        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    
    results = {
        'url': url,
        'status': None,
        'found_files': set(),
        'comments': [],
        'files_to_fetch_urls': set(),
        'fetched_content': [],
        'discovered_links': set(),
        'identities': {}
    }
    
    # Initialize identities as sets for easy de-duplication
    for k in IDENTITY_PATTERNS:
        results['identities'][k] = set()

    # 1. Fetch the raw HTML content
    try:
        # Define base headers and merge custom headers
        base_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.127 Safari/537.36'
        }
        headers = {**base_headers, **custom_headers}
        
        response = requests.get(url, headers=headers, timeout=15, verify=verify_ssl)
        results['status'] = response.status_code
        response.raise_for_status() 
        html_content = response.text
        
        # Search identities in main HTML content
        initial_identities = search_for_identities(html_content)
        for k, v in initial_identities.items():
            results['identities'][k].update(v)
        
    except requests.exceptions.RequestException as e:
        if not report_mode:
            sys.stderr.write(f"[-] Error fetching URL: {e}\n")
        
        # Convert identity sets to lists before returning incomplete results
        for k in results['identities']:
            results['identities'][k] = list(results['identities'][k])
        return results

    # 2. Parse the HTML content
    soup = BeautifulSoup(html_content, 'html.parser')

    # 3. Extract Files/Links
    tags_to_check = {
        'script': 'src', 'link': 'href', 'img': 'src', 'a': 'href'
    }

    start_domain = urlparse(url).netloc
    
    for tag_name, attr_name in tags_to_check.items():
        for tag in soup.find_all(tag_name):
            file_path = tag.get(attr_name)
            
            if file_path and file_path not in ['#', '/']:
                absolute_url = urljoin(url, file_path)
                
                # Normalize the URL for comparison (remove fragment)
                clean_url = absolute_url.split('#')[0].rstrip('/')
                
                # Check against ALL file extensions
                is_static_asset = any(ext in file_path.lower() for ext in ['.js', '.css', '.png', '.jpg', '.gif', '.pdf', '.zip', '.txt', '.bak', '.php', '.yml', '.yaml', '.conf', '.json'])
                
                # 3a. Add to the general list of found files
                results['found_files'].add(absolute_url)

                # 3b. Check specifically against INTERESTING_EXTENSIONS for content fetching
                if any(file_path.lower().endswith(ext) for ext in INTERESTING_EXTENSIONS):
                    results['files_to_fetch_urls'].add(absolute_url)
                
                # 3c. Extract internal links for the crawler (only from <a> tags)
                if tag_name == 'a':
                    link_domain = urlparse(clean_url).netloc
                    # Check if the link is internal and not obviously a static asset
                    if link_domain == start_domain and not is_static_asset:
                        if clean_url:
                            results['discovered_links'].add(clean_url)


    # 4. Extract HTML Comments
    comments = soup.find_all(string=lambda text: isinstance(text, Comment))
    results['comments'] = [c.strip() for c in comments if c.strip()]


    # 5. Fetch Content of Interesting Files and handle output
    if results['files_to_fetch_urls']:
        # Only print this status message if not in report mode
        if not report_mode:
            print("\n[--- FETCHING CONTENT OF INTERESTING FILES ---]")

        sorted_files = sorted(list(results['files_to_fetch_urls']))
        
        for i, file_url in enumerate(sorted_files):
            # Pass custom_headers to the fetch function
            file_data = fetch_content_data(file_url, verify_ssl, custom_headers)
            results['fetched_content'].append(file_data)
            
            # Search identities in fetched file content
            if file_data['content']:
                file_identities = search_for_identities(file_data['content'])
                for k, v in file_identities.items():
                    results['identities'][k].update(v)

            # Print to console if not in report mode (standard detailed output)
            if not report_mode:
                if file_data['status'] == 200:
                    content_lines = file_data['content'].splitlines()
                    print(f"\n[+] CONTENT OF INTERESTING FILE: {file_url} (Status: 200 OK)")
                    for line in content_lines[:10]:
                        print(f"  | {line[:120].strip()}")
                    if len(content_lines) > 10: print("  | ... [Content truncated after 10 lines]")
                    print("-" * 50)
                else:
                    print(f"\n[?] INTERESTING FILE FOUND: {file_url} (Status: {file_data['status']})")


            # Implement Internal Rate Limiting Delay
            if i < len(sorted_files) - 1 and internal_delay > 0:
                # Only print status message if not in report mode
                if not report_mode:
                    print(f"[i] Waiting for {internal_delay} seconds before fetching next file...")
                time.sleep(internal_delay)
    
    # Prepare results for final output (convert sets to lists)
    final_identities = {}
    for k, v in results['identities'].items():
        if v: # Only keep identity types where something was actually found
            final_identities[k] = sorted(list(v))
    results['identities'] = final_identities
    
    # 6. Console Output (Only if not in report mode)
    if not report_mode:
        print("\n[--- EXTRACTED SENSITIVE IDENTITIES (Email/Mobile/IP/Secrets) ---]")
        if results['identities']:
            for identity_type, identities in results['identities'].items():
                print(f"  [{identity_type}]:")
                for identity in identities:
                    print(f"    -> {identity}")
        else:
            print("  (No sensitive identities found.)")

        print("\n[--- EXTRACTED FILE PATHS AND LINKS ---]")
        if results['found_files']:
            for f in sorted(list(results['found_files'])):
                print(f"  -> {f}")
        else:
            print("  (No relevant file paths or links found in standard tags.)")

        print("\n[--- EXTRACTED HTML COMMENTS (Potential Clues) ---]")
        if results['comments']:
            for comment in results['comments']:
                print(f"  [COMMENT]: {comment}")
        else:
            print("  (No HTML comments found.)")
        
        print("\n" + "=" * 60)

    return results

def crawl_site(start_url, verify_ssl, delay, internal_delay, max_depth, custom_header_string, report_mode):
    """
    Handles the recursive crawling and analysis of a single site.
    Uses Breadth-First Search (BFS) to respect max_depth.
    """
    
    # Store URLs with their depth: [(url, depth)]
    queue = [(start_url, 0)]
    visited_urls = {start_url}
    all_crawl_results = []
    
    start_domain = urlparse(start_url).netloc
    
    # Print initial crawl status regardless of report_mode
    print(f"\n[+] Initiating crawl on {start_url} (Max Depth: {max_depth})")
        
    url_count = 0
    total_pages_to_analyze = 1 # Start with the initial URL

    while queue:
        current_url, depth = queue.pop(0)
        
        # Stop if max depth is exceeded
        if depth > max_depth:
            continue
        
        # Analyze the current URL
        url_count += 1
        
        # Calculate and display progress before analysis (Always print progress)
        progress = (url_count / total_pages_to_analyze) * 100
        print(f"\r[{url_count}/{total_pages_to_analyze}] Analyzing URL (Depth {depth}, Progress: {progress:.2f}%) at {current_url}...", end='', flush=True)


        # Delay before page analysis (-d)
        if url_count > 1 and delay > 0:
            # Clear the progress line before printing the delay message
            print(f"\r{' ' * 120}\r[i] Waiting for {delay} seconds before analyzing next page...")
            time.sleep(delay)
            
        
        # Pass the custom_header_string to analyze_source
        results = analyze_source(current_url, verify_ssl, internal_delay, custom_header_string, report_mode)
        all_crawl_results.append(results)
        
        # Add new internal links to the queue for next depth level
        if depth < max_depth:
            newly_discovered_links = 0
            for link in results.get('discovered_links', set()):
                link_domain = urlparse(link).netloc
                # Ensure the link is internal and hasn't been visited yet
                if link_domain == start_domain and link not in visited_urls:
                    visited_urls.add(link)
                    queue.append((link, depth + 1))
                    newly_discovered_links += 1
                    
            # Update the total number of pages to analyze
            total_pages_to_analyze += newly_discovered_links
            
            if newly_discovered_links > 0:
                # Clear the progress line and report the new links found (always print this status)
                 print(f"\r{' ' * 120}\r[i] Discovered {newly_discovered_links} new page(s) at Depth {depth + 1}. Total pages now: {total_pages_to_analyze}", flush=True)
                        
    # Ensure final progress is cleared
    print(f"\r{' ' * 120}\r[+] Crawl finished. Analyzed {url_count} page(s).", flush=True)

    return all_crawl_results


if __name__ == "__main__":
    from argparse import RawTextHelpFormatter
    
    parser = argparse.ArgumentParser(
        description="Automated Web Page Source Code and Link Analyzer for Pentesting. This tool fetches raw HTML, extracts links and files, hunts for HTML comments, identifies sensitive identities (Email/Mobile/IP/Secrets), and downloads the full content of interesting files (.js, .conf, .bak).",
        formatter_class=RawTextHelpFormatter,
        epilog="""
[USAGE EXAMPLES]

1. Analyze a single site and print to console (default):
   python source_analyzer.py -u https://www.google.com

2. Crawl a site up to depth 2, ignoring SSL errors, and save to a report:
   python source_analyzer.py -u https://dodge.thm/ -c --max-depth 2 -k -o crawl_report.html

3. Analyze an authenticated page using a Cookie and save the report:
   python source_analyzer.py -u https://target.com/private -H "Cookie: session_id=123456789; Authorization: Bearer TOKENABC" -o auth_report.html

4. Analyze a list of targets from a file, with delays and insecure mode:
   python source_analyzer.py -f targets.txt -d 5 -id 0.5 -k -o batch_report.html
"""
    )
    
    # Argument for a single URL
    parser.add_argument(
        '-u', '--url', 
        type=str,
        help="The single target URL (e.g., https://example.com/). REQUIRED for crawl mode (-c)."
    )

    # Argument for a file containing a list of URLs
    parser.add_argument(
        '-f', '--file', 
        type=str,
        help="Path to a file containing one URL per line. Cannot be used with -u or -c."
    )
    
    # Crawl Flag
    parser.add_argument(
        '-c', '--crawl',
        action='store_true',
        help="Enable web crawling mode. Requires -u/--url and disables -f/--file."
    )
    
    # Max Depth
    parser.add_argument(
        '--max-depth',
        type=int,
        default=1,
        help="Maximum depth for the crawler (Default: 1 - start page and linked pages)."
    )
    
    # Argument for SSL bypass
    parser.add_argument(
        '-k', '--insecure',
        action='store_true',
        help="Bypass SSL certificate verification (e.g., for self-signed certificates)."
    )

    # Argument for custom headers
    parser.add_argument(
        '-H', '--header',
        type=str,
        default='',
        help="Add custom HTTP headers (e.g., \"Cookie: session=abc; Authorization: Bearer 123\"). Separated by semicolon or a single header pair."
    )

    # Argument for rate limiting delay between *main URLs* (or crawled pages)
    parser.add_argument(
        '-d', '--delay',
        type=int,
        default=0,
        help="Delay in seconds between requests for multiple URLs/sites OR between crawled pages (e.g., 5 seconds)."
    )

    # Argument for rate limiting delay between *internal file fetches*
    parser.add_argument(
        '-id', '--internal-delay',
        type=float,
        default=0,
        help="Delay in seconds between requests to fetch the content of interesting files (e.g., firewall.js, config.bak)."
    )
    
    # Output file
    parser.add_argument(
        '-o', '--output-file',
        type=str,
        default=None,
        help="Path to save the analysis report (e.g., report.html). Output is saved as HTML."
    )
    
    args = parser.parse_args()
    
    # --- Input Validation and URL List Preparation ---
    
    if args.crawl and args.file:
        sys.stderr.write("[-] Error: Cannot use -c/--crawl with -f/--file. Crawling requires a single starting URL via -u.\n")
        sys.exit(1)
        
    if args.crawl and not args.url:
        sys.stderr.write("[-] Error: Crawling (-c) requires a starting URL via -u/--url.\n")
        sys.exit(1)

    if args.url and args.file:
        sys.stderr.write("[-] Error: Cannot use both -u/--url and -f/--file simultaneously. Please choose one.\n")
        sys.exit(1)
    
    if not args.url and not args.file:
        parser.print_help(sys.stderr)
        sys.exit(1)

    # Determine the verify_ssl setting
    verify_ssl = not args.insecure
    report_mode = args.output_file is not None
    all_analysis_results = []
    
    if report_mode:
        print(f"[i] Output mode set to generate report file: {args.output_file}")
        
    
    # --- Main Analysis Logic ---
    if args.crawl:
        # Crawl mode: Analyze the single starting URL and recursively discover pages
        all_analysis_results = crawl_site(args.url, verify_ssl, args.delay, args.internal_delay, args.max_depth, args.header, report_mode)
    else:
        # Single URL or file list
        urls_to_analyze = []
        if args.url:
            urls_to_analyze.append(args.url)
        elif args.file:
            try:
                with open(args.file, 'r') as f:
                    urls_to_analyze = [line.strip() for line in f if line.strip()]
            except FileNotFoundError:
                sys.stderr.write(f"[-] Error: URL file not found at '{args.file}'.\n")
                sys.exit(1)
            if not urls_to_analyze:
                sys.stderr.write(f"[-] Error: URL file '{args.file}' is empty.\n")
                sys.exit(1)
        
        print(f"\n[i] Processing {len(urls_to_analyze)} URL(s)...")

        for i, url in enumerate(urls_to_analyze):
            # 1. Analyze the current URL, passing the internal delay argument and custom headers
            # We treat file list mode like a sequence of single analyses, so report_mode is still used to suppress logs
            result = analyze_source(url, verify_ssl, args.internal_delay, args.header, report_mode)
            all_analysis_results.append(result)
            
            # 2. Implement Rate Limiting Delay
            if i < len(urls_to_analyze) - 1 and args.delay > 0:
                if not report_mode:
                     print(f"\n[i] Waiting for {args.delay} seconds before processing next URL...")
                time.sleep(args.delay)
        
    # --- Final Report Generation ---
    if report_mode:
        generate_html_report(all_analysis_results, args.output_file)
    
    print("\n[+] Source analysis complete for all targets.")