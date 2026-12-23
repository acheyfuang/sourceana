"""Read JavaScript source maps.

Build tools can publish a .map file next to a minified script so browsers can
show the original code while debugging. If it ends up in production, anyone can
read that code, including the comments and dead code the minifier removed.
"""
import base64
import json
import re
from urllib.parse import unquote_to_bytes

MAP_COMMENT = re.compile(r'[#@][ \t]*sourceMappingURL=([^\s\'"*]+)')
LIBRARY = re.compile(r'(?:^|/)(?:node_modules|webpack/(?:runtime|bootstrap))(?:/|$)')


def find_map_url(script, headers):
    """Return the map URL a script points to, or None."""
    header = headers.get('SourceMap') or headers.get('X-SourceMap')
    if header:
        return header
    comments = MAP_COMMENT.findall(script)
    return comments[-1] if comments else None


def decode_data_url(url):
    header, _, data = url.partition(',')
    raw = unquote_to_bytes(data)
    if header.endswith(';base64'):
        raw = base64.b64decode(raw)
    return raw.decode('utf-8', 'replace')


def read_sources(text):
    """Return [(name, content or None)] for the site's own files in a map.

    Raises ValueError if the text isn't a source map.
    """
    if text.startswith(")]}'"):  # prefix some servers add to JSON
        text = text.partition('\n')[2]
    try:
        data = json.loads(text)
    except RecursionError as e:
        raise ValueError('nested too deeply') from e
    if not isinstance(data, dict):
        raise ValueError('not a source map')

    maps = [data]
    if isinstance(data.get('sections'), list):
        maps = [section.get('map') for section in data['sections'] if isinstance(section, dict)]

    sources = []
    for source_map in maps:
        if not isinstance(source_map, dict) or not isinstance(source_map.get('sources'), list):
            raise ValueError('not a source map')
        contents = source_map.get('sourcesContent')
        contents = contents if isinstance(contents, list) else []
        for i, name in enumerate(source_map['sources']):
            if not isinstance(name, str) or LIBRARY.search(name):
                continue
            content = contents[i] if i < len(contents) and isinstance(contents[i], str) else None
            sources.append((re.sub(r'^webpack://[^/]*/(?:\./)?', '', name), content))
    return sources
