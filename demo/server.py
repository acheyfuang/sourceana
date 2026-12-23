"""A small made-up shop with typical mistakes in it, to try sourceana on.

    python demo/server.py

Everything in it is fake. It only listens on this computer.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# Split up so secret scanners don't mistake the fake keys for real ones
STRIPE_KEY = 'sk_' + 'live_' + '4f9aB27cD81eXy03'
AWS_KEY = 'AKIA' + 'Z7Q2M4N8P1R5T9W3'

# What the developers wrote. The minifier below drops the comments and dead code.
CONFIG_JS = f"""// Shop settings
export const config = {{
  api: "/api/v1",
  currency: "USD",
}};

// TODO: refunds should go through the server, this key must not ship
// const stripeKey = "{STRIPE_KEY}";

// staging login: http://admin:Lantern-42@staging.shop.example.com
"""

API_JS = """import { config } from "./config";

export const getCart = () => fetch(config.api + "/cart");
export const getOrder = (id) => fetch(`/api/v1/orders/${id}`);
export const exportUsers = () => fetch("/api/internal/users/export");
"""

APP_JS = ('const c={api:"/api/v1",currency:"USD"},g=()=>fetch(c.api+"/cart"),'
          'o=t=>fetch(`/api/v1/orders/${t}`),u=()=>fetch("/api/internal/users/export");g();\n'
          '//# sourceMappingURL=app.js.map\n')

SOURCE_MAP = json.dumps({
    'version': 3,
    'sources': ['webpack://shop/./src/config.js', 'webpack://shop/./src/api.js',
                'webpack://shop/./node_modules/tiny-cart/index.js'],
    'sourcesContent': [CONFIG_JS, API_JS, 'module.exports = {};'],
    'mappings': '',
})

SITE_CONF = f"""# old server, moved in March
DB_HOST=10.0.4.22
DB_USER=shop
DB_PASSWORD=changeme123
AWS_ACCESS_KEY_ID={AWS_KEY}
"""


def html(title, body):
    return f"""<!DOCTYPE html>
<html>
<head>
<title>{title}</title>
<meta name="generator" content="ShopBuilder 3.1.4">
<script src="/static/app.js"></script>
</head>
<body>
<nav><a href="/">Home</a> <a href="/products">Products</a> <a href="/account">Account</a>
<a href="/contact">Contact</a> <a href="/logout">Log out</a></nav>
{body}
</body>
</html>
"""


PAGES = {
    '/': ('text/html', html('Lamp shop', '<!-- TODO: move staging off 10.0.4.17 before launch --><h1>Lamps</h1>')),
    '/products': ('text/html', html('Products', '<a href="/products/desk-lamp">Desk lamp</a>')),
    '/products/desk-lamp': ('text/html', html('Desk lamp', '<p>A lamp for your desk.</p>')),
    '/account': ('text/html', html('Log in', """<!-- test login, remove later. password: Winter2025! -->
<form action="/login" method="post">
<input name="email"><input name="password" type="password"><button>Log in</button>
</form>""")),
    '/contact': ('text/html', html('Contact', """<p>support@shop.example.com, (555) 010-2345</p>
<!-- <a href="/backup/site.conf">old config</a> -->
<a href="/backup/site.conf">.</a>""")),
    '/logout': ('text/html', html('Logged out', '<p>Bye.</p>')),
    '/press': ('text/html', html('Press', '<p>Only linked from the sitemap. Write to press@shop.example.com</p>')),
    '/static/app.js': ('text/javascript', APP_JS),
    '/static/app.js.map': ('application/json', SOURCE_MAP),
    '/backup/site.conf': ('text/plain', SITE_CONF),
    '/robots.txt': ('text/plain', 'User-agent: *\nDisallow: /admin/\nDisallow: /api/internal/\n'),
    '/sitemap.xml': ('application/xml', '<urlset><url><loc>http://shop.example.com/press</loc></url></urlset>'),
}


class Handler(BaseHTTPRequestHandler):
    server_version = 'nginx/1.18.0'
    sys_version = ''

    def do_GET(self):
        path = urlparse(self.path).path
        content_type, body = PAGES.get(path, ('text/html', html('Not found', '<h1>404</h1>')))
        if path == '/sitemap.xml':
            body = body.replace('shop.example.com', self.headers.get('Host', ''))
        body = body.encode()
        self.send_response(200 if path in PAGES else 404)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        if content_type == 'text/html':
            self.send_header('Set-Cookie', 'session=demo; Path=/')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def make_server(port=0):
    return ThreadingHTTPServer(('127.0.0.1', port), Handler)


if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = make_server(port)
    print(f'Shop running at http://127.0.0.1:{port} (Ctrl+C to stop)')
    print(f'Try: python -m sourceana -u http://127.0.0.1:{port} -c --skip logout -o report.html')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
