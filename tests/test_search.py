import time
import unittest

from sourceana.search import find_endpoints, line_number, line_starts, search

# Split up so secret scanners don't mistake these for real keys
STRIPE_KEY = 'sk_' + 'live_' + 'ABCDEF123456'
GITHUB_TOKEN = 'ghp_' + 'a1B2' * 9
SLACK_TOKEN = 'xoxb-' + '123456789012-abcdef'
AWS_KEY = 'AKIA' + 'ABCDEFGH12345678'


def found(text):
    return [(match.kind, match.text) for match in search(text)]


class SecretTests(unittest.TestCase):
    def test_named_secrets(self):
        cases = {
            'api_key = "abcd1234"': 'api_key = abcd1234',
            "{'token': 'abcd1234'}": 'token = abcd1234',
            '{"accessToken":"abcd1234","x":1}': 'accessToken = abcd1234',
            'DB_PASSWORD=p@ss!word\r\nX=1': 'DB_PASSWORD = p@ss!word',
            'aws_secret_access_key = xyz/123': 'aws_secret_access_key = xyz/123',
            '<!-- password: hunter2 -->': 'password = hunter2',
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(found(text), [('Possible secret', expected)])

    def test_ordinary_code_is_ignored(self):
        cases = [
            'token = getToken();', 'if (password == other) {', 'monkey: "banana1234"', 'author: "Bob Smith"',
            'auth: true', '<label>Password:</label>', '<input type="password" name="pw">',
            'password: "Enter your password"', 'password: "Password"', 'key: "Enter"', 'token: "comma"',
            'api_key: "YOUR_API_KEY"', 'password=${DB_PASSWORD}', 'secret: process.env.SECRET\n',
            'csrfToken: "a8f5f167f44f4964"',
        ]
        for text in cases:
            with self.subTest(text):
                self.assertEqual(found(text), [])

    def test_known_formats(self):
        cases = {
            STRIPE_KEY: 'Stripe live key',
            GITHUB_TOKEN: 'GitHub token',
            SLACK_TOKEN: 'Slack token',
            AWS_KEY: 'AWS access key',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl': 'JSON Web Token',
            '-----BEGIN RSA PRIVATE KEY-----': 'Private key',
            '-----BEGIN PRIVATE KEY-----': 'Private key',
            'postgres://shop:hunter2@db.example.com': 'Password in URL',
            'media.s3.eu-west-1.amazonaws.com': 'Cloud storage',
        }
        for text, kind in cases.items():
            with self.subTest(kind):
                self.assertEqual(found(text), [(kind, text)])

    def test_known_format_wins_over_variable_name(self):
        self.assertEqual(found(f'secret_key = "{STRIPE_KEY}"'), [('Stripe live key', STRIPE_KEY)])

    def test_single_word_is_low(self):
        self.assertEqual(search('password: "Passwort"')[0].severity, 'low')
        self.assertEqual(search('password: "hunter2"')[0].severity, 'medium')


class OtherMatchTests(unittest.TestCase):
    def test_ip_addresses(self):
        text = '10.0.0.5 999.999.999.999 8.8.8.8 256.1.1.1 1.2.3.4.5 0.0.0.0'
        self.assertEqual(found(text), [('Internal IP address', '10.0.0.5'), ('IP address', '8.8.8.8')])

    def test_emails(self):
        self.assertEqual(found('mailto:a.b+c@example.co.uk logo@2x.png'), [('Email', 'a.b+c@example.co.uk')])

    def test_phone_numbers(self):
        for number in ('+1 555 010 2345', '+66 81 234 5678', '081-234-5678', '0812345678', '(555) 010-2345'):
            with self.subTest(number):
                self.assertEqual(found(f'call {number}.'[:-1]), [('Phone number', number)])

    def test_plain_numbers_are_not_phone_numbers(self):
        for text in ('1734949200000', 'id=48210934812', '"0123456789"', 'M10 20 300 4000'):
            with self.subTest(text):
                self.assertEqual(found(text), [])

    def test_line_numbers(self):
        text = 'one\ntwo\nbob@example.com'
        self.assertEqual(line_number(line_starts(text), search(text)[0].start), 3)

    def test_long_strings_stay_fast(self):
        for piece in ('a', '1', 'a-', 'a.', 'eyJ', '/', '"/', 'a@', 'x://a:', 'key=', '+1 ', '"', 'var token=e.token,k={key:t.key};'):
            with self.subTest(piece):
                text = piece * (300_000 // len(piece))
                start = time.perf_counter()
                search(text)
                find_endpoints(text, 'example.com')
                self.assertLess(time.perf_counter() - start, 5)


class EndpointTests(unittest.TestCase):
    def test_endpoints(self):
        script = '''fetch("/api/users"); get(`/orders/${id}?full=1`); a='/img/logo.png'; b="text/html"; c="/"; d="/g";
                    x="https://api.example.com/v2"; y="https://other.com/v2/users"; z="https://notexample.com/abc"'''
        self.assertEqual(find_endpoints(script, 'www.example.com'),
                         {'/api/users', '/orders/${id}?full=1', 'https://api.example.com/v2'})

    def test_country_domains(self):
        script = '"https://api.shop.co.th/v1/items" "https://bank.co.th/login"'
        self.assertEqual(find_endpoints(script, 'www.shop.co.th'), {'https://api.shop.co.th/v1/items'})


if __name__ == '__main__':
    unittest.main()
