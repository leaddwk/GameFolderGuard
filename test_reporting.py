import unittest
from reporting import interpretation, html_report, file_text, NOTICE


def report(code=0):
    return {'root': 'fixture', 'outcome': 'finished', 'file_count': 1,
            'defender': {'returncode': code, 'output': '<script>alert(1)</script>'},
            'warnings': [], 'errors': [], 'rows': []}


class ReportTests(unittest.TestCase):
    def test_code_two_is_ambiguous(self):
        s = interpretation(report(2))
        self.assertIn('또는 검사 오류', s['title'])
        self.assertNotIn('감염 확정', s['title'])

    def test_cancelled_result_takes_priority_over_code_zero(self):
        r = report()
        r['outcome'] = 'cancelled'
        self.assertIn('중단', interpretation(r)['title'])

    def test_unsigned_and_invalid_are_separate(self):
        r = report()
        r['rows'] = [{'path': 'a.dll', 'signature': 'NotSigned', 'level': '정보'},
                     {'path': 'b.dll', 'signature': 'HashMismatch', 'level': '검토'},
                     {'path': 'c.dll', 'signature': 'Error', 'level': '검토'}]
        s = interpretation(r)
        self.assertEqual((s['unsigned'], s['signature_issues'], s['signature_errors']), (1, 1, 1))

    def test_report_escapes_untrusted_logs_and_names(self):
        r = report()
        r['rows'] = [{'path': 'fixture/<img src=x onerror=alert(1)>.html',
                      'level': '검토', 'signature': '미확인', 'sha256': '0' * 64,
                      'notes': ['</td><script>bad()</script>']}]
        output = html_report(r)
        self.assertNotIn('<script>', output)
        self.assertNotIn('<img ', output)
        self.assertIn('&lt;script&gt;', output)
        self.assertIn("default-src 'none'", output)
        self.assertIn(NOTICE, output)

    def test_unknown_signature_is_explained(self):
        text = file_text({'path': 'file', 'signature': 'FutureStatus', 'level': '정보',
                          'type': '확장자 없음', 'size': 1, 'sha256': '0' * 64, 'notes': []})
        self.assertIn('FutureStatus', text)
        self.assertIn('안전', text)


if __name__ == '__main__':
    unittest.main()
