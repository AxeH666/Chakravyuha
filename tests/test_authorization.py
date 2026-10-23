import unittest
from email.message import Message

from chakravyuh.authorization import forwarded_workload, resource
from chakravyuh.sessions import Denied


class AuthorizationInputTests(unittest.TestCase):
    def test_ambiguous_certificate_context_is_rejected(self):
        for values in ([], ['Subject="CN=service-a",Subject="CN=service-b"'],
                       ['Subject="CN=service-a"', 'Subject="CN=service-b"'],
                       ['Subject="CN=drona"'], ['Subject="CN=service-a,O=spoof"']):
            headers = Message()
            for value in values:
                headers['X-Forwarded-Client-Cert'] = value
            with self.assertRaises(Denied):
                forwarded_workload(headers)

    def test_path_aliases_cannot_select_a_resource(self):
        for path in ('/customers/a?export=1', '/customers/%61', '/customers/../customers/a',
                     '/customers//a', '/customers/a\x00', 'https://other/customers/a'):
            with self.assertRaises(Denied):
                resource(path)

    def test_workload_comes_from_sanitized_certificate_subject(self):
        headers = Message()
        headers['X-Forwarded-Client-Cert'] = 'Hash=abc;Subject="CN=service-a"'
        self.assertEqual(forwarded_workload(headers), 'service-a')


if __name__ == '__main__':
    unittest.main()
