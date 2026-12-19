import unittest

from governance import validate


class GovernanceTest(unittest.TestCase):
    body = 'AI assistance: no\nRisk: low\nVerification: reviewed diff'

    def test_docs(self):
        validate(self.body, ['README.md'])

    def test_disclosure(self):
        yes = self.body.replace('no', 'yes')
        for body in ['', yes, yes + '\nTool and scope: [placeholder]',
                     self.body + '\nRisk: medium', self.body.replace('no', 'maybe')]:
            with self.assertRaises(ValueError):
                validate(body, ['README.md'])
        validate(yes + '\nTool and scope: Codex edited docs', ['README.md'])

    def test_risk_floor(self):
        for path in ['lib/api.dart', 'example/pubspec.lock', 'test/sample.dart',
                     '.github/workflows/ci.yml', 'ios/old.swift', 'tool/vendor.sh']:
            with self.assertRaises(ValueError):
                validate(self.body, ['README.md', path])

    def test_critical_evidence(self):
        body = self.body.replace('low', 'critical') + '\nAuthorization: issue 42'
        with self.assertRaises(ValueError):
            validate(body, ['android/file'])
        validate(body + '\nRollback: revert PR', ['android/file'])
