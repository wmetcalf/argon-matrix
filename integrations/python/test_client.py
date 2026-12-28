import unittest
from unittest.mock import patch
from argon_http import scan


class Protocol(unittest.TestCase):
    def test_malformed(self):
        def emit(*args, stdout, **kwargs):
            stdout.write(line)
            return type("Exit", (), {"returncode": 0})
        for line in (b"{}", b'{"index":0}', b'{"index":0,"session":"unavailable","result":{"incomplete":"missing"}}', b''):
            with self.subTest(line=line), patch("subprocess.run", side_effect=emit), self.assertRaises(ValueError):
                scan("test", "test", [{}], mode="catalog")
