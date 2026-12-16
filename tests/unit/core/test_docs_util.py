# Copyright 2019 Victor Torre
#
# SPDX-License-Identifier: Apache-2.0
import testtools

import bandit
from bandit.core.docs_utils import get_url


class DocsUtilTests(testtools.TestCase):
    """This set of tests exercises bandit.core.docs_util functions."""

    BASE_URL = f"https://bandit.readthedocs.io/en/{bandit.__version__}/"

    def test_overwrite_bib_info(self):
        expected_url = self.BASE_URL + (
            "blacklists/blacklist_calls.html" "#b304-b305-ciphers-and-modes"
        )
        self.assertEqual(get_url("B304"), get_url("B305"))
        self.assertEqual(expected_url, get_url("B304"))

    def test_plugin_call_bib(self):
        expected_url = self.BASE_URL + "plugins/b101_assert_used.html"
        self.assertEqual(expected_url, get_url("B101"))

    def test_import_call_bib(self):
        expected_url = self.BASE_URL + (
            "blacklists/blacklist_imports.html" "#b413-import-pycrypto"
        )
        self.assertEqual(expected_url, get_url("B413"))

    def test_combined_xml_blacklist_urls(self):
        expected_url = self.BASE_URL + (
            "blacklists/blacklist_calls.html#b313-b319-xml"
        )
        for bid in [
            "B313",
            "B314",
            "B315",
            "B316",
            "B317",
            "B318",
            "B319",
        ]:
            self.assertEqual(expected_url, get_url(bid))

    def test_snmp_plugin_urls(self):
        expected_url = self.BASE_URL + (
            "plugins/b508_snmp_insecure_version.html"
        )
        self.assertEqual(expected_url, get_url("B508"))
        expected_url = self.BASE_URL + (
            "plugins/b509_snmp_weak_cryptography.html"
        )
        self.assertEqual(expected_url, get_url("B509"))
