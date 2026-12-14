import hashlib
import os
import unittest
from unittest import mock

from Cryptodome.Cipher import AES

from pykeepass.kdbx_parsing import common
from pykeepass.kdbx_parsing.common import aes_kdf


def aes_kdf_reference(key, rounds, key_composite):
    """The previous implementation: one ECB call per round"""

    cipher = AES.new(key, AES.MODE_ECB)
    transformed_key = key_composite
    for _ in range(0, rounds):
        transformed_key = cipher.encrypt(transformed_key)
    return hashlib.sha256(transformed_key).digest()


class AesKdfTests(unittest.TestCase):

    def assertMatchesReference(self, rounds):
        key, key_composite = os.urandom(32), os.urandom(32)
        self.assertEqual(
            aes_kdf(key, rounds, key_composite),
            aes_kdf_reference(key, rounds, key_composite)
        )

    def test_few_rounds(self):
        for rounds in (0, 1, 2):
            with self.subTest(rounds=rounds):
                self.assertMatchesReference(rounds)

    def test_chunk_boundaries(self):
        # a small chunk size makes every boundary case cheap
        with mock.patch.object(common, 'CHUNK_BLOCKS', 4):
            for rounds in (3, 4, 5, 7, 8, 9, 13):
                with self.subTest(rounds=rounds):
                    self.assertMatchesReference(rounds)

    def test_real_chunk_boundary(self):
        for rounds in (common.CHUNK_BLOCKS - 1, common.CHUNK_BLOCKS, common.CHUNK_BLOCKS + 1):
            with self.subTest(rounds=rounds):
                self.assertMatchesReference(rounds)

    def test_known_answer(self):
        # computed independently with pyca/cryptography (OpenSSL) AES-256-ECB
        self.assertEqual(
            aes_kdf(bytes(range(32)), 1000, bytes(range(32, 64))).hex(),
            'c1d9f0042e1a5ad1ca3e8e4d8d4bf2e37dce11b6bc310bb2e00d3e9d78b0fe9f'
        )

    def test_negative_rounds(self):
        with self.assertRaises(ValueError):
            aes_kdf(os.urandom(32), -1, os.urandom(32))


if __name__ == '__main__':
    unittest.main()
