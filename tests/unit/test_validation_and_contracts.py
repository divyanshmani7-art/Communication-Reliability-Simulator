"""Level 2 Unit Tests: Binary Representation, Conversion, and Validation Contracts."""

from __future__ import annotations

import unittest

from core.validation import (
    ascii_to_bits,
    bits_to_bytes,
    bytes_to_bits,
    utf8_to_bits,
    validate_binary_string,
    validate_bit_positions,
    validate_bytes,
    validate_crc_generator,
    validate_probability,
)


class TestValidationContracts(unittest.TestCase):
    def test_binary_validation_preserves_leading_zeros(self):
        self.assertEqual(validate_binary_string("000101"), "000101")
        self.assertEqual(validate_binary_string("0"), "0")

    def test_binary_validation_rejects_invalid_inputs(self):
        with self.assertRaises(ValueError):
            validate_binary_string("")
        with self.assertRaises(ValueError):
            validate_binary_string("10102")
        with self.assertRaises(TypeError):
            validate_binary_string(1010)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            validate_binary_string("1" * 100, max_bits=32)

    def test_ascii_rejects_unicode_while_utf8_accepts(self):
        self.assertEqual(ascii_to_bits("A"), "01000001")
        with self.assertRaises(ValueError):
            ascii_to_bits("caf\u00e9")
        utf8_bits = utf8_to_bits("caf\u00e9")
        self.assertEqual(len(utf8_bits), 5 * 8)  # 'é' is 2 bytes in UTF-8

    def test_bytes_bits_roundtrip_and_padding(self):
        raw = b"\x00\x0f\xa5\xff"
        bits = bytes_to_bits(raw)
        self.assertEqual(bits, "00000000000011111010010111111111")
        recovered, pad = bits_to_bytes(bits, pad_right=False)
        self.assertEqual(recovered, raw)
        self.assertEqual(pad, 0)

        with self.assertRaises(ValueError):
            bits_to_bytes("101", pad_right=False)
        padded_bytes, pad_bits = bits_to_bytes("101", pad_right=True)
        self.assertEqual(padded_bytes, b"\xa0")
        self.assertEqual(pad_bits, 5)

    def test_probability_validation(self):
        self.assertEqual(validate_probability(0), 0.0)
        self.assertEqual(validate_probability(1), 1.0)
        self.assertEqual(validate_probability(0.25), 0.25)
        for bad in (-0.01, 1.01, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                validate_probability(bad)
        with self.assertRaises(TypeError):
            validate_probability(True)

    def test_bit_positions_reject_duplicates_and_oob(self):
        self.assertEqual(validate_bit_positions([3, 0, 2], 5), (0, 2, 3))
        with self.assertRaises(ValueError):
            validate_bit_positions([1, 1], 5, allow_duplicates=False)
        with self.assertRaises(ValueError):
            validate_bit_positions([-1], 5)
        with self.assertRaises(ValueError):
            validate_bit_positions([5], 5)

    def test_crc_generator_validation(self):
        self.assertEqual(validate_crc_generator("10011"), "10011")
        for bad in ("1", "0101", "10010", "1021"):
            with self.assertRaises(ValueError):
                validate_crc_generator(bad)

    def test_bytes_validation(self):
        self.assertEqual(validate_bytes(bytearray(b"abc")), b"abc")
        with self.assertRaises(TypeError):
            validate_bytes("abc")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            validate_bytes(b"", allow_empty=False)


if __name__ == "__main__":
    unittest.main()
