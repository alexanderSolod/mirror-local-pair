import json
from pathlib import Path
import tempfile
import unittest

import mirror_pair


class ProtobufTests(unittest.TestCase):
    def test_varint_round_trip(self):
        for number in (0, 1, 127, 128, 300, 2**32 - 1):
            encoded = mirror_pair.encode_varint(number)
            decoded, offset = mirror_pair.decode_varint(encoded)
            self.assertEqual(number, decoded)
            self.assertEqual(len(encoded), offset)

    def test_envelope_round_trip(self):
        inner = mirror_pair.length_field(1, "1234")
        encoded = mirror_pair.envelope("com.mirror.proto.oobe.PairRequest", inner)
        message_type, payload = mirror_pair.decode_envelope(encoded)
        self.assertEqual("com.mirror.proto.oobe.PairRequest", message_type)
        self.assertEqual(b"1234", mirror_pair.first_bytes(payload, 1))

    def test_connect_network_schema(self):
        payload = b"".join(
            [
                mirror_pair.length_field(2, "secret"),
                mirror_pair.length_field(3, "Home WiFi"),
                mirror_pair.integer_field(4, mirror_pair.SECURITY_TYPES["psk"]),
            ]
        )
        self.assertEqual(b"secret", mirror_pair.first_bytes(payload, 2))
        self.assertEqual(b"Home WiFi", mirror_pair.first_bytes(payload, 3))
        self.assertEqual(2, mirror_pair.first_integer(payload, 4))


class IdentityTests(unittest.TestCase):
    def test_identity_is_created_private_and_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.json"
            first = mirror_pair.load_or_create_identity(path)
            second = mirror_pair.load_or_create_identity(path)
            self.assertEqual(first, second)
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            self.assertEqual(first, json.loads(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
