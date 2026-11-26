import base64
import hashlib
import hmac as std_hmac
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as chat_app


class TestRelayAPI(unittest.TestCase):
    def setUp(self):
        chat_app.store = chat_app.MemoryRoomStore()
        chat_app.app.config["TESTING"] = True
        self.client = chat_app.app.test_client()

    def test_index_serves_html(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"CipherRelay", resp.data)
        self.assertIn(b"Server View", resp.data)

    def test_create_room_returns_6_char_code(self):
        resp = self.client.post("/api/rooms")
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertIn("room_code", data)
        self.assertEqual(len(data["room_code"]), 6)
        self.assertTrue(data["room_code"].isalnum())
        self.assertEqual(data["room_code"], data["room_code"].upper())

    def test_join_room_exchange_public_keys_and_capacity(self):
        code = self.client.post("/api/rooms").get_json()["room_code"]

        r1 = self.client.post(
            f"/api/rooms/{code}/join",
            json={"name": "Alice", "public_key": "PUB_KEY_A", "client_id": "c-a"},
        )
        self.assertEqual(r1.status_code, 200)
        d1 = r1.get_json()
        self.assertEqual(d1["slot"], "A")
        self.assertIsNone(d1["peer"])

        r2 = self.client.post(
            f"/api/rooms/{code}/join",
            json={"name": "Bob", "public_key": "PUB_KEY_B", "client_id": "c-b"},
        )
        self.assertEqual(r2.status_code, 200)
        d2 = r2.get_json()
        self.assertEqual(d2["slot"], "B")
        self.assertEqual(d2["peer"]["name"], "Alice")
        self.assertEqual(d2["peer"]["public_key"], "PUB_KEY_A")

        # Polling as Alice now sees Bob's public key
        poll_a = self.client.get(f"/api/rooms/{code}/messages?since=0&client_id=c-a").get_json()
        self.assertEqual(poll_a["peer"]["name"], "Bob")
        self.assertEqual(poll_a["peer"]["public_key"], "PUB_KEY_B")

        # 3rd distinct client is rejected
        r3 = self.client.post(
            f"/api/rooms/{code}/join",
            json={"name": "Eve", "public_key": "PUB_KEY_E", "client_id": "c-e"},
        )
        self.assertEqual(r3.status_code, 409)

        # Re-Key by Alice updates slot A without breaking room
        rekey_a = self.client.post(
            f"/api/rooms/{code}/join",
            json={
                "name": "Alice",
                "public_key": "PUB_KEY_A2",
                "client_id": "c-a",
                "key_id": "k2",
                "rekey": True,
            },
        )
        self.assertEqual(rekey_a.status_code, 200)
        self.assertEqual(rekey_a.get_json()["participants"]["A"]["public_key"], "PUB_KEY_A2")
        self.assertEqual(len(rekey_a.get_json()["key_events"]), 1)

    def test_message_relay_and_since_filtering(self):
        code = self.client.post("/api/rooms").get_json()["room_code"]
        self.client.post(f"/api/rooms/{code}/join", json={"name": "Alice", "public_key": "A"})
        self.client.post(f"/api/rooms/{code}/join", json={"name": "Bob", "public_key": "B"})

        ct1 = base64.b64encode(b"\x01" * 16).decode("ascii")
        ct2 = base64.b64encode(b"\x02" * 16).decode("ascii")
        iv = base64.b64encode(b"\x00" * 16).decode("ascii")
        mac = base64.b64encode(b"\xaa" * 32).decode("ascii")

        p1 = self.client.post(
            f"/api/rooms/{code}/messages",
            json={"sender": "Alice", "iv": iv, "ciphertext": ct1, "hmac": mac, "timestamp": 1700000001000},
        )
        self.assertEqual(p1.status_code, 201)

        p2 = self.client.post(
            f"/api/rooms/{code}/messages",
            json={"sender": "Bob", "iv": iv, "ciphertext": ct2, "hmac": mac, "timestamp": 1700000002000},
        )
        self.assertEqual(p2.status_code, 201)

        # Index-based since
        all_msgs = self.client.get(f"/api/rooms/{code}/messages?since=0").get_json()
        self.assertEqual(len(all_msgs["messages"]), 2)
        since_1 = self.client.get(f"/api/rooms/{code}/messages?since=1").get_json()
        self.assertEqual(len(since_1["messages"]), 1)
        self.assertEqual(since_1["messages"][0]["sender"], "Bob")

        # Timestamp-based since
        since_ts = self.client.get(f"/api/rooms/{code}/messages?since=1700000001000").get_json()
        self.assertEqual(len(since_ts["messages"]), 1)
        self.assertEqual(since_ts["messages"][0]["sender"], "Bob")

    def test_one_byte_tampering_breaks_hmac_verification(self):
        """Full end-to-end ECDH P-256 + HKDF + AES-256-CBC + HMAC-SHA256 verification and 1-byte tamper detection."""
        code = self.client.post("/api/rooms").get_json()["room_code"]

        # Alice & Bob generate ECDH P-256 keys (matching browser Web Crypto SPKI format)
        alice_priv = ec.generate_private_key(ec.SECP256R1())
        bob_priv = ec.generate_private_key(ec.SECP256R1())

        alice_pub_b64 = base64.b64encode(
            alice_priv.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")
        bob_pub_b64 = base64.b64encode(
            bob_priv.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")

        self.client.post(
            f"/api/rooms/{code}/join",
            json={"name": "Alice", "public_key": alice_pub_b64, "client_id": "alice"},
        )
        join_bob = self.client.post(
            f"/api/rooms/{code}/join",
            json={"name": "Bob", "public_key": bob_pub_b64, "client_id": "bob"},
        ).get_json()

        # Both sides derive shared secret independently
        alice_peer_pub = serialization.load_der_public_key(base64.b64decode(bob_pub_b64))
        bob_peer_pub = serialization.load_der_public_key(
            base64.b64decode(join_bob["peer"]["public_key"])
        )

        alice_shared = alice_priv.exchange(ec.ECDH(), alice_peer_pub)
        bob_shared = bob_priv.exchange(ec.ECDH(), bob_peer_pub)
        self.assertEqual(alice_shared, bob_shared)

        # Fingerprint matches (8-char SHA-256)
        fp_a = hashlib.sha256(alice_shared).hexdigest()[:8].upper()
        fp_b = hashlib.sha256(bob_shared).hexdigest()[:8].upper()
        self.assertEqual(fp_a, fp_b)

        salt = f"zk-e2ee-chat:{code}".encode("utf-8")

        def derive_keys(shared):
            k_enc = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=b"aes-256-cbc-enc",
            ).derive(shared)
            k_mac = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=b"hmac-sha256-auth",
            ).derive(shared)
            return k_enc, k_mac

        a_enc, a_mac = derive_keys(alice_shared)
        b_enc, b_mac = derive_keys(bob_shared)
        self.assertEqual(a_enc, b_enc)
        self.assertEqual(a_mac, b_mac)

        # Alice encrypts message with AES-256-CBC + PKCS7 and computes Encrypt-then-MAC HMAC-SHA256
        iv = os.urandom(16)
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(b"Zero-knowledge secret message!") + padder.finalize()
        encryptor = Cipher(algorithms.AES(a_enc), modes.CBC(iv)).encryptor()
        ct = encryptor.update(padded) + encryptor.finalize()
        tag = std_hmac.new(a_mac, iv + ct, hashlib.sha256).digest()

        self.client.post(
            f"/api/rooms/{code}/messages",
            json={
                "sender": "Alice",
                "iv": base64.b64encode(iv).decode("ascii"),
                "ciphertext": base64.b64encode(ct).decode("ascii"),
                "hmac": base64.b64encode(tag).decode("ascii"),
                "timestamp": 1700000010000,
            },
        )

        # Bob fetches and verifies successfully before tampering
        msg_ok = self.client.get(f"/api/rooms/{code}/messages?since=0").get_json()["messages"][0]
        rx_iv = base64.b64decode(msg_ok["iv"])
        rx_ct = base64.b64decode(msg_ok["ciphertext"])
        rx_mac = base64.b64decode(msg_ok["hmac"])
        expected_mac = std_hmac.new(b_mac, rx_iv + rx_ct, hashlib.sha256).digest()
        self.assertTrue(std_hmac.compare_digest(rx_mac, expected_mac))

        decryptor = Cipher(algorithms.AES(b_enc), modes.CBC(rx_iv)).decryptor()
        padded_pt = decryptor.update(rx_ct) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        pt = unpadder.update(padded_pt) + unpadder.finalize()
        self.assertEqual(pt, b"Zero-knowledge secret message!")

        # Server tampers 1 byte in latest ciphertext
        tamper_res = self.client.post(f"/api/rooms/{code}/tamper-last")
        self.assertEqual(tamper_res.status_code, 200)
        t_data = tamper_res.get_json()
        self.assertTrue(t_data["ok"])
        self.assertEqual(t_data["tamper_count"], 1)

        # Verify exactly 1 byte changed
        tampered_ct = base64.b64decode(t_data["ciphertext"])
        self.assertEqual(len(tampered_ct), len(ct))
        diff_bytes = sum(1 for x, y in zip(ct, tampered_ct) if x != y)
        self.assertEqual(diff_bytes, 1)

        # Bob fetches tampered message and catches HMAC mismatch BEFORE decrypting
        poll_tampered = self.client.get(f"/api/rooms/{code}/messages?since=0").get_json()
        self.assertEqual(poll_tampered["tamper_count"], 1)
        msg_bad = poll_tampered["messages"][0]
        bad_ct = base64.b64decode(msg_bad["ciphertext"])
        recomputed_mac = std_hmac.new(b_mac, rx_iv + bad_ct, hashlib.sha256).digest()
        self.assertFalse(std_hmac.compare_digest(rx_mac, recomputed_mac))

    def test_tamper_errors_on_missing_or_empty_room(self):
        r404 = self.client.post("/api/rooms/NOPE99/tamper-last")
        self.assertEqual(r404.status_code, 404)

        code = self.client.post("/api/rooms").get_json()["room_code"]
        r400 = self.client.post(f"/api/rooms/{code}/tamper-last")
        self.assertEqual(r400.status_code, 400)

    def test_upstash_store_uses_rest_pipeline(self):
        upstash = chat_app.UpstashRoomStore("https://example.upstash.io", "secret-token")

        fake_resp = MagicMock()
        fake_resp.read.return_value = json.dumps({"result": 0}).encode("utf-8")
        fake_resp.__enter__.return_value = fake_resp

        fake_pipe_resp = MagicMock()
        fake_pipe_resp.read.return_value = json.dumps([{"result": "OK"}, {"result": 0}]).encode("utf-8")
        fake_pipe_resp.__enter__.return_value = fake_pipe_resp

        with patch("urllib.request.urlopen", side_effect=[fake_resp, fake_pipe_resp]) as mock_open:
            room = upstash.create_room()
            self.assertEqual(len(room["code"]), 6)
            self.assertEqual(mock_open.call_count, 2)
            req = mock_open.call_args_list[1][0][0]
            self.assertTrue(req.full_url.endswith("/pipeline"))
            self.assertEqual(req.get_header("Authorization"), "Bearer secret-token")


if __name__ == "__main__":
    unittest.main()
