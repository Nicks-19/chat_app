import base64
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from flask import Flask, jsonify, render_template, request

app = Flask(__name__, static_folder="static", template_folder="templates")

ROOM_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ROOM_TTL_SECONDS = 86400  # 24 hours


def generate_room_code(length: int = 6) -> str:
    return "".join(secrets.choice(ROOM_CODE_ALPHABET) for _ in range(length))


def now_ms() -> int:
    return int(time.time() * 1000)


class MemoryRoomStore:
    """Thread-safe in-memory room store for local development and tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._rooms: Dict[str, Dict[str, Any]] = {}

    def create_room(self, code: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if code is None:
                for _ in range(16):
                    candidate = generate_room_code()
                    if candidate not in self._rooms:
                        code = candidate
                        break
                if code is None:
                    raise RuntimeError("Failed to allocate unique room code")
            code = code.strip().upper()
            room = {
                "code": code,
                "created_at": now_ms(),
                "participants": {"A": None, "B": None},
                "messages": [],
                "key_events": [],
                "tamper_count": 0,
            }
            self._rooms[code] = room
            return self._snapshot(room)

    def get_room(self, code: str) -> Optional[Dict[str, Any]]:
        code = code.strip().upper()
        with self._lock:
            room = self._rooms.get(code)
            return self._snapshot(room) if room else None

    def join_room(
        self,
        code: str,
        client_id: str,
        name: str,
        public_key: str,
        key_id: str,
        rekey: bool = False,
    ) -> Dict[str, Any]:
        code = code.strip().upper()
        with self._lock:
            room = self._rooms.get(code)
            if not room:
                raise KeyError("Room not found")

            parts = room["participants"]
            slot: Optional[str] = None

            if parts["A"] and parts["A"]["client_id"] == client_id:
                slot = "A"
            elif parts["B"] and parts["B"]["client_id"] == client_id:
                slot = "B"
            elif parts["A"] is None:
                slot = "A"
            elif parts["B"] is None:
                slot = "B"
            else:
                raise ValueError("Room is full")

            is_update = parts[slot] is not None
            entry = {
                "client_id": client_id,
                "name": name,
                "public_key": public_key,
                "key_id": key_id,
                "updated_at": now_ms(),
            }
            parts[slot] = entry

            if rekey or is_update:
                room["key_events"].append(
                    {
                        "index": len(room["key_events"]),
                        "slot": slot,
                        "name": name,
                        "key_id": key_id,
                        "type": "rekey" if rekey else "update",
                        "timestamp": entry["updated_at"],
                    }
                )

            peer_slot = "B" if slot == "A" else "A"
            return {
                "room_code": code,
                "slot": slot,
                "participant": dict(entry),
                "peer": dict(parts[peer_slot]) if parts[peer_slot] else None,
                "participants": {
                    "A": dict(parts["A"]) if parts["A"] else None,
                    "B": dict(parts["B"]) if parts["B"] else None,
                },
                "key_events": list(room["key_events"]),
            }

    def add_message(self, code: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        code = code.strip().upper()
        with self._lock:
            room = self._rooms.get(code)
            if not room:
                raise KeyError("Room not found")

            msg = {
                "index": len(room["messages"]),
                "sender": payload["sender"],
                "sender_slot": payload.get("sender_slot"),
                "sender_key_id": payload.get("sender_key_id"),
                "recipient_key_id": payload.get("recipient_key_id"),
                "iv": payload["iv"],
                "ciphertext": payload["ciphertext"],
                "hmac": payload["hmac"],
                "timestamp": payload["timestamp"],
                "revision": 0,
                "tampered": False,
            }
            room["messages"].append(msg)
            return dict(msg)

    def tamper_last_message(self, code: str) -> Dict[str, Any]:
        code = code.strip().upper()
        with self._lock:
            room = self._rooms.get(code)
            if not room:
                raise KeyError("Room not found")
            if not room["messages"]:
                raise IndexError("No messages to tamper with")

            latest = room["messages"][-1]
            mutated_b64, offset, old_byte, new_byte = flip_one_ciphertext_byte(
                latest["ciphertext"]
            )
            latest["ciphertext"] = mutated_b64
            latest["revision"] = int(latest.get("revision", 0)) + 1
            latest["tampered"] = True
            room["tamper_count"] = int(room.get("tamper_count", 0)) + 1

            return {
                "ok": True,
                "message_index": latest["index"],
                "byte_offset": offset,
                "before_byte": old_byte,
                "after_byte": new_byte,
                "ciphertext": mutated_b64,
                "tamper_count": room["tamper_count"],
            }

    @staticmethod
    def _snapshot(room: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "code": room["code"],
            "created_at": room["created_at"],
            "participants": {
                "A": dict(room["participants"]["A"]) if room["participants"]["A"] else None,
                "B": dict(room["participants"]["B"]) if room["participants"]["B"] else None,
            },
            "messages": [dict(m) for m in room["messages"]],
            "key_events": [dict(e) for e in room["key_events"]],
            "tamper_count": room["tamper_count"],
        }


class UpstashRoomStore:
    """Upstash Redis REST API room store for multi-instance persistence on Vercel."""

    def __init__(self, rest_url: str, rest_token: str, ttl: int = ROOM_TTL_SECONDS) -> None:
        self.rest_url = rest_url.rstrip("/")
        self.rest_token = rest_token
        self.ttl = ttl

    def _command(self, *args: Any) -> Any:
        req = urllib.request.Request(
            self.rest_url,
            data=json.dumps(list(args)).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.rest_token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if isinstance(body, dict) and body.get("error"):
            raise RuntimeError(f"Upstash error: {body['error']}")
        return body.get("result") if isinstance(body, dict) else body

    def _pipeline(self, commands: List[List[Any]]) -> List[Any]:
        req = urllib.request.Request(
            f"{self.rest_url}/pipeline",
            data=json.dumps(commands).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.rest_token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            items = json.loads(resp.read().decode("utf-8"))
        results = []
        for item in items:
            if isinstance(item, dict) and item.get("error"):
                raise RuntimeError(f"Upstash pipeline error: {item['error']}")
            results.append(item.get("result") if isinstance(item, dict) else item)
        return results

    @staticmethod
    def _k(code: str, suffix: str) -> str:
        return f"zkchat:room:{code.strip().upper()}:{suffix}"

    def create_room(self, code: Optional[str] = None) -> Dict[str, Any]:
        if code is None:
            for _ in range(16):
                candidate = generate_room_code()
                if not self._command("EXISTS", self._k(candidate, "meta")):
                    code = candidate
                    break
            if code is None:
                raise RuntimeError("Failed to allocate unique room code")

        code = code.strip().upper()
        meta = {"code": code, "created_at": now_ms()}
        self._pipeline(
            [
                ["SET", self._k(code, "meta"), json.dumps(meta), "EX", self.ttl],
                ["DEL", self._k(code, "part:A"), self._k(code, "part:B"), self._k(code, "msgs"), self._k(code, "events"), self._k(code, "tamper_count")],
            ]
        )
        return {
            "code": code,
            "created_at": meta["created_at"],
            "participants": {"A": None, "B": None},
            "messages": [],
            "key_events": [],
            "tamper_count": 0,
        }

    def get_room(self, code: str) -> Optional[Dict[str, Any]]:
        code = code.strip().upper()
        meta_raw, part_a_raw, part_b_raw, msgs_raw, events_raw, tamper_raw = self._pipeline(
            [
                ["GET", self._k(code, "meta")],
                ["GET", self._k(code, "part:A")],
                ["GET", self._k(code, "part:B")],
                ["LRANGE", self._k(code, "msgs"), 0, -1],
                ["LRANGE", self._k(code, "events"), 0, -1],
                ["GET", self._k(code, "tamper_count")],
            ]
        )
        if not meta_raw:
            return None
        meta = json.loads(meta_raw)
        return {
            "code": meta["code"],
            "created_at": meta["created_at"],
            "participants": {
                "A": json.loads(part_a_raw) if part_a_raw else None,
                "B": json.loads(part_b_raw) if part_b_raw else None,
            },
            "messages": [json.loads(m) for m in (msgs_raw or [])],
            "key_events": [json.loads(e) for e in (events_raw or [])],
            "tamper_count": int(tamper_raw) if tamper_raw else 0,
        }

    def join_room(
        self,
        code: str,
        client_id: str,
        name: str,
        public_key: str,
        key_id: str,
        rekey: bool = False,
    ) -> Dict[str, Any]:
        code = code.strip().upper()
        meta_raw, part_a_raw, part_b_raw = self._pipeline(
            [
                ["GET", self._k(code, "meta")],
                ["GET", self._k(code, "part:A")],
                ["GET", self._k(code, "part:B")],
            ]
        )
        if not meta_raw:
            raise KeyError("Room not found")

        part_a = json.loads(part_a_raw) if part_a_raw else None
        part_b = json.loads(part_b_raw) if part_b_raw else None

        slot: Optional[str] = None
        if part_a and part_a["client_id"] == client_id:
            slot = "A"
        elif part_b and part_b["client_id"] == client_id:
            slot = "B"
        elif part_a is None:
            slot = "A"
        elif part_b is None:
            slot = "B"
        else:
            raise ValueError("Room is full")

        is_update = (part_a is not None) if slot == "A" else (part_b is not None)
        entry = {
            "client_id": client_id,
            "name": name,
            "public_key": public_key,
            "key_id": key_id,
            "updated_at": now_ms(),
        }

        cmds: List[List[Any]] = [
            ["SET", self._k(code, f"part:{slot}"), json.dumps(entry), "EX", self.ttl],
            ["EXPIRE", self._k(code, "meta"), self.ttl],
        ]
        if rekey or is_update:
            ev_count = int(self._command("LLEN", self._k(code, "events")) or 0)
            event_obj = {
                "index": ev_count,
                "slot": slot,
                "name": name,
                "key_id": key_id,
                "type": "rekey" if rekey else "update",
                "timestamp": entry["updated_at"],
            }
            cmds.append(["RPUSH", self._k(code, "events"), json.dumps(event_obj)])
            cmds.append(["EXPIRE", self._k(code, "events"), self.ttl])

        self._pipeline(cmds)

        # Re-read both participants + events for an authoritative view
        part_a_raw, part_b_raw, events_raw = self._pipeline(
            [
                ["GET", self._k(code, "part:A")],
                ["GET", self._k(code, "part:B")],
                ["LRANGE", self._k(code, "events"), 0, -1],
            ]
        )
        part_a = json.loads(part_a_raw) if part_a_raw else None
        part_b = json.loads(part_b_raw) if part_b_raw else None
        peer = part_b if slot == "A" else part_a

        return {
            "room_code": code,
            "slot": slot,
            "participant": entry,
            "peer": peer,
            "participants": {"A": part_a, "B": part_b},
            "key_events": [json.loads(e) for e in (events_raw or [])],
        }

    def add_message(self, code: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        code = code.strip().upper()
        meta_raw = self._command("GET", self._k(code, "meta"))
        if not meta_raw:
            raise KeyError("Room not found")

        idx = int(self._command("LLEN", self._k(code, "msgs")) or 0)
        msg = {
            "index": idx,
            "sender": payload["sender"],
            "sender_slot": payload.get("sender_slot"),
            "sender_key_id": payload.get("sender_key_id"),
            "recipient_key_id": payload.get("recipient_key_id"),
            "iv": payload["iv"],
            "ciphertext": payload["ciphertext"],
            "hmac": payload["hmac"],
            "timestamp": payload["timestamp"],
            "revision": 0,
            "tampered": False,
        }
        self._pipeline(
            [
                ["RPUSH", self._k(code, "msgs"), json.dumps(msg)],
                ["EXPIRE", self._k(code, "msgs"), self.ttl],
            ]
        )
        return msg

    def tamper_last_message(self, code: str) -> Dict[str, Any]:
        code = code.strip().upper()
        meta_raw, total_raw, latest_raw = self._pipeline(
            [
                ["GET", self._k(code, "meta")],
                ["LLEN", self._k(code, "msgs")],
                ["LINDEX", self._k(code, "msgs"), -1],
            ]
        )
        if not meta_raw:
            raise KeyError("Room not found")
        if not latest_raw or not total_raw:
            raise IndexError("No messages to tamper with")

        latest = json.loads(latest_raw)
        mutated_b64, offset, old_byte, new_byte = flip_one_ciphertext_byte(
            latest["ciphertext"]
        )
        latest["ciphertext"] = mutated_b64
        latest["revision"] = int(latest.get("revision", 0)) + 1
        latest["tampered"] = True

        _, tamper_count = self._pipeline(
            [
                ["LSET", self._k(code, "msgs"), -1, json.dumps(latest)],
                ["INCR", self._k(code, "tamper_count")],
                ["EXPIRE", self._k(code, "tamper_count"), self.ttl],
            ]
        )[:2]

        return {
            "ok": True,
            "message_index": latest["index"],
            "byte_offset": offset,
            "before_byte": old_byte,
            "after_byte": new_byte,
            "ciphertext": mutated_b64,
            "tamper_count": int(tamper_count),
        }


def flip_one_ciphertext_byte(ciphertext_b64: str) -> tuple[str, int, int, int]:
    """Decode base64 ciphertext, flip 1 bit in 1 byte, and return updated base64."""
    raw = bytearray(base64.b64decode(ciphertext_b64))
    if not raw:
        raise ValueError("Ciphertext is empty")
    offset = len(raw) // 2
    old_byte = raw[offset]
    new_byte = old_byte ^ 0x01
    raw[offset] = new_byte
    return base64.b64encode(bytes(raw)).decode("ascii"), offset, old_byte, new_byte


def create_store() -> Any:
    url = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip()
    token = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "").strip()
    if url and token:
        return UpstashRoomStore(url, token)
    return MemoryRoomStore()


store = create_store()


@app.route("/")
def index() -> Any:
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health() -> Any:
    backend = "upstash" if isinstance(store, UpstashRoomStore) else "memory"
    return jsonify({"ok": True, "storage": backend})


@app.route("/api/rooms", methods=["POST"])
def create_room_route() -> Any:
    room = store.create_room()
    return jsonify({"room_code": room["code"], "created_at": room["created_at"]}), 201


@app.route("/api/rooms/<code>/join", methods=["POST"])
def join_room_route(code: str) -> Any:
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    public_key = str(data.get("public_key", "")).strip()
    client_id = str(data.get("client_id") or name).strip()
    key_id = str(data.get("key_id") or "").strip() or secrets.token_hex(4)
    rekey = bool(data.get("rekey", False))

    if not name:
        return jsonify({"error": "Display name is required"}), 400
    if not public_key:
        return jsonify({"error": "ECDH public_key is required"}), 400

    try:
        result = store.join_room(
            code=code,
            client_id=client_id,
            name=name,
            public_key=public_key,
            key_id=key_id,
            rekey=rekey,
        )
        return jsonify(result), 200
    except KeyError:
        return jsonify({"error": "Room not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 409


@app.route("/api/rooms/<code>/messages", methods=["POST"])
def post_message_route(code: str) -> Any:
    data = request.get_json(silent=True) or {}
    required = ("sender", "iv", "ciphertext", "hmac")
    missing = [field for field in required if not str(data.get(field, "")).strip()]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    ts = data.get("timestamp")
    if ts is None:
        ts = now_ms()
    else:
        try:
            ts = int(ts)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid timestamp"}), 400

    payload = {
        "sender": str(data["sender"]).strip(),
        "sender_slot": data.get("sender_slot"),
        "sender_key_id": data.get("sender_key_id"),
        "recipient_key_id": data.get("recipient_key_id"),
        "iv": str(data["iv"]).strip(),
        "ciphertext": str(data["ciphertext"]).strip(),
        "hmac": str(data["hmac"]).strip(),
        "timestamp": ts,
    }

    try:
        stored = store.add_message(code, payload)
        return jsonify({"message": stored}), 201
    except KeyError:
        return jsonify({"error": "Room not found"}), 404


@app.route("/api/rooms/<code>/messages", methods=["GET"])
def get_messages_route(code: str) -> Any:
    room = store.get_room(code)
    if not room:
        return jsonify({"error": "Room not found"}), 404

    since_raw = request.args.get("since")
    messages = room["messages"]
    if since_raw is not None and since_raw != "":
        try:
            since_val = int(since_raw)
        except ValueError:
            return jsonify({"error": "Invalid since parameter"}), 400

        # Values >= 1e12 are treated as epoch-ms timestamps; smaller values as 0-based message index.
        if since_val >= 1_000_000_000_000:
            messages = [m for m in messages if int(m["timestamp"]) > since_val]
        elif since_val >= 0:
            messages = messages[since_val:]

    client_id = request.args.get("client_id", "").strip()
    peer = None
    self_part = None
    part_a = room["participants"]["A"]
    part_b = room["participants"]["B"]
    if client_id:
        if part_a and part_a["client_id"] == client_id:
            self_part = part_a
            peer = part_b
        elif part_b and part_b["client_id"] == client_id:
            self_part = part_b
            peer = part_a

    return jsonify(
        {
            "room_code": room["code"],
            "participants": room["participants"],
            "self": self_part,
            "peer": peer,
            "messages": messages,
            "total_messages": len(room["messages"]),
            "key_events": room["key_events"],
            "tamper_count": room["tamper_count"],
            "server_time": now_ms(),
        }
    )


@app.route("/api/rooms/<code>/tamper-last", methods=["POST"])
def tamper_last_route(code: str) -> Any:
    try:
        result = store.tamper_last_message(code)
        return jsonify(result), 200
    except KeyError:
        return jsonify({"error": "Room not found"}), 404
    except IndexError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
