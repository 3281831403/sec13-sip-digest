"""SIP digest authentication: challenge, response, verification and replay window."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid digest exchange"
STAGES = ("challenge", "response", "verify", "replay", "verdict")
QOPS = ("auth", "auth-int")
ALGORITHMS = ("MD5", "MD5-sess", "SHA-256", "SHA-256-sess")
MAX_SEEN = 8
REALM_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
USER_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789._-"
URI_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ.-_~!$&'()*+,;=:@/"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high, exact=None):
    text = _text(value, high)
    if exact is not None and len(text) != exact:
        raise ValueError(ERROR)
    if not low <= len(text) <= high:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def _realm(value):
    text = _text(value, 255)
    labels = text.split(".")
    if not 2 <= len(labels) <= 4:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if any(char not in REALM_CHARS for char in label):
            raise ValueError(ERROR)
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(ERROR)
    return text


def _uri(value):
    text = _text(value, 128)
    if not text.startswith("sip:"):
        raise ValueError(ERROR)
    if "@" not in text:
        raise ValueError(ERROR)
    if any(char not in URI_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def expected_token(username, realm, nonce, uri, nc, cnonce, qop, algorithm):
    """Derive the token a correct client must present for these fields."""
    material = "|".join([username, realm, nonce, uri, nc, cnonce, qop, algorithm])
    full = hashlib.sha256(material.encode("ascii")).hexdigest()
    return full[:32] if algorithm.startswith("MD5") else full


def canonical_exchange(exchange):
    """Serialize a submitted exchange into comparable canonical bytes."""
    return json.dumps(
        exchange, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(exchange):
    """Derive the lowercase hexadecimal digest of a submitted exchange."""
    return hashlib.sha256(canonical_exchange(exchange)).hexdigest()


def digest_profile(policy="strict"):
    """Report the qop and algorithm vocabulary plus the replay budget."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "qops": list(QOPS),
        "algorithms": list(ALGORITHMS),
        "max_seen": MAX_SEEN,
        "stages": list(STAGES),
    }


def parse_challenge(raw):
    """Check the envelope and the digest challenge offered by the server."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"challenge", "response", "history"}:
        raise ValueError(ERROR)
    challenge = raw["challenge"]
    if not isinstance(challenge, dict) or set(challenge) != {"realm", "nonce", "qops", "algorithm", "stale"}:
        raise ValueError(ERROR)
    qops = challenge["qops"]
    if not isinstance(qops, list) or not 1 <= len(qops) <= 2:
        raise ValueError(ERROR)
    offered = []
    for item in qops:
        text = _text(item, 16)
        if text not in QOPS:
            raise ValueError(ERROR)
        if text in offered:
            raise ValueError(ERROR)
        offered.append(text)
    algorithm = _text(challenge["algorithm"], 16)
    if algorithm not in ALGORITHMS:
        raise ValueError(ERROR)
    if not isinstance(challenge["stale"], bool):
        raise ValueError(ERROR)
    return {
        "state": "challenge",
        "stage": "challenge",
        "stages": list(STAGES[:1]),
        "source": raw,
        "challenge": {
            "realm": _realm(challenge["realm"]),
            "nonce": _hex(challenge["nonce"], 16, 64),
            "qops": offered,
            "algorithm": algorithm,
            "stale": challenge["stale"],
        },
        "response": {},
        "history": {},
        "decision": "",
    }


def check_response(state):
    """Check the client response fields and that the qop was actually offered."""
    if state.get("state") != "challenge":
        return state
    raw = state["source"]["response"]
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"username", "uri", "token", "nc", "cnonce", "qop"}:
        raise ValueError(ERROR)
    username = _text(raw["username"], 32)
    if not username[0].isalpha() or not username[0].islower():
        raise ValueError(ERROR)
    if any(char not in USER_CHARS for char in username):
        raise ValueError(ERROR)
    qop = _text(raw["qop"], 16)
    if qop not in state["challenge"]["qops"]:
        raise ValueError(ERROR)
    algorithm = state["challenge"]["algorithm"]
    want = 32 if algorithm.startswith("MD5") else 64
    token = _hex(raw["token"], 8, 64, exact=want)
    out = dict(state)
    out["response"] = {
        "username": username,
        "uri": _uri(raw["uri"]),
        "token": token,
        "nc": _hex(raw["nc"], 8, 8),
        "cnonce": _hex(raw["cnonce"], 16, 32),
        "qop": qop,
    }
    out["state"] = "response"
    out["stage"] = "response"
    out["stages"] = list(STAGES[:2])
    return out


def verify_response(state):
    """Compare the presented token with the token derived from the fields."""
    if state.get("state") != "response":
        return state
    challenge = state["challenge"]
    response = state["response"]
    want = expected_token(
        response["username"],
        challenge["realm"],
        challenge["nonce"],
        response["uri"],
        response["nc"],
        response["cnonce"],
        response["qop"],
        challenge["algorithm"],
    )
    if response["token"] != want:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "verified"
    out["stage"] = "verify"
    out["stages"] = list(STAGES[:3])
    return out


def check_replay(state):
    """Check the counter window and the stale nonce rule."""
    if state.get("state") != "verified":
        return state
    history = state["source"]["history"]
    if not isinstance(history, dict) or set(history) != {"last_nc", "seen"}:
        raise ValueError(ERROR)
    last = _count(history["last_nc"], 0, 16 ** 8 - 1)
    seen = history["seen"]
    if not isinstance(seen, list) or len(seen) > MAX_SEEN:
        raise ValueError(ERROR)
    nonces = []
    for item in seen:
        nonce = _hex(item, 16, 64)
        if nonce in nonces:
            raise ValueError(ERROR)
        nonces.append(nonce)
    counter = int(state["response"]["nc"], 16)
    if counter <= last:
        raise ValueError(ERROR)
    if state["challenge"]["stale"] and state["challenge"]["nonce"] in nonces:
        raise ValueError(ERROR)
    out = dict(state)
    out["history"] = {"last_nc": last, "seen": nonces}
    out["state"] = "replayed"
    out["stage"] = "replay"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "username": "",
        "realm": "",
        "algorithm": "",
        "decision": "",
        "digest": "",
    }


def run_digest(raw, policy="strict"):
    """Walk challenge, response, verify, replay and verdict."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("challenge", "malformed_challenge")
    try:
        parsed = parse_challenge(raw)
    except ValueError:
        return _reject("challenge", "malformed_challenge")
    try:
        answered = check_response(parsed)
    except ValueError:
        return _reject("response", "response_refused")
    try:
        verified = verify_response(answered)
    except ValueError:
        return _reject("verify", "token_mismatch")
    try:
        replayed = check_replay(verified)
    except ValueError:
        return _reject("replay", "replay_denied")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "username": replayed["response"]["username"],
        "realm": replayed["challenge"]["realm"],
        "algorithm": replayed["challenge"]["algorithm"],
        "qop": replayed["response"]["qop"],
        "nc": replayed["response"]["nc"],
        "policy": policy,
        "decision": "authorized",
        "digest": digest_of(raw),
    }