"""Public smoke tests for the SIP digest authentication chain."""

from __future__ import annotations

import hashlib

import pytest

from sipdigest import (
    STAGES,
    canonical_exchange,
    check_replay,
    check_response,
    digest_of,
    digest_profile,
    expected_token,
    parse_challenge,
    run_digest,
    verify_response,
)

NONCE = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"


def build(
    realm="corp.example",
    nonce=NONCE,
    qops=None,
    algorithm="MD5",
    stale=False,
    username="alice",
    uri="sip:alice@corp.example",
    nc="00000002",
    cnonce="abcdef0123456789",
    qop="auth",
    token=None,
    last_nc=1,
    seen=None,
):
    challenge = {
        "realm": realm,
        "nonce": nonce,
        "qops": ["auth", "auth-int"] if qops is None else list(qops),
        "algorithm": algorithm,
        "stale": stale,
    }
    good = expected_token(username, realm, nonce, uri, nc, cnonce, qop, algorithm)
    return {
        "challenge": challenge,
        "response": {
            "username": username,
            "uri": uri,
            "token": good if token is None else token,
            "nc": nc,
            "cnonce": cnonce,
            "qop": qop,
        },
        "history": {"last_nc": last_nc, "seen": [] if seen is None else list(seen)},
    }


def challenged(raw):
    return parse_challenge(raw)


def answered(raw):
    return check_response(challenged(raw))


def verified(raw):
    return verify_response(answered(raw))


def test_profile_table_and_canonical_digest():
    front = digest_profile()
    assert front["qops"] == ["auth", "auth-int"]
    assert front["algorithms"] == ["MD5", "MD5-sess", "SHA-256", "SHA-256-sess"]
    assert front["max_seen"] == 8 and front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        digest_profile("half")

    assert canonical_exchange({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = build()
    assert digest_of(raw) == hashlib.sha256(canonical_exchange(raw)).hexdigest()
    one = challenged(raw)
    assert one["state"] == "challenge" and one["stages"] == ["challenge"]
    assert one["challenge"]["realm"] == "corp.example"
    assert one["challenge"]["qops"] == ["auth", "auth-int"]
    assert len(expected_token("alice", "corp.example", NONCE, "sip:alice@corp.example", "00000002",
                              "abcdef0123456789", "auth", "MD5")) == 32
    assert len(expected_token("alice", "corp.example", NONCE, "sip:alice@corp.example", "00000002",
                              "abcdef0123456789", "auth", "SHA-256")) == 64


def test_challenge_vocabulary():
    with pytest.raises(ValueError):
        challenged(build(algorithm="MD5-foo"))
    with pytest.raises(ValueError):
        challenged(build(algorithm="md5"))
    with pytest.raises(ValueError):
        challenged(build(realm="corp"))
    with pytest.raises(ValueError):
        challenged(build(realm="Corp.Example"))
    with pytest.raises(ValueError):
        challenged(build(nonce="0a1b2c3d"))
    with pytest.raises(ValueError):
        challenged(build(nonce="0A1B2C3D4E5F60718293A4B5C6D7E8F9"))
    with pytest.raises(ValueError):
        challenged(build(qops=["auth", "auth"]))
    with pytest.raises(ValueError):
        challenged(build(qops=["auth", "auth-conf"]))
    with pytest.raises(ValueError):
        challenged(build(qops=[]))
    with pytest.raises(ValueError):
        challenged(dict(build(), extra=1))

    assert challenged(build(algorithm="SHA-256"))["challenge"]["algorithm"] == "SHA-256"
    assert challenged(build(qops=["auth-int"]))["challenge"]["qops"] == ["auth-int"]


def test_response_shapes_and_qop_coupling():
    with pytest.raises(ValueError):
        answered(build(qops=["auth"], qop="auth-int"))
    with pytest.raises(ValueError):
        answered(build(token="a" * 64))
    with pytest.raises(ValueError):
        answered(build(token="a" * 31))
    with pytest.raises(ValueError):
        answered(build(nc="0000002"))
    with pytest.raises(ValueError):
        answered(build(nc="0000000g"))
    with pytest.raises(ValueError):
        answered(build(cnonce="abcdef"))
    with pytest.raises(ValueError):
        answered(build(username="Alice"))
    with pytest.raises(ValueError):
        answered(build(uri="http://corp.example/alice"))
    with pytest.raises(ValueError):
        answered(build(uri="sip:alice"))

    sha = answered(build(algorithm="SHA-256"))
    assert len(sha["response"]["token"]) == 64
    md5 = answered(build())
    assert md5["response"]["nc"] == "00000002" and md5["stages"] == list(STAGES[:2])
    assert answered(build(qop="auth-int"))["response"]["qop"] == "auth-int"


def test_token_verification():
    good = verified(build())
    assert good["state"] == "verified" and good["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        verified(build(token="0" * 32))
    tampered = expected_token("alice", "corp.example", NONCE, "sip:alice@corp.example", "00000002",
                              "abcdef0123456789", "auth", "MD5")
    flipped = ("0" if tampered[0] != "0" else "1") + tampered[1:]
    with pytest.raises(ValueError):
        verified(build(token=flipped))
    assert verified(build(token="7afac6e2680db43fab19eab70ba2808d"))["state"] == "verified"
    sha = verified(build(algorithm="SHA-256"))
    assert sha["state"] == "verified"
    other = build(qop="auth-int")
    assert verified(other)["response"]["qop"] == "auth-int"


def test_replay_window_and_rollback():
    with pytest.raises(ValueError):
        check_replay(verified(build(nc="00000002", last_nc=2)))
    with pytest.raises(ValueError):
        check_replay(verified(build(nc="00000002", last_nc=3)))
    assert check_replay(verified(build(nc="00000003", last_nc=2)))["stages"] == list(STAGES[:4])
    with pytest.raises(ValueError):
        check_replay(verified(build(stale=True, seen=[NONCE])))
    assert check_replay(verified(build(stale=True, seen=["11112222333344445555666677778888"])))[
        "state"
    ] == "replayed"
    with pytest.raises(ValueError):
        check_replay(verified(build(seen=["11112222333344445555666677778888"] * 9)))

    out = run_digest(dict(build(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "challenge"
    assert out["stages"] == ["challenge"]
    assert out["username"] == "" and out["realm"] == "" and out["decision"] == ""
    assert out["digest"] == ""

    out = run_digest(build(qops=["auth"], qop="auth-int"))
    assert out["stage"] == "response" and out["stages"] == list(STAGES[:2])
    out = run_digest(build(token="0" * 32))
    assert out["stage"] == "verify" and out["stages"] == list(STAGES[:3])
    out = run_digest(build(last_nc=5))
    assert out["stage"] == "replay" and out["stages"] == list(STAGES[:4])

    done = run_digest(build())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["username"] == "alice" and done["algorithm"] == "MD5"
    assert done["decision"] == "authorized" and done["digest"] == digest_of(build())
    with pytest.raises(ValueError):
        run_digest(build(), "half")