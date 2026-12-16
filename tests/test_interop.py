"""The browser (JS/WebCrypto) and Python (cryptography) implementations must agree bit for bit."""

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from .vault_client import derive_keys, item_aad, open_, seal, vault_key_aad

NODE = shutil.which("node")
HELPER = Path(__file__).parent / "js" / "interop.mjs"
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")

SALT = base64.b64encode(bytes(range(16))).decode()
ITER = 2000


def node(*args) -> dict:
    out = subprocess.run([NODE, str(HELPER), *map(str, args)], capture_output=True, text=True, check=True, timeout=60)
    return json.loads(out.stdout)


@pytest.mark.parametrize("password", ["hunter2", "correct horse battery staple", "पासवर्ड🔐", "café"])
def test_same_auth_key(password):
    assert node("derive", password, SALT, ITER)["authHash"] == derive_keys(password, SALT, ITER)[1]


def test_js_encrypts_python_decrypts():
    item = {"name": "Gmail", "password": "p@ss", "notes": "नमस्ते"}
    res = node("encrypt", "master pw", SALT, ITER, "a@b.com", "item-1", json.dumps(item))
    enc_key, _ = derive_keys("master pw", SALT, ITER)
    vault_key = open_(enc_key, res["protectedKey"], vault_key_aad("a@b.com"))
    assert json.loads(open_(vault_key, res["blob"], item_aad("item-1"))) == item


def test_python_encrypts_js_decrypts():
    enc_key, _ = derive_keys("master pw", SALT, ITER)
    vault_key = os.urandom(32)
    protected = seal(enc_key, vault_key, vault_key_aad("a@b.com"))
    blob = seal(vault_key, json.dumps({"password": "from python"}).encode(), item_aad("item-2"))
    assert node("decrypt", "master pw", SALT, ITER, "a@b.com", protected, "item-2", blob) == {"password": "from python"}
