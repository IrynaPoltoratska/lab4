import os
import subprocess
import sys
import tempfile

import des

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_HEX = "0123456789ABCDEF"
KEY = bytes.fromhex(KEY_HEX)
TEXT = b"Now is the time for all "


def run(*args):
    if not hasattr(des, "main"):
        raise NotImplementedError
    result = subprocess.run(["sh", os.path.join(HERE, "run.sh"), *args],
                            capture_output=True, text=True)
    if "NotImplementedError" in result.stderr:
        raise NotImplementedError
    return result


def stage1():
    k = bytes.fromhex("133457799BBCDFF1")
    p = bytes.fromhex("0123456789ABCDEF")
    c = des.encrypt_block(k, p)
    assert c.hex().upper() == "85E813540F0AB405"
    assert des.decrypt_block(k, c) == p
    assert des.encrypt_block(KEY, b"Now is t").hex().upper() == "3FA40E8A984D4815"


def stage2():
    iv = bytes.fromhex("1234567890ABCDEF")
    c = des.cbc_encrypt(TEXT, KEY, iv)
    assert c[:24].hex().upper() == "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
    assert len(c) == 32
    for data in [b"", b"a", b"12345678", b"x" * 17, os.urandom(5000), "Привіт".encode()]:
        assert des.cbc_decrypt(des.cbc_encrypt(data, KEY, iv), KEY, iv) == data


def stage3():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "m.bin")
        for data, tag in [(TEXT, "11B27D834A55577B"), (b"", "086F9A1D74C94D4E")]:
            with open(path, "wb") as f:
                f.write(data)
            assert run("mac", KEY_HEX, path).stdout.strip().upper() == tag
            ok = run("verify", KEY_HEX, path, tag)
            assert ok.returncode == 0 and ok.stdout.strip() == "OK"
        bad = run("verify", KEY_HEX, path, "0" * 16)
        assert bad.returncode == 1 and bad.stdout.strip() == "FAIL"


for number, test in enumerate([stage1, stage2, stage3], 1):
    try:
        test()
        print(f"Етап {number}: OK")
    except (NotImplementedError, AttributeError):
        print(f"Етап {number}: ще не реалізовано")
    except AssertionError:
        print(f"Етап {number}: ПОМИЛКА, результат не збігається")
