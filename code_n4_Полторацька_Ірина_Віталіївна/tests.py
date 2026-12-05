import hashlib
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = "0123456789ABCDEF"        # ключ шифрування
MAC_KEY = "133457799BBCDFF1"    # ключ MAC (інший)
IV = "1234567890ABCDEF"
TEXT = b"Now is the time for all "


def run(*args):
    return subprocess.run(["sh", os.path.join(HERE, "run.sh"), *args],
                          capture_output=True, text=True)


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def test_vectors():
    import des
    print("=== Тестові вектори ===")
    block = des.encrypt_block(bytes.fromhex(MAC_KEY), bytes.fromhex("0123456789ABCDEF"))
    print("Блок DES:           ", block.hex().upper())
    block = des.encrypt_block(bytes.fromhex(KEY), b"Now is t")
    print("Блок DES (FIPS 81): ", block.hex().upper())
    c = des.cbc_encrypt(TEXT, bytes.fromhex(KEY), bytes.fromhex(IV))
    print("CBC:                ", c.hex().upper())
    print("MAC:                ", des.cbc_mac(TEXT, bytes.fromhex(KEY)).hex().upper())
    print("MAC порожнього:     ", des.cbc_mac(b"", bytes.fromhex(KEY)).hex().upper())

    print("\n=== Ланцюжок CBC по блоках ===")
    data = des.pad(TEXT)
    prev = bytes.fromhex(IV)
    for i in range(0, len(data), 8):
        p = data[i:i + 8]
        x = des.xor_bytes(p, prev)
        prev = des.encrypt_block(bytes.fromhex(KEY), x)
        n = i // 8 + 1
        print(f"P{n} = {p.hex().upper()}  P{n} xor C{n - 1} = {x.hex().upper()}  C{n} = {prev.hex().upper()}")


def test_files(folder):
    print("\n=== Цикл шифрування і розшифрування ===")
    files = [
        ("порожній", b""),
        ("1 байт", b"a"),
        ("8 байтів", b"12345678"),
        ("8k+1 (17 байтів)", b"x" * 17),
        ("зображення PNG", read_file(os.path.join(HERE, "data", "image.png"))),
        ("текст кирилицею", "Безпека інформаційних систем. Лабораторна 4.\n".encode("utf-8")),
    ]
    for name, data in files:
        src = os.path.join(folder, "src.bin")
        enc = os.path.join(folder, "enc.bin")
        dec = os.path.join(folder, "dec.bin")
        write_file(src, data)
        assert run("enc", KEY, src, enc).returncode == 0
        assert run("dec", KEY, enc, dec).returncode == 0
        before = sha256(data)
        after = sha256(read_file(dec))
        result = "збігається" if before == after else "НЕ збігається"
        print(f"{name}: {len(data)} -> {len(read_file(enc))} байтів, SHA-256 {result}")
        print(f"  вихідний:     {before}")
        print(f"  розшифрований: {after}")


def show(title, result):
    print(f"{title}: {result.stdout.strip()} (код {result.returncode})")


def test_encrypt_then_mac(folder):
    print("\n=== Encrypt-then-MAC ===")
    src = os.path.join(folder, "message.txt")
    enc = os.path.join(folder, "message.enc")
    dec = os.path.join(folder, "message.dec")
    bad = os.path.join(folder, "message.bad")
    write_file(src, "Переказати 100 грн на рахунок Олени.\n".encode("utf-8"))

    # відправник: спочатку шифрування, потім MAC шифротексту
    assert run("enc", KEY, src, enc).returncode == 0
    tag = run("mac", MAC_KEY, enc).stdout.strip()
    print("MAC шифротексту:", tag)

    # одержувач: спочатку перевірка MAC, потім розшифрування
    result = run("verify", MAC_KEY, enc, tag)
    show("verify, правильний файл", result)
    if result.returncode == 0:
        assert run("dec", KEY, enc, dec).returncode == 0
        print("розшифрований текст:", read_file(dec).decode("utf-8").strip())

    data = bytearray(read_file(enc))
    data[10] ^= 1
    write_file(bad, bytes(data))
    result = run("verify", MAC_KEY, bad, tag)
    show("verify, змінено один байт", result)
    if result.returncode != 0:
        print("файл не розшифровується")

    show("verify, чужий ключ", run("verify", KEY, enc, tag))


if __name__ == "__main__":
    test_vectors()
    with tempfile.TemporaryDirectory() as folder:
        test_files(folder)
        test_encrypt_then_mac(folder)
