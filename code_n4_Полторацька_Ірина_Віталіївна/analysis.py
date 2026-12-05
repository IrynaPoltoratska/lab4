import os
import random

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import des

HERE = os.path.dirname(os.path.abspath(__file__))
TRIALS = 200


def random_key():
    # випадковий ключ з непарною парністю кожного байта
    key = bytearray()
    for _ in range(8):
        b = random.randrange(128) << 1
        if bin(b).count("1") % 2 == 0:
            b |= 1
        key.append(b)
    return bytes(key)


def flip_bit(data, i):
    result = bytearray(data)
    result[i // 8] ^= 0x80 >> (i % 8)
    return bytes(result)


def count_diff(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def avalanche():
    text_diff = []
    key_diff = []
    for _ in range(TRIALS):
        key = random_key()
        block = bytes(random.randrange(256) for _ in range(8))
        base = des.encrypt_block(key, block)
        for i in range(64):
            changed = des.encrypt_block(key, flip_bit(block, i))
            text_diff.append(count_diff(base, changed))
            if i % 8 != 7:      # біти парності не впливають на результат
                changed = des.encrypt_block(flip_bit(key, i), block)
                key_diff.append(count_diff(base, changed))

    print("=== Лавинний ефект ===")
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=False)
    parts = [("Зміна біта відкритого тексту", text_diff),
             ("Зміна біта ключа", key_diff)]
    for ax, (title, values) in zip(axes, parts):
        mean = sum(values) / len(values)
        print(f"{title}: дослідів {len(values)}, середнє {mean:.2f}, "
              f"мін {min(values)}, макс {max(values)}")
        ax.hist(values, bins=range(min(values), max(values) + 2), edgecolor="white")
        ax.set_title(title)
        ax.set_xlabel("Змінених бітів шифротексту (з 64)")
        ax.set_ylabel("Кількість дослідів")
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "avalanche.png"), dpi=150)


def emac(data, key1, key2):
    # останній блок CBC-MAC додатково шифрується окремим ключем
    return des.encrypt_block(key2, des.cbc_mac(data, key1))


def forge(m1, t1, m2):
    block = des.xor_bytes(m2[:8], t1)
    return des.pad(m1) + block + m2[8:]


def forgery():
    secret = random_key()       # ключ невідомий нападнику
    secret2 = random_key()
    m1 = b"Pay 100 UAH to Olena."
    m2 = b"Meeting is moved to Friday."

    print("\n=== Підробка CBC-MAC ===")
    t1 = des.cbc_mac(m1, secret)
    t2 = des.cbc_mac(m2, secret)
    m3 = forge(m1, t1, m2)      # використано тільки m1, m2, t1
    t3 = des.cbc_mac(m3, secret)
    print("M1 =", m1)
    print("T1 =", t1.hex().upper())
    print("M2 =", m2)
    print("T2 =", t2.hex().upper())
    print("M3 =", m3.hex().upper())
    print("T3 =", t3.hex().upper())
    print("Підробка вдалася:", t3 == t2)

    print("\n=== Захист: EMAC ===")
    t1 = emac(m1, secret, secret2)
    t2 = emac(m2, secret, secret2)
    m3 = forge(m1, t1, m2)
    t3 = emac(m3, secret, secret2)
    print("T1 =", t1.hex().upper())
    print("T2 =", t2.hex().upper())
    print("T3 =", t3.hex().upper())
    print("Підробка вдалася:", t3 == t2)


if __name__ == "__main__":
    random.seed(4)              # щоб результати можна було повторити
    avalanche()
    forgery()
