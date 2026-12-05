# ===== Етап 1: ядро DES =====

# початкова перестановка блоку
IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]

# кінцева перестановка (обернена до IP)
FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
      38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
      36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

# розширення правої половини з 32 до 48 бітів
E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]

# перестановка після S-блоків
P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]

# вибір 56 бітів ключа (біти парності відкидаються)
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]

# вибір 48 бітів раундового ключа
PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# кожен S-блок: 4 рядки по 16 значень, записані підряд (hex)
S_BOXES = [
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
    "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
    "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
    "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
    "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b",
]


def permute(value, width, table):
    # беремо біти value у порядку, заданому таблицею (біт 1 - старший)
    result = 0
    for pos in table:
        result = (result << 1) | ((value >> (width - pos)) & 1)
    return result


def rotate_left(x, s):
    # циклічний зсув 28-бітної половини ключа
    return ((x << s) | (x >> (28 - s))) & 0xFFFFFFF


def key_schedule(key):
    k = permute(int.from_bytes(key, "big"), 64, PC1)
    c = k >> 28
    d = k & 0xFFFFFFF
    keys = []
    for s in SHIFTS:
        c = rotate_left(c, s)
        d = rotate_left(d, s)
        keys.append(permute((c << 28) | d, 56, PC2))
    return keys


def feistel(r, k):
    x = permute(r, 32, E) ^ k
    out = 0
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six >> 4) & 2) | (six & 1)      # крайні біти
        col = (six >> 1) & 0xF                  # чотири середні
        value = int(S_BOXES[i][row * 16 + col], 16)
        out = (out << 4) | value
    return permute(out, 32, P)


def process_block(block, keys):
    x = permute(int.from_bytes(block, "big"), 64, IP)
    left = x >> 32
    right = x & 0xFFFFFFFF
    for k in keys:
        left, right = right, left ^ feistel(right, k)
    # після 16 раундів половини міняються місцями
    return permute((right << 32) | left, 64, FP).to_bytes(8, "big")


def encrypt_block(key, block):
    return process_block(block, key_schedule(key))


def decrypt_block(key, block):
    # розшифрування - ті самі раунди з ключами у зворотному порядку
    return process_block(block, key_schedule(key)[::-1])


# ===== Етап 2: доповнення і CBC =====

def pad(data):
    # PKCS#7: додаємо n байтів зі значенням n (від 1 до 8)
    n = 8 - len(data) % 8
    return data + bytes([n]) * n


def unpad(data):
    if len(data) == 0 or len(data) % 8 != 0:
        raise ValueError("Неправильна довжина даних")
    n = data[-1]
    if n < 1 or n > 8 or data[-n:] != bytes([n]) * n:
        raise ValueError("Неправильне доповнення")
    return data[:-n]


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(data, key, iv):
    keys = key_schedule(key)
    data = pad(data)
    prev = iv
    result = bytearray()
    for i in range(0, len(data), 8):
        prev = process_block(xor_bytes(data[i:i + 8], prev), keys)
        result += prev
    return bytes(result)


def cbc_decrypt(data, key, iv):
    if len(data) == 0 or len(data) % 8 != 0:
        raise ValueError("Неправильна довжина шифротексту")
    keys = key_schedule(key)[::-1]
    prev = iv
    result = bytearray()
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        result += xor_bytes(process_block(block, keys), prev)
        prev = block
    return unpad(bytes(result))
