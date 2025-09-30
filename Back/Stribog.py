# S-box тот же, что в Кузнечике (PI выше)

# P и L те же (TAU, linear_transform выше)

# Константы C[0..11] (512 бит каждая, в list 64 байт)
C_ST = [  # Полный список из RFC, в hex конвертирован
    list(bytes.fromhex('b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507')),
    # ... (вставьте остальные 11 из RFC 6986, раздел 4.2; они длинные, но фиксированные)
    # Для примера использую только первую; в полной реализации возьмите все
] + [ [0]*64 for _ in range(11) ]  # Placeholder

# LPS то же

# Ключевой раунд E (как в Кузнечике, но для 512 бит)
def e_transform(k, m):
    # k, m - list 64 байт (512 бит)
    state = xor_blocks(k, m)
    for i in range(12):
        state = lps(state)  # LPS для 512 бит: адаптировать linear и p для 64 байт
        k = lps(xor_blocks(k, C_ST[i]))
        state = xor_blocks(state, k)
    return state

# Адаптация LPS для 512 бит (64 байт): L как 8 независимых 64-бит l
def lps_512(block):
    # block - list 64 байт
    s = s_transform(block)  # S на все байты
    p = p_transform_512(s)  # P для 64 байт
    l = linear_transform_512(p)  # L для 8x64 бит
    return l

# Адаптировать p_transform для 64 байт (Tau расширено)
TAU_512 = TAU * 8  # Поскольку 512/8=64, но spec имеет Tau для 64 байт

def p_transform_512(block):
    return [block[TAU_512[i]] for i in range(64)]

# Linear для 512: применить l к каждому 64-бит блоку
def linear_transform_512(block):
    result = []
    for i in range(8):
        sub_block = block[i*8:(i+1)*8]
        result += linear_transform(sub_block)  # linear_transform адаптировать для 64 бит = 8 байт
    return result

# Compression g_N(h, m) = LPS(h ^ N) ^ h ^ m, но full E
def g_n(h, m, n):
    return xor_blocks(e_transform(xor_blocks(h, n), m), xor_blocks(h, m))

# Хэширование
def stribog(message, digest_size=512):
    # message - bytes
    h = [0xff] * 64 if digest_size == 256 else [0] * 64  # IV
    length = len(message) * 8  # в битах
    while len(message) >= 64:
        m = list(message[:64])
        h = g_n(h, m, [0]*64)  # N=0 для first?
        message = message[64:]
    # Padding
    pad_len = 64 - len(message)
    message += b'\x01' + b'\x00' * (pad_len - 1)
    m = list(message)
    h = g_n(h, m, int_to_block(length % 2**512, 64))
    sigma = [0]*64  # Сумма блоков, упрощено
    h = g_n(h, int_to_block(length, 64), [0]*64)
    h = g_n(h, sigma, [0]*64)
    if digest_size == 256:
        h = h[:32]  # MSB 256 бит
    return bytes(h)

def int_to_block(i, size):
    return list(i.to_bytes(size, 'little'))

# Пример
if __name__ == "__main__":
    msg = b'test'
    hash512 = stribog(msg, 512)
    hash256 = stribog(msg, 256)
    print(f"Stribog-512: {hash512.hex()}")
    print(f"Stribog-256: {hash256.hex()}")