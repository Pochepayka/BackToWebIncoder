class Kuznyechik:
    """
    Реализация блочного шифра 'Кузнечик' согласно ГОСТ Р 34.12-2015
    Длина блока: 128 бит, длина ключа: 256 бит
    """
    
    # S-блок (нелинейное преобразование)
    PI = [
        252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
        233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
        249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79, 5,
        132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31, 235,
        52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204, 181,
        112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161,
        150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117,
        25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87, 223, 245,
        36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3, 224, 15,
        236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 167, 151,
        96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 173, 69, 70,
        146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59, 7, 88, 179, 64,
        134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137, 225, 27, 131, 73,
        76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 32, 113, 103, 164,
        45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 89, 166, 116, 210,
        230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182
    ]
    
    # Обратный S-блок
    PI_INV = [0] * 256
    for i, value in enumerate(PI):
        PI_INV[value] = i
    
    # Константы для поля GF(2^8)
    P = 0x1C3  # x^8 + x^7 + x^6 + x + 1
    
    def __init__(self, key):
        """
        Инициализация шифра с ключом
        key: 256-битный ключ в виде байтов (32 байта)
        """
        if len(key) != 32:
            raise ValueError("Ключ должен быть длиной 32 байта (256 бит)")
        
        self.key = key
        self.round_keys = self._key_expansion()
    
    def _gf_mul(self, a, b):
        """Умножение в поле GF(2^8)"""
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            hi_bit_set = a & 0x80
            a = (a << 1) & 0xFF
            if hi_bit_set:
                a ^= self.P
            b >>= 1
        return result
    
    def _l_transform(self, data):
        """Линейное преобразование L"""
        if len(data) != 16:
            raise ValueError("Данные для L-преобразования должны быть длиной 16 байт")
        
        # Константы для линейного преобразования
        constants = [148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1]
        
        result = 0
        for i in range(16):
            result ^= self._gf_mul(constants[i], data[15 - i])
        
        return result & 0xFF
    
    def _s_transform(self, data, inverse=False):
        """Нелейное преобразование S"""
        s_box = self.PI_INV if inverse else self.PI
        result = bytearray(len(data))
        for i in range(len(data)):
            result[i] = s_box[data[i]]
        return result
    
    def _r_transform(self, data, inverse=False):
        """Преобразование R"""
        if len(data) != 16:
            raise ValueError("Данные для R-преобразования должны быть длиной 16 байт")
        
        if inverse:
            # Обратное R-преобразование
            result = bytearray(16)
            result[0:15] = data[1:16]
            l_result = self._l_transform(result)
            result[15] = l_result ^ data[0]
            return result
        else:
            # Прямое R-преобразование
            l_result = self._l_transform(data)
            result = bytearray(16)
            result[0] = l_result
            result[1:16] = data[0:15]
            return result
    
    def _l_full_transform(self, data, inverse=False):
        """Полное линейное преобразование L = R^16"""
        result = bytearray(data)
        if inverse:
            for _ in range(16):
                result = self._r_transform(result, inverse=True)
        else:
            for _ in range(16):
                result = self._r_transform(result)
        return result
    
    def _xor_bytes(self, a, b):
        """Побитовое XOR двух байтовых массивов"""
        return bytes(a_i ^ b_i for a_i, b_i in zip(a, b))
    
    def _key_expansion(self):
        """Развертывание ключа"""
        # Начальные ключи
        k1 = self.key[:16]  # Первые 128 бит
        k2 = self.key[16:]  # Вторые 128 бит
        
        round_keys = [k1, k2]
        
        # Генерация итерационных констант
        c = []
        for i in range(1, 33):
            # Vec128(i)
            data = bytearray(16)
            data[0] = i
            c_i = self._l_full_transform(data)
            c.append(c_i)
        
        # Генерация остальных ключей
        for i in range(1, 5):
            # F[C_{8(i-1)+1}] ... F[C_{8(i-1)+8}](K_{2i-1}, K_{2i})
            k_prev = round_keys[2*i - 2]
            k_curr = round_keys[2*i - 1]
            
            for j in range(8):
                idx = 8*(i-1) + j
                # Преобразование F
                k_prev, k_curr = self._f_transform(c[idx], k_prev, k_curr)
            
            round_keys.extend([k_prev, k_curr])
        
        return round_keys[:10]  # 10 раундовых ключей
    
    def _f_transform(self, c, k1, k2):
        """Преобразование F"""
        # F[k](a1, a2) = (LSX[k](a1) ⊕ a2, a1)
        temp = self._lsx_transform(c, k1)
        new_k1 = self._xor_bytes(temp, k2)
        new_k2 = k1
        return new_k1, new_k2
    
    def _x_transform(self, k, data):
        """Преобразование X (XOR с ключом)"""
        return self._xor_bytes(k, data)
    
    def _sx_transform(self, k, data):
        """Преобразование S ∘ X"""
        x_result = self._x_transform(k, data)
        return self._s_transform(x_result)
    
    def _lsx_transform(self, k, data):
        """Преобразование L ∘ S ∘ X"""
        sx_result = self._sx_transform(k, data)
        return self._l_full_transform(sx_result)
    
    def encrypt(self, plaintext):
        """
        Шифрование одного блока (16 байт)
        plaintext: открытый текст (16 байт)
        returns: шифртекст (16 байт)
        """
        if len(plaintext) != 16:
            raise ValueError("Размер блока должен быть 16 байт")
        
        state = bytearray(plaintext)
        
        # 9 раундов LSX преобразований
        for i in range(9):
            state = self._lsx_transform(self.round_keys[i], state)
        
        # Последний раунд: X[K10]
        state = self._x_transform(self.round_keys[9], state)
        
        return bytes(state)
    
    def decrypt(self, ciphertext):
        """
        Дешифрование одного блока (16 байт)
        ciphertext: шифртекст (16 байт)
        returns: открытый текст (16 байт)
        """
        if len(ciphertext) != 16:
            raise ValueError("Размер блока должен быть 16 байт")
        
        state = bytearray(ciphertext)
        
        # Первое преобразование: X[K10]
        state = self._x_transform(self.round_keys[9], state)
        
        # 9 раундов обратных преобразований
        for i in range(8, -1, -1):
            # S^{-1} ∘ L^{-1} ∘ X[K_i]
            state = self._x_transform(self.round_keys[i], state)
            state = self._l_full_transform(state, inverse=True)
            state = self._s_transform(state, inverse=True)
        
        return bytes(state)


# Пример использования
def test_kuznyechik():
    """Тестирование реализации на контрольных примерах из ГОСТ"""
    
    # Контрольный пример из ГОСТ (А.1.4, А.1.5)
    key = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
    plaintext = bytes.fromhex("1122334455667700ffeeddccbbaa9988")
    expected_ciphertext = bytes.fromhex("7f679d90bebc24305a468d42b9d4edcd")
    
    kuz = Kuznyechik(key)
    
    # Шифрование
    ciphertext = kuz.encrypt(plaintext)
    print(f"Открытый текст:  {plaintext.hex()}")
    print(f"Шифртекст:       {ciphertext.hex()}")
    print(f"Ожидаемый:       {expected_ciphertext.hex()}")
    print(f"Шифрование:      {'ПРОЙДЕНО' if ciphertext == expected_ciphertext else 'НЕ ПРОЙДЕНО'}")
    
    # Дешифрование
    decrypted = kuz.decrypt(ciphertext)
    print(f"Дешифрованный:   {decrypted.hex()}")
    print(f"Дешифрование:    {'ПРОЙДЕНО' if decrypted == plaintext else 'НЕ ПРОЙДЕНО'}")


def encrypt_data(kuz, data):
    """Шифрование данных произвольной длины (режим простой замены)"""
    if len(data) % 16 != 0:
        # Дополнение до кратного 16 байт
        padding = 16 - (len(data) % 16)
        data += bytes([padding] * padding)
    
    result = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        encrypted_block = kuz.encrypt(block)
        result.extend(encrypted_block)
    
    return bytes(result)


def decrypt_data(kuz, data):
    """Дешифрование данных"""
    if len(data) % 16 != 0:
        raise ValueError("Данные должны быть кратны 16 байтам")
    
    result = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        decrypted_block = kuz.decrypt(block)
        result.extend(decrypted_block)
    
    # Удаление дополнения
    padding = result[-1]
    if padding <= 16:
        result = result[:-padding]
    
    return bytes(result)


if __name__ == "__main__":
    print("Тестирование алгоритма 'Кузнечик':")
    print("=" * 50)
    test_kuznyechik()
    
    print("\n" + "=" * 50)
    print("Пример шифрования произвольных данных:")
    
    # Пример с произвольными данными
    key = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    kuz = Kuznyechik(key)
    
    message = b"Hello, Kuznyechik! This is a test message."
    print(f"Исходное сообщение: {message.decode()}")
    
    encrypted = encrypt_data(kuz, message)
    print(f"Зашифрованные данные: {encrypted.hex()}")
    
    decrypted = decrypt_data(kuz, encrypted)
    print(f"Расшифрованное сообщение: {decrypted.decode()}")