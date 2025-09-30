import subprocess
import os

def generate_prime(bits):
    # Записываем размер в input.txt
    with open("./input-output/input.txt", "w") as f:
        f.write(str(bits))
    
    # Запускаем C-программу (предполагаем, что она скомпилирована как gen_prime)
    subprocess.run(["./LongIntGenerate/generator"])  # Для Windows: ["gen_prime.exe"]
    
    # Читаем prime из output.txt
    with open("./input-output/output.txt", "r") as f:
        prime = int(f.read().strip())
    return prime

def generate_rsa_keys(bits=65536):
    prime_bits = bits // 2  # p и q по ~32768 бит каждый
    p = generate_prime(prime_bits)
    q = generate_prime(prime_bits)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537  # Стандартный публичный экспонент
    d = pow(e, -1, phi)  # Модулярная инверсия
    return (n, e), (n, d)  # Публичный и приватный ключи

def rsa_encrypt(plaintext, public_key):
    n, e = public_key
    ciphertext = pow(plaintext, e, n)
    return ciphertext

def rsa_decrypt(ciphertext, private_key):
    n, d = private_key
    plaintext = pow(ciphertext, d, n)
    return plaintext

# Пример использования (для теста используйте маленький bits, напр. 32)
if __name__ == "__main__":
    public_key, private_key = generate_rsa_keys(32)  # Замените на 65536 для реальной задачи
    message = 12345
    encrypted = rsa_encrypt(message, public_key)
    decrypted = rsa_decrypt(encrypted, private_key)
    print(f"Original: {message}, Encrypted: {encrypted}, Decrypted: {decrypted}")