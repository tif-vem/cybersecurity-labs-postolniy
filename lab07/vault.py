# ЛР №7 — Комплексний захист: цифровий підпис (ЛР4) + симетричне шифрування (ЛР5).
# Етап 1: файл підписується приватним ключем Ed25519 (автентичність і цілісність).
# Етап 2: підписані дані шифруються AES-256-GCM з ключем, виведеним із
#         персональних даних та секретної фрази (як у ЛР5).
# Відновлення можливе лише тоді, коли пройдено ОБИДВА етапи: без правильної
# фрази дані взагалі не розшифруються; якщо дані підмінено чи ключ підпису
# не той — розшифрування може вдатися, але перевірка підпису відхилить файл.

import base64, json, os, struct
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PRIVATE_FILE = Path("vault_private.pem")
PUBLIC_FILE = Path("vault_public.pem")
MAGIC = b"VLT1"


def derive_aes_key(name, email, secret, salt):
    material = f"{name}|{email.lower()}|{secret}".encode("utf-8")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return kdf.derive(material)


def generate_keys():
    print("\n--- Етап 1: ключі цифрового підпису (Ed25519) ---")
    passphrase = getpass("Пароль для приватного ключа (не менше 12 символів): ")
    if len(passphrase) < 12:
        print("Закороткий пароль.")
        return
    private_key = Ed25519PrivateKey.generate()
    PRIVATE_FILE.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    ))
    PUBLIC_FILE.write_bytes(private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    print("Створено vault_private.pem (таємний) і vault_public.pem (можна передавати).")


def load_private_key():
    passphrase = getpass("Пароль приватного ключа: ")
    try:
        return serialization.load_pem_private_key(PRIVATE_FILE.read_bytes(), passphrase.encode("utf-8"))
    except (ValueError, TypeError):
        print("Невірний пароль або пошкоджений ключ.")
        return None


def protect_file():
    print("\n--- Захист файлу (підпис + шифрування) ---")
    path = Path(input("Шлях до файлу: ").strip().strip('"'))
    if not path.exists():
        print("Файл не знайдено.")
        return
    private_key = load_private_key()
    if private_key is None:
        return
    data = path.read_bytes()

    # Етап 1: підпис.
    signature = private_key.sign(data)
    payload = struct.pack(">I", len(signature)) + signature + data

    # Етап 2: шифрування пакета (підпис + дані) ключем із особистих даних.
    name = input("ПІБ власника: ").strip()
    email = input("Email власника: ").strip()
    secret = getpass("Секретна фраза для шифрування (не менше 12 символів): ")
    if len(secret) < 12:
        print("Закоротка фраза.")
        return
    salt, nonce = os.urandom(16), os.urandom(12)
    cipher = AESGCM(derive_aes_key(name, email, secret, salt)).encrypt(nonce, payload, None)

    out = path.with_suffix(path.suffix + ".vault")
    out.write_bytes(MAGIC + salt + nonce + cipher)
    print(f"Захищено двома рівнями: {out}")


def restore_file():
    print("\n--- Відновлення файлу (розшифрування + перевірка підпису) ---")
    path = Path(input("Шлях до .vault файлу: ").strip().strip('"'))
    raw = path.read_bytes()
    if raw[:4] != MAGIC:
        print("Це не файл vault.")
        return
    salt, nonce, cipher = raw[4:20], raw[20:32], raw[32:]

    name = input("ПІБ власника: ").strip()
    email = input("Email власника: ").strip()
    secret = getpass("Секретна фраза для розшифрування: ")
    try:
        payload = AESGCM(derive_aes_key(name, email, secret, salt)).decrypt(nonce, cipher, None)
    except InvalidTag:
        print("ЕТАП 2 НЕ ПРОЙДЕНО: неправильна фраза або дані пошкоджено. Доступу немає.")
        return
    print("Етап 2 пройдено: дані розшифровано.")

    sig_len = struct.unpack(">I", payload[:4])[0]
    signature, data = payload[4:4 + sig_len], payload[4 + sig_len:]
    try:
        public_key = serialization.load_pem_public_key(PUBLIC_FILE.read_bytes())
        public_key.verify(signature, data)
    except (InvalidSignature, ValueError):
        print("ЕТАП 1 НЕ ПРОЙДЕНО: підпис недійсний. Файл відхилено, хоча фразу розпізнано.")
        return
    print("Етап 1 пройдено: підпис дійсний.")

    out = path.with_name("restored_" + path.stem.removesuffix(path.suffixes[-2][1:] if False else "") + path.suffixes[-2])
    out = path.parent / ("restored_" + Path(path.stem).name)
    out.write_bytes(data)
    print(f"Доступ надано, файл відновлено: {out}")


def main():
    actions = {"1": generate_keys, "2": protect_file, "3": restore_file}
    while True:
        print("\n1 — створити ключі\n2 — захистити файл\n3 — відновити файл\n0 — вихід")
        choice = input("Ваш вибір: ").strip()
        if choice == "0":
            break
        actions.get(choice, lambda: print("Невірний пункт."))()


if __name__ == "__main__":
    main()
