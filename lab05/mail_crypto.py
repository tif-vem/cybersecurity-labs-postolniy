# Лабораторна робота №5 — Захищена електронна пошта (AES-256-GCM)
import base64, json, os
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_key(name, email, secret, salt):
    """Ключ із персональних даних власника та спільної секретної фрази."""
    material = f"{name}|{email.lower()}|{secret}".encode("utf-8")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return kdf.derive(material)


def encrypt(data, name, email, secret):
    salt, nonce = os.urandom(16), os.urandom(12)
    cipher = AESGCM(derive_key(name, email, secret, salt)).encrypt(nonce, data, None)
    return base64.b64encode(salt + nonce + cipher).decode("ascii")


def decrypt(token, name, email, secret):
    raw = base64.b64decode(token, validate=True)
    salt, nonce, cipher = raw[:16], raw[16:28], raw[28:]
    return AESGCM(derive_key(name, email, secret, salt)).decrypt(nonce, cipher, None)


def ask_identity():
    name = input("ПІБ отримувача: ").strip()
    email = input("Email отримувача: ").strip()
    secret = getpass("Спільна секретна фраза (не менше 12 символів): ")
    if not name or "@" not in email or len(secret) < 12:
        raise ValueError("Перевірте ПІБ, email і довжину фрази.")
    return name, email, secret


def main():
    while True:
        print("\n1 — зашифрувати повідомлення\n2 — розшифрувати повідомлення")
        print("3 — зашифрувати файл\n4 — розшифрувати файл\n0 — вихід")
        choice = input("Ваш вибір: ").strip()
        if choice == "0":
            break
        try:
            if choice == "1":
                text = input("Повідомлення: ")
                token = encrypt(text.encode("utf-8"), *ask_identity())
                Path("message.enc").write_text(token, encoding="ascii")
                print("\nЗашифровано (збережено в message.enc):\n" + token)
            elif choice == "2":
                token = input("Вставте шифротекст (Enter — читати message.enc): ").strip()
                token = token or Path("message.enc").read_text(encoding="ascii").strip()
                print("Повідомлення:", decrypt(token, *ask_identity()).decode("utf-8"))
            elif choice == "3":
                path = Path(input("Файл: ").strip().strip('"'))
                data = path.read_bytes()
                out = Path(str(path) + ".enc")
                out.write_text(encrypt(data, *ask_identity()), encoding="ascii")
                print("Збережено:", out)
            elif choice == "4":
                path = Path(input("Файл .enc: ").strip().strip('"'))
                token = path.read_text(encoding="ascii").strip()
                data = decrypt(token, *ask_identity())
                out = path.with_name("decrypted_" + path.name.removesuffix(".enc"))
                out.write_bytes(data)
                print("Збережено:", out)
            else:
                print("Невірний пункт меню.")
        except InvalidTag:
            print("ПОМИЛКА: неправильні дані або фраза, чи повідомлення змінено.")
        except (OSError, ValueError) as exc:
            print("ПОМИЛКА:", exc)


if __name__ == "__main__":
    main()
