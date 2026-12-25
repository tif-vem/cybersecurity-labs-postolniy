#!/usr/bin/env python3
# Лабораторна робота №4 — Особистий цифровий підпис
# Навчальна демонстрація Ed25519. Усі операції виконуються локально.

import base64
import hashlib
import json
import os
from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PRIVATE_FILE = Path("private_key.pem")
PUBLIC_FILE = Path("public_key.pem")
INFO_FILE = Path("key_info.json")
SAMPLE_FILE = Path("document.txt")


def read_file(path):
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        print(f"Помилка читання файлу: {exc}")
        return None


def derive_private_key(full_name, birth_date, secret, salt):
    # Навчальне виконання вимоги про використання персональних даних.
    # Стійкість залежить від секретної фрази; ФІО та дата народження не є секретами.
    material = f"{full_name}|{birth_date}|{secret}".encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    seed = kdf.derive(material)
    return Ed25519PrivateKey.from_private_bytes(seed)


def generate_keys():
    print("\n--- Створення пари ключів Ed25519 ---")
    full_name = input("Введіть ПІБ: ").strip()
    if not full_name:
        print("ПІБ не може бути порожнім.")
        return

    birth_date = input("Дата народження (ДД.ММ.РРРР; можна пропустити): ").strip()
    secret = getpass("Створіть секретну фразу (не менше 12 символів): ")
    if len(secret) < 12:
        print("Секретна фраза закоротка. Використайте щонайменше 12 символів.")
        return

    salt = os.urandom(16)
    private_key = derive_private_key(full_name, birth_date, secret, salt)
    public_key = private_key.public_key()

    encrypted_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(secret.encode("utf-8")),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_FILE.write_bytes(encrypted_private)
    PUBLIC_FILE.write_bytes(public_pem)
    INFO_FILE.write_text(json.dumps({
        "algorithm": "Ed25519",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": 600000,
        "salt_base64": base64.b64encode(salt).decode("ascii"),
        "owner_label": full_name,
        "note": "Навчальна похідна від ПІБ, дати народження та секретної фрази."
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\nКлючі успішно створено:")
    print(f"  Приватний ключ: {PRIVATE_FILE}")
    print(f"  Публічний ключ: {PUBLIC_FILE}")
    print(f"  Метадані ключа: {INFO_FILE}")
    print("Приватний ключ зашифровано секретною фразою.")
    print("Не передавайте private_key.pem та секретну фразу іншим особам.")


def load_private_key():
    if not PRIVATE_FILE.exists():
        print("Приватний ключ не знайдено. Спочатку створіть пару ключів.")
        return None
    password = getpass("Введіть секретну фразу для приватного ключа: ")
    try:
        return serialization.load_pem_private_key(
            PRIVATE_FILE.read_bytes(), password=password.encode("utf-8")
        )
    except (ValueError, TypeError):
        print("Не вдалося відкрити ключ: неправильна фраза або пошкоджений файл.")
        return None


def sign_document():
    print("\n--- Підписання документа ---")
    path = input("Шлях до документа (наприклад, document.txt): ").strip().strip('"')
    data = read_file(path)
    if data is None:
        return

    private_key = load_private_key()
    if private_key is None:
        return

    digest = hashlib.sha256(data).hexdigest()
    signature = private_key.sign(data)
    signature_path = Path(path + ".sig")
    signature_path.write_bytes(signature)

    print(f"SHA-256 документа: {digest}")
    print(f"Підпис збережено: {signature_path}")
    print("Документ успішно підписано.")


def verify_signature():
    print("\n--- Перевірка цифрового підпису ---")
    path = input("Шлях до документа: ").strip().strip('"')
    data = read_file(path)
    if data is None:
        return

    signature_path = Path(input("Шлях до файлу підпису [документ.sig]: ").strip().strip('"')
                          or (path + ".sig"))
    if not signature_path.exists():
        print(f"Файл підпису не знайдено: {signature_path}")
        return
    if not PUBLIC_FILE.exists():
        print("Публічний ключ не знайдено. Спочатку створіть пару ключів.")
        return

    try:
        public_key = serialization.load_pem_public_key(PUBLIC_FILE.read_bytes())
        signature = signature_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        public_key.verify(signature, data)
        print(f"SHA-256 документа: {digest}")
        print("РЕЗУЛЬТАТ: ПІДПИС ДІЙСНИЙ. Цілісність та автентичність підтверджено.")
    except Exception:
        print("РЕЗУЛЬТАТ: ПІДПИС НЕДІЙСНИЙ! Документ змінено, підпис пошкоджено")
        print("або використано невідповідний публічний ключ.")


def create_sample():
    if not SAMPLE_FILE.exists():
        SAMPLE_FILE.write_text(
            "Навчальний документ для лабораторної роботи №4.\n"
            "Автор: Постольний Ярослав Юрійович.\n"
            "Мета: демонстрація цифрового підпису та перевірки цілісності.\n",
            encoding="utf-8",
        )
    print(f"Тестовий документ доступний: {SAMPLE_FILE.resolve()}")


def show_menu():
    print("\n" + "=" * 62)
    print("ЛАБОРАТОРНА РОБОТА №4 — ОСОБИСТИЙ ЦИФРОВИЙ ПІДПИС")
    print("Ed25519 + SHA-256 | Локальна робота без надсилання даних")
    print("=" * 62)
    print("1 — створити пару ключів")
    print("2 — підписати документ")
    print("3 — перевірити цифровий підпис")
    print("4 — створити тестовий документ")
    print("0 — вихід")


def main():
    while True:
        show_menu()
        choice = input("Ваш вибір: ").strip()
        if choice == "1":
            generate_keys()
        elif choice == "2":
            sign_document()
        elif choice == "3":
            verify_signature()
        elif choice == "4":
            create_sample()
        elif choice == "0":
            print("Роботу завершено.")
            break
        else:
            print("Невірний пункт меню. Спробуйте ще раз.")


if __name__ == "__main__":
    main()
