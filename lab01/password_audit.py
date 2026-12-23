#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Лабораторна робота №1: аудит власної цифрової безпеки.
Локальний аналізатор паролів. Не надсилає та не зберігає введені дані.
Python 3.9+
"""

import getpass
import re
import secrets
import string
from datetime import datetime

COMMON_PASSWORDS = {
    "password", "password1", "123456", "123456789", "12345678",
    "qwerty", "qwerty123", "111111", "admin", "letmein",
    "welcome", "iloveyou", "abc123", "dragon", "monkey"
}

COMMON_WORDS = {
    "password", "admin", "welcome", "qwerty", "football",
    "dragon", "monkey", "love", "hello", "summer", "winter"
}


def normalize(value):
    """Повертає рядок у нижньому регістрі без пробілів і роздільників."""
    return re.sub(r"[\W_]+", "", value.lower(), flags=re.UNICODE)


def personal_fragments(full_name, birth_date):
    """Формує фрагменти персональних даних для пошуку в паролі."""
    fragments = set()
    name_parts = [p for p in re.split(r"\s+", full_name.strip()) if p]
    for part in name_parts:
        cleaned = normalize(part)
        if len(cleaned) >= 3:
            fragments.add(cleaned)
            fragments.add(cleaned[:4])
    if birth_date:
        try:
            date = datetime.strptime(birth_date, "%d.%m.%Y")
            fragments.update({
                date.strftime("%Y"),
                date.strftime("%d%m"),
                date.strftime("%d%m%Y"),
                date.strftime("%d%m%y"),
                date.strftime("%m%Y"),
            })
        except ValueError:
            pass
    return {x for x in fragments if len(x) >= 3}


def password_score(password, personal_data):
    """Оцінює пароль за евристикою від 1 до 10 та повертає пояснення."""
    score = 2
    reasons = []
    length = len(password)

    # Довжина
    if length >= 16:
        score += 3
        reasons.append("Довжина 16+ символів: сильна сторона.")
    elif length >= 12:
        score += 2
        reasons.append("Довжина 12–15 символів: добре.")
    elif length >= 8:
        score += 1
        reasons.append("Довжина 8–11 символів: бажано збільшити.")
    else:
        reasons.append("Менше 8 символів: пароль надто короткий.")

    # Додатковий бонус за довжину 20+ символів
    if length >= 20:
        score += 1
        reasons.append("Довжина 20+ символів: додаткова перевага.")

    # Різноманітність символів
    groups = {
        "малі літери": bool(re.search(r"[a-zа-яіїєґ]", password, re.I)),
        "великі літери": bool(re.search(r"[A-ZА-ЯІЇЄҐ]", password)),
        "цифри": bool(re.search(r"\d", password)),
        "спеціальні символи": bool(re.search(r"[^A-Za-zА-Яа-яІіЇїЄєҐґ0-9]", password)),
    }
    present = sum(groups.values())
    score += max(0, present - 1)
    if present == 4:
        reasons.append("Використано всі чотири типи символів.")
    else:
        missing = [k for k, v in groups.items() if not v]
        reasons.append("Відсутні типи символів: " + ", ".join(missing) + ".")

    # Поширені паролі та словникові слова
    normalized = normalize(password)
    if password.lower() in COMMON_PASSWORDS:
        score -= 4
        reasons.append("Пароль належить до списку поширених слабких паролів.")
    if any(word in normalized for word in COMMON_WORDS):
        score -= 2
        reasons.append("Виявлено поширене словникове слово.")

    # Повторення та послідовності
    if re.search(r"(.)\1{2,}", password):
        score -= 1
        reasons.append("Є символ, повторений три або більше разів поспіль.")
    if re.search(r"0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432|4321|3210", password):
        score -= 1
        reasons.append("Виявлено просту цифрову послідовність.")

    # Персональні дані
    found = [fragment for fragment in personal_data if fragment in normalized]
    if found:
        score -= min(4, 2 + len(found) - 1)
        reasons.append("У паролі знайдено фрагмент(и) особистих даних.")
    else:
        score += 1
        reasons.append("Збігів із переданими особистими даними не знайдено.")

    if not any(word in normalized for word in COMMON_WORDS) and password.lower() not in COMMON_PASSWORDS:
        score += 1
        reasons.append("Поширених словникових слів не виявлено.")

    if not re.search(r"(.)\\1{2,}", password) and not re.search(r"0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432|4321|3210", password):
        score += 1
        reasons.append("Не виявлено очевидних повторів або цифрових послідовностей.")

    score = max(1, min(10, score))
    return score, reasons


def rating_label(score):
    if score <= 3:
        return "дуже слабкий"
    if score <= 5:
        return "слабкий"
    if score <= 7:
        return "середній"
    if score <= 8:
        return "добрий"
    return "сильний"


def recommendations(score, reasons):
    tips = []
    if score <= 7:
        tips.append("Створіть довшу парольну фразу (краще 16+ символів).")
    tips.append("Не використовуйте ім’я, прізвище, дату народження чи номер студентського квитка.")
    tips.append("Уникайте поширених слів, шаблонів на кшталт 123456 та повторів.")
    tips.append("Використовуйте унікальний пароль для кожного сервісу.")
    tips.append("Зберігайте паролі у надійному менеджері паролів та ввімкніть MFA.")
    return tips


def generate_examples(full_name, birth_date):
    """Створює 5 демонстраційних паролів; не призначені для реальних облікових записів."""
    parts = [normalize(p) for p in full_name.split() if normalize(p)]
    surname = parts[0][:5] if parts else "student"
    year = ""
    try:
        year = datetime.strptime(birth_date, "%d.%m.%Y").strftime("%Y")
    except ValueError:
        year = "2000"
    alphabet = string.ascii_letters + string.digits + "!@#$%&*?"
    random_tail = lambda n: "".join(secrets.choice(alphabet) for _ in range(n))
    return [
        f"{surname}{year}",
        f"{surname.capitalize()}_{year}!",
        f"{year}{surname[:3]}123",
        f"{surname.capitalize()}-{random_tail(8)}",
        random_tail(18),
    ]


def main():
    print("=" * 64)
    print("ЛАБОРАТОРНА РОБОТА №1 — АУДИТ ВЛАСНОЇ ЦИФРОВОЇ БЕЗПЕКИ")
    print("Локальний аналізатор паролів | Дані не надсилаються в інтернет")
    print("=" * 64)

    full_name = input("Введіть ПІБ для перевірки персональних збігів: ").strip()
    birth_date = input("Дата народження (ДД.ММ.РРРР, або Enter щоб пропустити): ").strip()
    if birth_date:
        try:
            datetime.strptime(birth_date, "%d.%m.%Y")
        except ValueError:
            print("Неправильний формат дати. Перевірку дати буде пропущено.")
            birth_date = ""

    personal_data = personal_fragments(full_name, birth_date)

    print("\n--- П'ять демонстраційних тестових паролів ---")
    print("Увага: це лише навчальні приклади, не використовуйте їх для акаунтів.")
    for i, sample in enumerate(generate_examples(full_name, birth_date), 1):
        score, reasons = password_score(sample, personal_data)
        print(f"\n{i}. {sample}")
        print(f"   Оцінка: {score}/10 ({rating_label(score)})")
        for reason in reasons:
            print(f"   - {reason}")

    print("\n--- Перевірка власного тестового рядка ---")
    print("Введіть вигаданий тестовий пароль. Не вводьте пароль від реального акаунта.")
    candidate = getpass.getpass("Тестовий пароль: ")
    if candidate:
        score, reasons = password_score(candidate, personal_data)
        print(f"\nОцінка: {score}/10 — {rating_label(score)}")
        print("Пояснення:")
        for reason in reasons:
            print(f" - {reason}")
        print("Рекомендації:")
        for tip in recommendations(score, reasons):
            print(f" - {tip}")
    else:
        print("Пароль не введено — індивідуальну оцінку пропущено.")

    print("\nПримітка: оцінка є навчальною евристикою, а не гарантією стійкості.")
    print("Програма не перевіряє пароль на витоки та не підключається до мережі.")


if __name__ == "__main__":
    main()
