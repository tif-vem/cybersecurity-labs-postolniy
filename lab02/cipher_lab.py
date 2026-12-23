"""ЛР №2: порівняння шифрів Цезаря та Віженера (латиниця)."""


def shift_char(c, k):
    if not (c.isascii() and c.isalpha()):
        return c
    base = ord("A") if c.isupper() else ord("a")
    return chr((ord(c) - base + k) % 26 + base)


def caesar(text, shift, decrypt=False):
    k = -shift if decrypt else shift
    return "".join(shift_char(c, k) for c in text)


def vigenere(text, key, decrypt=False):
    shifts = [ord(c) - 97 for c in key.lower() if "a" <= c <= "z"]
    if not shifts:
        raise ValueError("Ключ має містити латинські літери")
    result, i = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            k = shifts[i % len(shifts)]
            result.append(shift_char(c, -k if decrypt else k))
            i += 1
        else:
            result.append(c)
    return "".join(result)


def main():
    name = input("Ім'я латиницею [Yaroslav]: ").strip() or "Yaroslav"
    surname = input("Прізвище латиницею [Postolnyi]: ").strip() or "Postolnyi"
    date = input("Дата народження (Enter - пропустити): ")
    digits = [int(d) for d in date if d in "0123456789"]
    shift = (sum(digits) if digits else len(name)) % 26 or 1
    text = input("Текст латиницею: ").strip() or "Information security is an important discipline"

    a = caesar(text, shift)
    b = vigenere(text, surname)
    print(f"\nЦезар (зсув {shift}): {a}\nРозшифровано: {caesar(a, shift, True)}")
    print(f"\nВіженер (ключ {surname}): {b}\nРозшифровано: {vigenere(b, surname, True)}")

    print("\nПорівняння      Цезар      Віженер")
    print(f"Довжина         {len(a):<11}{len(b)}")
    print(f"Довжина ключа   {'1 число':<11}{len(surname)} літер")
    print(f"Варіантів       {'25':<11}26^{len(surname)} (для ключа цієї довжини)")

    print("\nBrute force шифру Цезаря:")
    for k in range(1, 26):
        print(f"{k:2}: {caesar(a, k, True)}")


if __name__ == "__main__":
    main()
