# ЛР №6: навчальна демонстрація SQL-ін'єкції. Тільки локальна тестова база.
import sqlite3
from datetime import datetime

DB = "students.db"
LOG = "attacks.log"
SUSPICIOUS = ("'", "--", ";", " or ", "union")


def init_db():
    """Створює тестову базу з вигаданими паролями та оцінками."""
    with sqlite3.connect(DB) as con:
        con.executescript("""
        DROP TABLE IF EXISTS users;
        CREATE TABLE users(id INTEGER PRIMARY KEY, login TEXT, password TEXT,
                           full_name TEXT, grade INTEGER);
        INSERT INTO users(login,password,full_name,grade) VALUES
         ('admin','Adm!n-2026','Адміністратор',NULL),
         ('postolniy','test-pass-1','Постольний Ярослав Юрійович',90),
         ('ivanenko','test-pass-2','Іваненко Іван Іванович',75);
        """)


def log_attempt(value):
    """Записує підозрілий ввід у журнал."""
    if any(mark in value.lower() for mark in SUSPICIOUS):
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {value!r}\n")


def run(sql, params=()):
    print("SQL:", sql)
    if params:
        print("Параметри:", params)
    try:
        with sqlite3.connect(DB) as con:
            return con.execute(sql, params).fetchall()
    except (sqlite3.Error, sqlite3.Warning) as exc:
        print("Помилка SQL:", exc)
        return []


# УРАЗЛИВО: ввід стає частиною тексту SQL-запиту
def login_bad(login, password):
    return run(f"SELECT login, full_name FROM users "
               f"WHERE login='{login}' AND password='{password}'")


def search_bad(name):
    return run(f"SELECT full_name, grade FROM users WHERE full_name LIKE '%{name}%'")


# ЗАХИЩЕНО: ввід передається окремо як дані
def login_safe(login, password):
    return run("SELECT login, full_name FROM users WHERE login=? AND password=?",
               (login, password))


def search_safe(name):
    return run("SELECT full_name, grade FROM users WHERE full_name LIKE ?",
               (f"%{name}%",))


def main():
    init_db()
    actions = {"1": login_bad, "2": login_safe, "3": search_bad, "4": search_safe}
    while True:
        print("\n1 — вхід (уразливий)   2 — вхід (захищений)")
        print("3 — пошук (уразливий)  4 — пошук (захищений)   0 — вихід")
        choice = input("Ваш вибір: ").strip()
        if choice == "0":
            break
        if choice not in actions:
            continue
        if choice in ("1", "2"):
            values = (input("Логін: "), input("Пароль: "))
        else:
            values = (input("Пошук за ПІБ: "),)
        for value in values:
            log_attempt(value)
        rows = actions[choice](*values)
        print(f"Знайдено записів: {len(rows)}")
        for row in rows:
            print("  ", row)


if __name__ == "__main__":
    main()
