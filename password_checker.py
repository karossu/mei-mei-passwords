# Оценка стойкости пароля — Тема 79, Red Team
# Три оси: энтропия, учебный словарь утечек, личные данные.
# Личные данные ищутся автоматически: даты, годы, имена, телефон.
# Только локальная база, без внешних API.

import math
import re
import secrets
import string
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / 'data'
LEAKED_FILE = DATA_DIR / 'top_passwords.txt'
NAMES_FILE = DATA_DIR / 'names.txt'

SYMBOLS = '!@#$%^&*_+='

COMMON_NAMES = ['ivan', 'anna', 'maria', 'alex', 'sergey', 'dmitry', 'olga', 'elena', 'nikita', 'pavel', 'andrey', 'natalia', 'ekaterina', 'vladimir', 'mikhail', 'tatiana', 'alexey', 'denis', 'maxim', 'kirill', 'roman', 'igor', 'oleg', 'yulia', 'svetlana', 'irina', 'daria', 'polina', 'artem', 'timur', 'vasily', 'boris', 'viktor', 'evgeny', 'stanislav']


def _classes(password):
    return {
        'lower': any(c.islower() for c in password),
        'upper': any(c.isupper() for c in password),
        'digit': any(c.isdigit() for c in password),
        'symbol': any(not c.isalnum() for c in password),
        'cyrillic': any('а' <= c.lower() <= 'я' or c.lower() == 'ё' for c in password),
    }


def alphabet_size(password):
    size = 0
    cls = _classes(password)
    if cls['lower']:
        size += 26
    if cls['upper']:
        size += 26
    if cls['digit']:
        size += 10
    if cls['symbol']:
        size += 33
    if cls['cyrillic']:
        size += 33
    return size


def entropy_bits(password):
    n = alphabet_size(password)
    if not password or n == 0:
        return 0.0
    return round(len(password) * math.log2(n), 1)


def load_leaked():
    if not LEAKED_FILE.exists():
        return set()
    text = LEAKED_FILE.read_text(encoding='utf-8', errors='ignore')
    return {line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith('#')}


def is_leaked(password, leaked=None):
    if leaked is None:
        leaked = load_leaked()
    return password.lower() in leaked


def load_common_names():
    names = set(COMMON_NAMES)
    if NAMES_FILE.exists():
        text = NAMES_FILE.read_text(encoding='utf-8', errors='ignore')
        for line in text.splitlines():
            word = line.strip().lower()
            if word.isalpha() and len(word) >= 3:
                names.add(word)
    return names


def _valid_date(day, month, year=None):
    if day < 1 or day > 31:
        return False
    if month < 1 or month > 12:
        return False
    if year is not None and (year < 1900 or year > 2026):
        return False
    if month == 2 and day > 29:
        return False
    if month in (4, 6, 9, 11) and day > 30:
        return False
    return True


def detect_personal_auto(password):
    hits = []
    seen_years = set()
    low = password.lower()
    for m in re.finditer(r'(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{2,4})', password):
        day = int(m.group(1))
        month = int(m.group(2))
        year = int(m.group(3))
        if year < 100:
            year = 2000 + year if year <= 26 else 1900 + year
        if _valid_date(day, month, year):
            hits.append('дата: ' + m.group(0))
            seen_years.add(str(year))
    for m in re.finditer(r'(\d{4})[.\-/](\d{1,2})[.\-/](\d{1,2})', password):
        year = int(m.group(1))
        month = int(m.group(2))
        day = int(m.group(3))
        if _valid_date(day, month, year):
            hits.append('дата: ' + m.group(0))
            seen_years.add(str(year))
    for m in re.finditer(r'\d{8}', password):
        s = m.group(0)
        day1 = int(s[0:2])
        month1 = int(s[2:4])
        year1 = int(s[4:8])
        year2 = int(s[0:4])
        month2 = int(s[4:6])
        day2 = int(s[6:8])
        if _valid_date(day1, month1, year1):
            hits.append('дата: ' + s)
            seen_years.add(str(year1))
        elif _valid_date(day2, month2, year2):
            hits.append('дата: ' + s)
            seen_years.add(str(year2))
    for m in re.finditer(r'(?<!\d)(\d{6})(?!\d)', password):
        s = m.group(1)
        day = int(s[0:2])
        month = int(s[2:4])
        year = int(s[4:6])
        full_year = 2000 + year if year <= 26 else 1900 + year
        if _valid_date(day, month, full_year):
            hits.append('дата: ' + s)
            seen_years.add(str(full_year))
    for m in re.finditer(r'(?<!\d)[78]\d{10}(?!\d)', password):
        hits.append('телефон: ' + m.group(0))
    for m in re.finditer(r'19\d{2}|20[0-2]\d', password):
        year = m.group(0)
        if year not in seen_years:
            hits.append('год: ' + year)
            seen_years.add(year)
    for name in load_common_names():
        if len(name) >= 3 and name in low:
            hits.append('имя: ' + name)
    return hits


def check_personal(password, personal=None):
    hits = []
    if not personal:
        return hits
    low = password.lower()
    tokens = []
    for key in ('name', 'surname', 'nickname', 'pet', 'city'):
        value = (personal.get(key) or '').strip().lower()
        if len(value) >= 3:
            tokens.append((key, value))
    year = str(personal.get('birth_year') or '').strip()
    if len(year) == 4 and year.isdigit():
        tokens.append(('birth_year', year))
        tokens.append(('birth_year_short', year[2:]))
    for key, token in tokens:
        if token in low:
            hits.append(key + ': ' + token)
    return hits


def generate_password(length=16):
    if length < 8:
        length = 8
    alphabet = string.ascii_letters + string.digits + SYMBOLS
    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(SYMBOLS),
    ]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return ''.join(chars)


def zxcvbn_info(password):
    try:
        from zxcvbn import zxcvbn
    except Exception:
        return None
    try:
        result = zxcvbn(password)
        return {'score': result.get('score'), 'guesses_log10': result.get('guesses_log10')}
    except Exception:
        return None


def evaluate(password, personal=None):
    ent = entropy_bits(password)
    leaked = is_leaked(password)
    auto_hits = detect_personal_auto(password)
    explicit_hits = check_personal(password, personal)
    personal_hits = []
    for hit in explicit_hits + auto_hits:
        if hit not in personal_hits:
            personal_hits.append(hit)
    if ent < 28:
        score = 10
    elif ent < 36:
        score = 25
    elif ent < 50:
        score = 45
    elif ent < 60:
        score = 65
    elif ent < 80:
        score = 85
    else:
        score = 95
    if leaked:
        score = min(score, 5)
    if personal_hits:
        score -= 20 * len(personal_hits)
    if len(password) < 8:
        score -= 20
    score = max(0, min(100, score))
    if score >= 80:
        rating = 'Надёжный'
    elif score >= 60:
        rating = 'Хороший'
    elif score >= 40:
        rating = 'Средний'
    elif score >= 20:
        rating = 'Слабый'
    else:
        rating = 'Очень слабый'
    recommendations = []
    if leaked:
        recommendations.append('Пароль есть в учебном списке утечек — смените его немедленно.')
    if auto_hits:
        recommendations.append('Похоже, в пароле есть личные данные: ' + ', '.join(auto_hits) + ' — дату, год, имя или телефон легко угадать или найти в соцсетях, уберите их.')
    elif personal_hits:
        recommendations.append('Пароль содержит личные данные — уберите имя, фамилию и год рождения.')
    if len(password) < 12:
        recommendations.append('Увеличьте длину минимум до 12 символов, лучше 16 и более.')
    cls = _classes(password)
    if not cls['upper'] or not cls['lower']:
        recommendations.append('Добавьте буквы в разных регистрах.')
    if not cls['digit']:
        recommendations.append('Добавьте цифры.')
    if not cls['symbol']:
        recommendations.append('Добавьте спецсимволы, например ! или @')
    if ent < 60:
        recommendations.append('Сгенерируйте пароль командой: python main.py --generate')
    if not recommendations:
        recommendations.append('Пароль хороший. Не используйте его повторно на других сайтах.')
    return {
        'password_length': len(password),
        'alphabet_size': alphabet_size(password),
        'entropy_bits': ent,
        'classes': cls,
        'leaked': leaked,
        'personal_hits': personal_hits,
        'auto_personal_hits': auto_hits,
        'score': score,
        'rating': rating,
        'recommendations': recommendations,
        'zxcvbn': zxcvbn_info(password),
    }
