# CLI — Тема 79, Red Team
import argparse
import getpass
from password_checker import evaluate, generate_password


def print_report_full(result):
    print('--- Результат проверки ---')
    score = result['score']
    rating = result['rating']
    length = result['password_length']
    alphabet = result['alphabet_size']
    entropy = result['entropy_bits']
    print(f'Оценка: {score}/100 — {rating}')
    print(f'Длина: {length} символов')
    print(f'Размер алфавита: {alphabet}')
    print(f'Энтропия: {entropy} бит (H = L * log2(N))')
    print('Утечка: ' + ('ДА — есть в учебном списке популярных паролей' if result['leaked'] else 'нет в учебном списке популярных паролей'))
    auto = result.get('auto_personal_hits') or []
    if auto:
        print('Внимание: похоже на личные данные — ' + ', '.join(auto))
        print('Дату рождения, год, имя или телефон легко угадать или найти в соцсетях.')
    elif result['personal_hits']:
        print('Личные данные: найдены — ' + ', '.join(result['personal_hits']))
    else:
        print('Личные данные: не найдены')
    if result['zxcvbn'] is not None:
        zx = result['zxcvbn']
        zscore = zx['score']
        zguesses = zx['guesses_log10']
        print(f'zxcvbn: score={zscore}, guesses_log10={zguesses}')
    print('Рекомендации:')
    for item in result['recommendations']:
        print('- ' + item)


def main():
    parser = argparse.ArgumentParser(description='Оценка стойкости пароля и проверка по утечкам')
    parser.add_argument('--password', '-p', help='Пароль для проверки')
    parser.add_argument('--name', help='Имя (необязательно: имена ищутся и сами)')
    parser.add_argument('--surname', help='Фамилия (необязательно)')
    parser.add_argument('--birth-year', type=int, help='Год рождения (необязательно: годы и даты ищутся и сами)')
    parser.add_argument('--generate', action='store_true', help='Сгенерировать пароль')
    parser.add_argument('--length', type=int, default=16, help='Длина генерируемого пароля (минимум 8, по умолчанию 16)')
    args = parser.parse_args()
    if args.generate:
        print(generate_password(args.length))
        return 0
    password = args.password or getpass.getpass('Введите пароль для проверки: ')
    if not password:
        print('Пароль не введён.')
        return 1
    personal = {'name': args.name, 'surname': args.surname, 'birth_year': args.birth_year}
    print_report_full(evaluate(password, personal))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
