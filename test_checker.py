from password_checker import detect_personal_auto, evaluate, entropy_bits, generate_password, is_leaked


def test_entropy_empty():
    assert entropy_bits('') == 0.0


def test_entropy_grows_with_length():
    assert entropy_bits('Abcdefgh1!') > entropy_bits('abc')


def test_leaked():
    assert is_leaked('123456') is True
    assert is_leaked('Xq9!vLm#72zP') is False


def test_leaked_score_capped():
    assert evaluate('123456')['score'] <= 5


def test_personal_hit():
    r = evaluate('ivan2005!', {'name': 'Ivan', 'birth_year': 2005})
    assert r['personal_hits']
    assert r['score'] < 50


def test_strong_password():
    r = evaluate('Xq9!vLm#72zP$kR4')
    assert r['entropy_bits'] >= 80
    assert r['score'] >= 80
    assert not r['leaked']


def test_generate_password():
    pwd = generate_password(16)
    assert len(pwd) == 16
    assert pwd.isascii()
    assert any(c.islower() for c in pwd)
    assert any(c.isupper() for c in pwd)
    assert any(c.isdigit() for c in pwd)
    assert any(not c.isalnum() for c in pwd)


def test_auto_year():
    hits = detect_personal_auto('qwerty2005')
    assert any('2005' in hit for hit in hits)


def test_auto_date_dotted():
    hits = detect_personal_auto('pass12.05.2005!')
    assert any('12.05.2005' in hit for hit in hits)
    assert not any(hit.startswith('год:') for hit in hits)


def test_auto_date_digits():
    hits = detect_personal_auto('12052005x')
    assert len(hits) == 1
    assert '12052005' in hits[0]


def test_auto_name():
    hits = detect_personal_auto('ivan123!')
    assert any('ivan' in hit for hit in hits)


def test_auto_no_false_positive():
    hits = detect_personal_auto('Xq9!vLm#72zP$kR4')
    assert hits == []


def test_auto_in_evaluate():
    r = evaluate('anna1998')
    assert r['auto_personal_hits']
    assert r['score'] < 50


if __name__ == '__main__':
    test_entropy_empty()
    test_entropy_grows_with_length()
    test_leaked()
    test_leaked_score_capped()
    test_personal_hit()
    test_strong_password()
    test_generate_password()
    test_auto_year()
    test_auto_date_dotted()
    test_auto_date_digits()
    test_auto_name()
    test_auto_no_false_positive()
    test_auto_in_evaluate()
    print('Все тесты пройдены')
