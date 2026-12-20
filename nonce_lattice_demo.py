#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Учебная демонстрация атаки на ECDSA при смещённых (biased) nonce.

ТОЛЬКО ДЛЯ ОБУЧЕНИЯ. Здесь нет и не может быть работы с реальными
кошельками, адресами или блокчейном: приватный ключ генерируется
локально, подписи создаются тут же с заведомо ослабленными nonce,
и задача атаки — вернуть этот же собственный ключ. Это модельный
стенд, показывающий, ПОЧЕМУ повторное или предсказуемое использование
nonce разрушает ECDSA.

Что происходит по шагам:
  1. Генерируем случайный приватный ключ d (наша "жертва", мы же и атакующие).
  2. Подписываем несколько сообщений, причём каждый nonce k получает
     нулевые СТАРШИЕ биты (k < 2^(256 - bias_bits)).
  3. Строим решётку для задачи о скрытом числе (Hidden Number Problem):
     из каждого уравнения  k_i = (h_i + r_i*d) / s_i  (mod n)
     следует, что  t_i + u_i*d  (mod n)  — маленькое число.
  4. Редуцируем базис алгоритмом LLL и ищем короткий вектор,
     в котором спрятан d.
  5. Сравниваем найденный ключ с исходным.

Зависимости: только стандартная библиотека Python 3.8+.
Запуск:  python3 nonce_lattice_demo.py [--bias-bits 24] [--sigs 20]
"""

import argparse
import hashlib
import secrets
from fractions import Fraction

# ── secp256k1 ────────────────────────────────────────────────────────────────
P  = 2**256 - 2**32 - 977
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (GX, GY)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def sign(d, msg: bytes, nonce: int):
    h = int.from_bytes(hashlib.sha256(msg).digest(), 'big') % N
    r = point_mul(nonce, G)[0] % N
    s = pow(nonce, -1, N) * (h + r * d) % N
    return h, r, s


# ── LLL (редукция базиса решётки) ───────────────────────────────────────────
def _gso(basis):
    """Грам–Шмидт: возвращает ортогональные векторы и матрицу mu.

    Вектор с нулевой ортогональной проекцией (линейно зависимая строка
    не встречается в корректном базисе, но защита нужна из-за перестановок
    во время редукции) помечается norm=0 и пропускается в mu.
    """
    n = len(basis)
    ortho = []
    mu = [[Fraction(0)] * n for _ in range(n)]
    for i in range(n):
        v = [Fraction(x) for x in basis[i]]
        for j in range(i):
            norm = sum(x * x for x in ortho[j])
            if norm == 0:
                continue
            mu[i][j] = sum(x * y for x, y in zip(v, ortho[j])) / norm
        for j in range(i):
            if mu[i][j]:
                v = [x - mu[i][j] * y for x, y in zip(v, ortho[j])]
        ortho.append(v)
    return ortho, mu


def lll(basis, delta=Fraction(99, 100)):
    """Классическая LLL-редукция. Размеры малы, точной арифметики достаточно."""
    basis = [row[:] for row in basis]
    n = len(basis)
    half = Fraction(1, 2)
    ortho, mu = _gso(basis)
    k = 1
    while k < n:
        # Размерное приведение строки k относительно всех предыдущих.
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > half:
                q = round(mu[k][j])
                basis[k] = [x - q * y for x, y in zip(basis[k], basis[j])]
                ortho, mu = _gso(basis)
        # Условие Ловаса на актуальных ортогональных векторах.
        lhs = sum(x * x for x in ortho[k])
        rhs = (delta - mu[k][k - 1] ** 2) * sum(x * x for x in ortho[k - 1])
        if rhs == 0 or lhs >= rhs:
            k += 1
        else:
            basis[k], basis[k - 1] = basis[k - 1], basis[k]
            ortho, mu = _gso(basis)
            k = max(k - 1, 1)
    return basis

# ── Атака: скрытое число через решётку ──────────────────────────────────────
def recover_key(sigs, bias_bits: int):
    """
    sigs — список (h, r, s); у всех nonce старшие bias_bits бит нулевые.
    Возвращает кандидатов-ключей (обычно один).
    """
    d_sigs = len(sigs)
    bound = 1 << (256 - bias_bits)  # верхняя граница для k_i

    # k_i = t_i + u_i * d  (mod n), где
    t = [h * pow(s, -1, N) % N for h, r, s in sigs]   # t_i = h_i / s_i
    u = [r * pow(s, -1, N) % N for h, r, s in sigs]   # u_i = r_i / s_i

    # Базис: n*e_i (i=1..d), (t_1..t_d, B, 0), (u_1..u_d, 0, B).
    # Комбинация с коэффициентами (a_i, 1, 1) даёт вектор (k_1..k_d, B, B) —
    # короткий, потому что каждый k_i < B.
    basis = []
    for i in range(d_sigs):
        row = [0] * (d_sigs + 2)
        row[i] = N
        basis.append(row)
    basis.append(t + [bound, 0])
    basis.append(u + [0, bound])

    reduced = lll(basis)

    # Целевой короткий вектор: (k_1..k_d, B, B), где B = bound.
    # Сам ключ d в него не входит — он вычисляется из любого nonce:
    # d = (k_i - t_i) / u_i  (mod n).
    candidates = []
    for row in reduced:
        for v in (row, [-x for x in row]):
            if abs(v[-1]) != bound or abs(v[-2]) != bound:
                continue
            try:
                d_cand = (v[0] - t[0]) * pow(u[0], -1, N) % N
            except ValueError:
                continue
            if 0 < d_cand < N and d_cand not in candidates:
                candidates.append(d_cand)
    return candidates

def is_correct_key(d, sigs) -> bool:
    """Кандидат верен, если d*G даёт открытый ключ, согласующийся с подписями."""
    pub = point_mul(d, G)
    for h, r, s in sigs:
        w = pow(s, -1, N)
        u1 = h * w % N
        u2 = r * w % N
        point = point_add(point_mul(u1, G), point_mul(u2, pub))
        if point is None or point[0] % N != r:
            return False
    return True


# ── Демонстрация ────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description='Учебная nonce-атака на ECDSA (синтетические данные)')
    parser.add_argument('--bias-bits', type=int, default=24,
                        help='сколько старших бит у nonce обнулено (по умолчанию 24)')
    parser.add_argument('--sigs', type=int, default=20,
                        help='сколько подписей генерировать (по умолчанию 20)')
    args = parser.parse_args()

    print('=' * 68)
    print('  УЧЕБНАЯ ДЕМОНСТРАЦИЯ: LLL-атака на ECDSA со смещёнными nonce')
    print('  Все данные синтетические и создаются локально.')
    print('=' * 68)

    print(f'\n[1] Генерирую случайный приватный ключ (только для этого стенда)...')
    d = secrets.randbelow(N - 1) + 1
    pub = point_mul(d, G)
    print(f'    приватный ключ d = {d:#064x}')
    print(f'    открытый ключ  d*G = ({pub[0]:#x}, {pub[1]:#x})')

    print(f'\n[2] Подписываю {args.sigs} сообщений; у каждого nonce старшие '
          f'{args.bias_bits} бит нулевые...')
    sigs = []
    for i in range(args.sigs):
        msg = f'demo-message-{i}'.encode()
        k = secrets.randbelow(1 << (256 - args.bias_bits))  # смещённый nonce
        h, r, s = sign(d, msg, k)
        sigs.append((h, r, s))
        if i == 0:
            print(f'    пример: k  = {k:#066x}')
            print(f'            k < 2^{256 - args.bias_bits}  '
                  f'({args.bias_bits} старших бит — нули)')

    print(f'\n[3] Строю решётку размерности {args.sigs + 2} и запускаю LLL...')
    import time
    t0 = time.time()
    candidates = recover_key(sigs, args.bias_bits)
    print(f'    LLL завершилась за {time.time() - t0:.2f} с; '
          f'кандидатов: {len(candidates)}')

    print(f'\n[4] Проверяю кандидатов по уравнению подписи...')
    found = None
    for cand in candidates:
        if is_correct_key(cand, sigs):
            found = cand
            break

    if found == d and found is not None:
        print('\n    УСПЕХ: ключ восстановлен!')
        print(f'    найденный d = {found:#064x}')
        print(f'    исходный  d = {d:#064x}')
        print('\n    Вывод: предсказуемые nonce полностью разрушают ECDSA —')
        print('    именно поэтому генератор nonce должен быть')
        print('    криптографически стойким и никогда не повторяться.')
    else:
        print('\n    НЕ УДАЛОСЬ: короткий вектор не найден.')
        print('    Попробуйте больше подписей (--sigs) или больший сдвиг (--bias-bits).')
        raise SystemExit(1)


if __name__ == '__main__':
    main()
