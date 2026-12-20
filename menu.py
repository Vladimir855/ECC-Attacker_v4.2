#!/usr/bin/env python3
"""
menu.py – Интерактивное меню ECC-Attacker v4.
Запуск: python menu.py
"""
import os
import sys

# Корень проекта
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ─── Цвета ───────────────────────────────────────────────────────────────────
try:
    from colorama import Fore, Style, init as _cinit
    _cinit()
    R  = Fore.RED
    G  = Fore.GREEN
    Y  = Fore.YELLOW
    C  = Fore.CYAN
    M  = Fore.MAGENTA
    W  = Fore.WHITE
    B  = Style.BRIGHT
    RE = Style.RESET_ALL
except ImportError:
    R = G = Y = C = M = W = B = RE = ''


# ─── Вспомогательные функции ─────────────────────────────────────────────────

def cls():
    os.system('cls' if os.name == 'nt' else 'clear')


def banner():
    print(f"""{C}{B}
╔══════════════════════════════════════════════════════════════════════╗
║   ECC-Attacker v4  —  ECDSA Forensic & Lattice Attack Toolkit       ║
║   Duplicate-R · Near-Nonce · Small-K · Deep Bias · LLL/BKZ/CVP     ║
╚══════════════════════════════════════════════════════════════════════╝{RE}
""")


def ask(prompt: str, default: str = '') -> str:
    full = f"  {Y}{prompt}{RE}"
    if default:
        full += f" {W}[{default}]{RE}"
    full += " : "
    val = input(full).strip()
    return val if val else default


def ask_int(prompt: str, default: int, lo: int = 1, hi: int = 9999) -> int:
    while True:
        raw = ask(prompt, str(default))
        try:
            v = int(raw)
            if lo <= v <= hi:
                return v
            print(f"  {R}Введи число от {lo} до {hi}{RE}")
        except ValueError:
            print(f"  {R}Неверное число{RE}")


def ask_choice(prompt: str, choices: list[tuple[str, str]], default: str = '') -> str:
    """Показывает пронумерованный список, возвращает value выбранного."""
    print(f"\n  {C}{prompt}{RE}")
    for i, (val, label) in enumerate(choices, 1):
        mark = f"{G}▶{RE}" if val == default else ' '
        print(f"  {mark} {B}{i}{RE}) {label}")
    while True:
        raw = ask("Выбор", str(next((i for i, (v, _) in enumerate(choices, 1) if v == default), 1)))
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(choices):
                return choices[idx][0]
            print(f"  {R}Введи от 1 до {len(choices)}{RE}")
        except ValueError:
            print(f"  {R}Введи число{RE}")


def ask_yes(prompt: str, default: bool = False) -> bool:
    yn = 'Y/n' if default else 'y/N'
    raw = ask(f"{prompt} ({yn})", 'y' if default else 'n').lower()
    return raw in ('y', 'yes', 'д', 'да')


def section(title: str):
    print(f"\n  {M}{B}{'─'*54}")
    print(f"  {title}")
    print(f"  {'─'*54}{RE}")


# ─── Сборка аргументов ───────────────────────────────────────────────────────

def build_args(cfg: dict) -> list[str]:
    args = ['--mode', cfg['mode']]
    args += ['--db',      cfg['db']]
    args += ['--workers', str(cfg['workers'])]

    if cfg['mode'] in ('sweep', 'single', 'continuous'):
        args += ['--addresses', cfg['addresses']]
        args += ['--max-tx',    str(cfg['max_tx'])]
    if cfg['mode'] == 'sweep':
        args += ['--checkpoint', cfg.get('checkpoint', 'checkpoint.txt')]

    if cfg['mode'] == 'continuous':
        args += ['--interval', str(cfg['interval'])]

    if cfg.get('bias_bits', 0):
        args += ['--bias-bits', str(cfg['bias_bits'])]
    args += ['--bias-type', cfg.get('bias_type', 'auto')]

    if cfg.get('lll_attempts', 30) != 30:
        args += ['--lll-attempts', str(cfg['lll_attempts'])]

    if cfg.get('small_k'):
        args.append('--small-k')
        args += ['--small-k-bits', str(cfg['small_k_bits'])]

    if cfg['mode'] == 'verify':
        args += ['--verify-key', cfg['verify_key']]
        if cfg.get('verify_address'):
            args += ['--verify-address', cfg['verify_address']]

    if cfg.get('export_json'):
        args.append('--export-json')
    if cfg.get('export_csv'):
        args.append('--export-csv')

    return args


# ─── Экраны конфигурации ─────────────────────────────────────────────────────

def screen_common(cfg: dict):
    """Общие параметры (БД, воркеры)."""
    section("Общие настройки")
    cfg['db']      = ask("Файл базы данных", cfg.get('db', 'ecc_attacker_v4.db'))
    cfg['workers'] = ask_int("Параллельных воркеров", cfg.get('workers', 4), 1, 64)


def screen_collection(cfg: dict):
    """Параметры сбора транзакций."""
    section("Сбор транзакций")
    cfg['addresses'] = ask("Файл адресов", cfg.get('addresses', 'ecc_attacker_v4/btc.txt'))
    cfg['max_tx']    = ask_int("Максимум транзакций на адрес", cfg.get('max_tx', 1000), 1, 100000)


def screen_attack(cfg: dict):
    """Параметры атаки LLL / Small-K."""
    section("Параметры атаки")

    cfg['bias_bits'] = ask_int(
        "Известные биты смещения nonce (0 = авто-детект)",
        cfg.get('bias_bits', 0), 0, 32,
    )
    cfg['bias_type'] = ask_choice(
        "Тип смещения",
        [('auto', 'auto  — авто-определение'),
         ('lsb',  'lsb   — нулевые младшие биты'),
         ('msb',  'msb   — нулевые старшие биты')],
        cfg.get('bias_type', 'auto'),
    )
    cfg['lll_attempts'] = ask_int(
        "Количество стратегий LLL (больше = дольше, надёжнее)",
        cfg.get('lll_attempts', 30), 1, 200,
    )

    cfg['small_k'] = ask_yes(
        "Включить брутфорс малого k (Small-K, медленно)?",
        cfg.get('small_k', True),
    )
    if cfg['small_k']:
        cfg['small_k_bits'] = ask_int(
            "Максимальная глубина Small-K (бит)",
            cfg.get('small_k_bits', 20), 1, 30,
        )
    else:
        cfg['small_k_bits'] = cfg.get('small_k_bits', 20)


def screen_export(cfg: dict):
    section("Экспорт результатов")
    cfg['export_json'] = ask_yes("Сохранить JSON-отчёт?",  cfg.get('export_json', False))
    cfg['export_csv']  = ask_yes("Сохранить CSV-отчёт?",   cfg.get('export_csv',  False))


# ─── Режимы ──────────────────────────────────────────────────────────────────

def configure_single(cfg: dict):
    screen_common(cfg)
    screen_collection(cfg)
    screen_attack(cfg)
    screen_export(cfg)


def configure_continuous(cfg: dict):
    screen_common(cfg)
    screen_collection(cfg)
    section("Непрерывный мониторинг")
    cfg['interval'] = ask_int("Интервал между циклами (секунд)", cfg.get('interval', 60), 5, 3600)
    screen_attack(cfg)


def configure_sweep(cfg: dict):
    screen_common(cfg)
    screen_collection(cfg)
    screen_attack(cfg)
    screen_export(cfg)


def configure_analyze(cfg: dict):
    screen_common(cfg)


def configure_offline(cfg: dict):
    screen_common(cfg)
    screen_attack(cfg)
    screen_export(cfg)


def configure_verify(cfg: dict):
    screen_common(cfg)
    section("Верификация приватного ключа")
    cfg['verify_key']     = ask("Приватный ключ (hex, без 0x)",
                                 cfg.get('verify_key', ''))
    if not cfg['verify_key']:
        print(f"  {R}Ключ не введён — верификация отменена{RE}")
        return False
    if not cfg['verify_key'].startswith('0x'):
        cfg['verify_key'] = '0x' + cfg['verify_key']
    cfg['verify_address'] = ask("Ожидаемый Bitcoin-адрес (Enter — пропустить)",
                                 cfg.get('verify_address', ''))
    return True


# ─── Подтверждение запуска ───────────────────────────────────────────────────

def confirm_and_run(cfg: dict):
    from ecc_attacker_v4.main import main

    args = build_args(cfg)

    section("Запуск")
    print(f"  Команда: {C}python -m ecc_attacker_v4 {' '.join(args)}{RE}\n")

    if not ask_yes("Запустить?", True):
        print(f"  {Y}Отменено.{RE}")
        return

    print()
    try:
        main(args)
    except KeyboardInterrupt:
        print(f"\n\n  {Y}⏹  Остановлено пользователем{RE}")
    except SystemExit:
        pass


# ─── Главное меню ────────────────────────────────────────────────────────────

MODES = [
    ('single',     '📡  single      — разовый скан мемпула'),
    ('continuous', '🔄  continuous  — непрерывный мониторинг (Ctrl+C = стоп)'),
    ('sweep',      '🔍  sweep       — полная история адресов из btc.txt'),
    ('analyze',    '📊  analyze     — статистика смещения nonce (без API)'),
    ('offline',    '⚙️   offline     — все атаки на подписи из БД (без API)'),
    ('verify',     '✅  verify      — проверить найденный приватный ключ'),
]


def main_menu():
    cfg: dict = {
        'mode':          'single',
        'db':            'ecc_attacker_v4.db',
        'addresses':     'ecc_attacker_v4/btc.txt',
        'checkpoint':    'checkpoint.txt',
        'workers':       4,
        'max_tx':        1000,
        'interval':      60,
        'bias_bits':     0,
        'bias_type':     'auto',
        'lll_attempts':  30,
        'small_k':       True,
        'small_k_bits':  20,
        'export_json':   False,
        'export_csv':    False,
        'verify_key':    '',
        'verify_address': '',
    }

    while True:
        cls()
        banner()

        mode = ask_choice("Выбери режим работы", MODES, cfg.get('mode', 'single'))
        cfg['mode'] = mode

        ok = True
        if mode == 'single':
            configure_single(cfg)
        elif mode == 'continuous':
            configure_continuous(cfg)
        elif mode == 'sweep':
            configure_sweep(cfg)
        elif mode == 'analyze':
            configure_analyze(cfg)
        elif mode == 'offline':
            configure_offline(cfg)
        elif mode == 'verify':
            ok = configure_verify(cfg)

        if ok:
            confirm_and_run(cfg)

        print()
        if not ask_yes("Запустить ещё раз / вернуться в меню?", True):
            print(f"\n  {G}До свидания!{RE}\n")
            break


# ─── Точка входа ─────────────────────────────────────────────────────────────

if __name__ == '__main__':
    main_menu()
