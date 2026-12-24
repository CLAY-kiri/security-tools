#!/usr/bin/env python3
"""
idor_enum.py — простой энумератор для проверки IDOR / BOLA.

Проходит по диапазону ID в шаблоне URL, отправляет запросы с вашей сессией
и подсвечивает ответы, которые отличаются от «базовой линии» (например,
200 OK там, где ожидался 403/404) — потенциальный горизонтальный доступ.

Пример:
  python3 idor_enum.py "https://lab.example/api/orders/{id}" \
      --start 1 --end 50 --header "Authorization: Bearer <token>"

⚠️  Только для авторизованного тестирования (свои стенды, CTF, bug bounty
    в рамках scope). Не запускайте против чужих систем без письменного
    разрешения. Используйте разумный --delay, без агрессивной нагрузки.

Автор: портфолио k1ra_0. Зависимости: только стандартная библиотека.
"""
import argparse
import sys
import time
import urllib.error
import urllib.request


def parse_headers(items):
    headers = {}
    for h in items or []:
        if ":" not in h:
            sys.exit(f"[-] Неверный заголовок (нужно 'Имя: значение'): {h}")
        name, _, value = h.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def fetch(url, headers):
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read()
            return resp.status, len(body)
    except urllib.error.HTTPError as e:
        return e.code, len(e.read() or b"")
    except Exception as e:  # noqa: BLE001
        return None, f"err: {e}"


def main():
    p = argparse.ArgumentParser(description="IDOR/BOLA enumerator (authorized use only)")
    p.add_argument("url_template", help="URL с плейсхолдером {id}")
    p.add_argument("--start", type=int, default=1)
    p.add_argument("--end", type=int, default=100)
    p.add_argument("--header", action="append", help="заголовок 'Имя: значение' (можно несколько)")
    p.add_argument("--delay", type=float, default=0.3, help="пауза между запросами, сек")
    p.add_argument("--ok-status", type=int, default=200, help="статус, который считаем 'доступ получен'")
    args = p.parse_args()

    if "{id}" not in args.url_template:
        sys.exit("[-] В url_template нет плейсхолдера {id}")

    headers = parse_headers(args.header)
    print(f"[*] Перебор id {args.start}..{args.end}  (ok-status={args.ok_status})\n")
    hits = []
    for i in range(args.start, args.end + 1):
        url = args.url_template.replace("{id}", str(i))
        status, size = fetch(url, headers)
        mark = ""
        if status == args.ok_status:
            mark = "  <-- ДОСТУП?"
            hits.append(i)
        print(f"  id={i:<6} status={status}  size={size}{mark}")
        time.sleep(args.delay)

    print(f"\n[+] Потенциальные IDOR ({len(hits)}): {hits}" if hits else "\n[-] Явных совпадений нет")
    print("[!] Доступ к ЧУЖОМУ объекту — это находка, только если данные реально принадлежат другому пользователю. Проверьте вручную.")


if __name__ == "__main__":
    main()
