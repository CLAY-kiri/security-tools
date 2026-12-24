# 🛠️ Security Tools

Небольшие учебные утилиты для тестирования безопасности web/API. Написаны на чистом Python (только стандартная библиотека), чтобы запускались где угодно без установки зависимостей.

> ⚠️ **Только для авторизованного тестирования** — собственные стенды, CTF и bug-bounty-программы в рамках scope. Использование против чужих систем без письменного разрешения незаконно.

## Утилиты

### 🔑 [`jwt_inspect.py`](./jwt_inspect.py)
Анализ и тестирование JWT:
```bash
python3 jwt_inspect.py decode <token>          # разобрать header/payload
python3 jwt_inspect.py none   <token>          # собрать токен с alg=none
python3 jwt_inspect.py brute  <token> words.txt # подобрать слабый HS256-секрет
```

### 🔢 [`idor_enum.py`](./idor_enum.py)
Перебор ID для проверки IDOR / BOLA:
```bash
python3 idor_enum.py "https://lab.example/api/orders/{id}" \
    --start 1 --end 50 \
    --header "Authorization: Bearer <token>" \
    --delay 0.3
```

## Roadmap
- [ ] Helper для alg-confusion (RS256 → HS256)
- [ ] Мини-фаззер параметров
- [ ] Пассивный фингерпринт стека по заголовкам

---
<sub>Автор: <a href="https://hackerone.com/k1ra_0">k1ra_0</a>. Код написан в учебных целях.</sub>
