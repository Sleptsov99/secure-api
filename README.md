# Secure REST API

Учебный проект: защищённое REST API на Python (Flask) с проверкой безопасности кода в CI/CD (GitHub Actions).

![CI](../../actions/workflows/ci.yml/badge.svg)

## Стек

- Python 3.12, Flask
- SQLite (стандартный модуль `sqlite3`)
- JWT (PyJWT), хеширование паролей bcrypt
- Тесты: pytest
- CI/CD: GitHub Actions, SAST: Bandit, SCA: pip-audit

## Запуск

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python run.py              # сервер на http://127.0.0.1:5000
pytest                     # тесты
```

Секрет для подписи JWT берётся из переменной окружения `JWT_SECRET`. Без неё приложение не запускается.

## API

| Метод | Адрес | Доступ | Описание |
|---|---|---|---|
| POST | `/auth/register` | открытый | Регистрация (`username`, `password`) |
| POST | `/auth/login` | открытый | Вход, возвращает JWT-токен (`username`, `password`) |
| GET | `/api/data` | только с токеном | Список постов |
| POST | `/api/posts` | только с токеном | Создание поста (`title`, `body`) |
| GET | `/api/posts/search?q=...` | только с токеном | Поиск постов по заголовку |

Токен передаётся в заголовке `Authorization: Bearer <token>`.

### Примеры вызова (curl)

```bash
# регистрация и вход
curl -X POST http://127.0.0.1:5000/auth/register -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"correct-horse-1"}'
TOKEN=$(curl -s -X POST http://127.0.0.1:5000/auth/login -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"correct-horse-1"}' | python -c "import sys,json;print(json.load(sys.stdin)['token'])")

# без токена: 401
curl -i http://127.0.0.1:5000/api/data

# с токеном: 200
curl -i http://127.0.0.1:5000/api/data -H "Authorization: Bearer $TOKEN"
```

Результаты проверки вручную:

| Запрос | Ответ |
|---|---|
| `GET /api/data` без токена | 401 |
| `POST /auth/login` с неверным паролем | 401 |
| `POST /auth/login` с верным паролем | 200, JWT-токен |
| `GET /api/data` с токеном | 200 |
| `GET /api/posts/search?q=' OR '1'='1` с токеном | 200, пустой список (инъекция не сработала) |

## Реализованные меры защиты

### Защита от SQL-инъекций (SQLi)

Все запросы к базе данных параметризованные: SQL-текст и значения передаются раздельно (`cursor.execute("... WHERE username = ?", (username,))`). Строки SQL нигде не формируются конкатенацией или форматированием с данными пользователя. В поиске по заголовку дополнительно экранируются символы `%`, `_` и `\` в шаблоне `LIKE`. Входные данные проверяются по типу, длине и формату (логин только `A-Za-z0-9_`, длина 3-32). Это проверено тестами: подстановка `' OR '1'='1` в логин и в поиск, попытка `'; DROP TABLE users; --`.

### Защита от XSS

Все пользовательские данные (заголовок, текст и автор поста) экранируются функцией `markupsafe.escape` перед отправкой клиенту, поэтому `<script>` превращается в `&lt;script&gt;`. Дополнительно в каждом ответе отправляются заголовки `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff` и `Cache-Control: no-store`. Это проверено тестом с `<script>` и `<img onerror=...>`.

### Защита от Broken Authentication

- **JWT при входе.** После успешного `POST /auth/login` выдаётся токен (HS256) со сроком действия 30 минут (`exp`), идентификатором пользователя (`sub`) и временем выпуска (`iat`).
- **Middleware `token_required`.** Проверяет токен на всех защищённых эндпоинтах: наличие заголовка `Authorization: Bearer`, подпись, срок действия и обязательные поля. Алгоритм жёстко задан (`algorithms=["HS256"]`), поэтому подмена на `alg: none` не проходит. Проверено тестами: нет токена, мусорный токен, токен с `alg: none`, токен с чужим секретом, просроченный токен.
- **Хранение паролей.** Пароли хранятся только в виде хеша bcrypt с индивидуальной солью, открытый пароль нигде не сохраняется (проверяется тестом: хеш начинается с `$2` и не содержит пароля). Требования к паролю: 8-72 символа.
- **Одинаковый ответ при ошибке входа.** Для неверного логина и неверного пароля возвращается один и тот же ответ и один и тот же статус 401, а время проверки выравнивается хешем-заглушкой, чтобы нельзя было определить, существует ли пользователь.
- **Секреты вне кода.** Ключ подписи JWT задаётся через переменную окружения, в репозитории его нет.

## CI/CD

Файл `.github/workflows/ci.yml` запускается при каждом `push` и `pull request` и содержит три задачи:

1. **Tests**: запуск `pytest`.
2. **SAST (Bandit)**: статический анализ кода `bandit -r app -ll`. Задача падает при проблемах среднего и высокого уровня. Отчёт сохраняется как артефакт.
3. **SCA (pip-audit)**: проверка зависимостей из `requirements.txt` по базам известных уязвимостей. Отчёт сохраняется как артефакт.

### Скриншоты отчётов SAST/SCA

> Добавьте скриншоты из раздела **Actions** репозитория:
>
> - ![SAST](docs/sast.png)
> - ![SCA](docs/sca.png)

Последний успешный запуск pipeline: **ВСТАВИТЬ ССЫЛКУ**
