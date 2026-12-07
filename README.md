# Secure REST API

Учебное защищённое REST API на Python (Flask) с проверками безопасности в CI/CD (GitHub Actions).

## Запуск

```bash
pip install -r requirements-dev.txt
export JWT_SECRET="любая-длинная-случайная-строка-не-короче-32-символов"
python run.py      # http://127.0.0.1:5000
pytest             # тесты
```

## API

| Метод | Адрес | Доступ | Описание |
|---|---|---|---|
| POST | `/auth/register` | открытый | регистрация |
| POST | `/auth/login` | открытый | вход, выдаёт JWT-токен |
| GET | `/api/data` | по токену | список постов |
| POST | `/api/posts` | по токену | создание поста |
| GET | `/api/posts/search?q=` | по токену | поиск по заголовку |

Токен передаётся в заголовке `Authorization: Bearer <token>`. Без токена ответ 401.

```bash
curl -i http://127.0.0.1:5000/api/data                              # 401
curl -i http://127.0.0.1:5000/api/data -H "Authorization: Bearer $TOKEN"   # 200
```

## Меры защиты

- **SQL-инъекции:** все запросы параметризованные (`WHERE username = ?`), строки SQL не склеиваются с данными пользователя, ввод проверяется по типу и длине.
- **XSS:** все пользовательские данные экранируются (`markupsafe.escape`) перед выдачей, в ответах заголовки `Content-Security-Policy` и `X-Content-Type-Options`.
- **Аутентификация:** после входа выдаётся JWT (HS256, срок 30 минут); middleware `token_required` проверяет подпись и срок на всех защищённых эндпоинтах; пароли хранятся только как хеш bcrypt; секрет токена берётся из переменной окружения.

Всё это проверено автоматическими тестами (`tests/test_api.py`).

## CI/CD

Файл `.github/workflows/ci.yml` запускается при каждом push и pull request:

- **Tests:** pytest
- **SAST:** Bandit (статический анализ кода)
- **SCA:** pip-audit (проверка зависимостей на известные уязвимости)

Последний успешный запуск: **https://github.com/Sleptsov99/secure-api/actions/runs/47828197098/job/146659878908 **

### Скриншоты

![SAST](docs/sast.png)

![SCA](docs/sca.png)
