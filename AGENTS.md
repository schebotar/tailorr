# tailorr — AGENTS.md

Jackett/Torznab-совместимый индексер для **RuTracker.org** и **RuTor** в одном
Docker-контейнере: один HTTP-сервис на порту `9117`, совместимый с API Lampa,
qBittorrent (плагин Jackett), TorrServer и *arr-приложений.

Этот файл — **единственный источник правил для ИИ-агентов** в открытом формате
[AGENTS.md](https://agents.md/). Файлов-загрузчиков (`CLAUDE.md` и т.п.) нет.

## Инварианты

- **Только стандартная библиотека Python.** Никаких внешних зависимостей:
  HTTP — `http.client` + собственный прокси-туннель, HTML — собственный
  минимальный парсер (`htmltree.py`), CDP — собственный клиент (`cdp.py`).
  Новая зависимость — только с явным решением владельца.
- **Контракт API не ломается.** Пути, поля `Results`/`Indexers`, имена
  параметров (`Query`, `Category[]`, `apikey`), формат Torznab-ответа и
  поведение `/download` — публичный контракт Lampa/qBittorrent/TorrServer.
  Изменения — только обратно совместимые; тесты на контракт есть в
  `tests/test_service.py`, `tests/test_rutor.py`, `tests/test_rutracker.py`.
- **Секреты не утекают.** `API_KEY`, `RUTRACKER_USERNAME`, `RUTRACKER_PASSWORD`
  не печатаются, не логируются, не попадают в тесты и примеры. Пароль и
  введённые данные формы логина не должны появляться в логах, ответах API и
  HTML-дампах. При отладке проверяй только «задан / не задан».
- **Тесты не ходят в сеть.** Все 57 тестов — офлайн: живые трекеры не
  дёргаются, браузер не стартует. Живые проверки — вручную, `docker run` +
  `curl /health`.
- **Категории сопоставяются строго.** Lampa шлёт `Category[]=2000` (фильмы) и
  `5000` (сериалы) — пустой ответ на такой запрос считается багом. Новые
  разделы добавляются в `categories.py` и `data/rutracker_categories.json`,
  не хардкодятся в индексерах.
- **Эгресс один на все запросы.** Поиск, скачивание и логин идут через один и
  тот же `PROXY_URL` (если задан), чтобы `cf_clearance` и сессия совпадали с
  egress IP. Пустой `PROXY_URL` — нормальный сценарий: egress прямой.
- **`ALLOWED_HOSTS` ограничивает всё.** И браузер, и HTTP-клиент проверяют
  хост по allowlist; URL внутри трекера не может увести запрос на другой
  хост. Новые домены добавляются в дефолт в `config.py` и в таблицу README.
- **Документация описывает текущую сборку.** Переменные окружения, состав
  файлов и числа синхронизируются в том же коммите, который их меняет.

## Стек и команды

Python 3.12+ (только stdlib). Тесты — `unittest` + `pytest`-совместимый
запуск. Docker: Debian bookworm + Chromium + Xvfb.

```sh
python -m unittest discover -s tests -v    # все тесты, офлайн
python -m tailorr.main                     # запуск на хосте (нужен Xvfb+Chromium)
docker build -t tailorr .                  # локальная сборка образа
actionlint .github/workflows/*.yml         # линт CI (если установлен)
```

После изменения поведения индекера прогоняй весь набор тестов, а не только
затронутый файл: кэш, сессии и сервер зависят от `Config`.

## Архитектура

| Файл | Ответственность |
| --- | --- |
| `tailorr/main.py` | точка входа: конфиг → egress-проверка → сервер, коды выхода |
| `tailorr/config.py` | `Config` из env, `validate()`; все дефолты — нейтральные |
| `tailorr/server.py` | HTTP: маршруты, авторизация по apikey, JSON/Torznab-роуты |
| `tailorr/service.py` | оркестрация: поиск по индексерам, кэш, сборка ответов, отдача `.torrent` |
| `tailorr/indexers/rutracker.py` | RuTracker: логин через браузер, поиск/скачивание HTTP, переключение зеркал `.org`/`.net` |
| `tailorr/indexers/rutor.py` | RuTor: чистый HTTP, разделы, ретраи и зеркало `.info` |
| `tailorr/indexers/base.py` | модели `Release`/`IndexerError`, размеры, ссылки |
| `tailorr/categories.py` | карты категорий → разборы запросов и `f=`/`/search`-параметры |
| `tailorr/browser.py` | `BrowserManager`: Chromium под Xvfb, CDP, прогрев/закрытие |
| `tailorr/cdp.py` | минимальный CDP-клиент (WebSocket на stdlib) |
| `tailorr/challenge.py` | распознавание и обход Cloudflare challenge/Turnstile |
| `tailorr/sessions.py` | персистентность сессий/профиля в `DATA_DIR` |
| `tailorr/proxy.py` | `ProxyConfig`, туннель SOCKS5/HTTP, `EgressChecker` (cdn-cgi/trace) |
| `tailorr/http_client.py` | `ProxyHTTPClient`: запросы через прокси или напрямую |
| `tailorr/security.py` | `sanitize_text`, маскировка, проверка URL |
| `tailorr/logging_utils.py` | структурированные логи (`key=value`) |
| `tailorr/metrics.py` | счётчики `tailorr_*` для `/metrics` |
| `tailorr/gate0.py` | одноразовая проверка egress/WARP перед стартом |
| `tests/` | офлайн-тесты: конфиг, сервер, индексеры, браузер, сессии, прокси |

Правило слоёв: HTTP-клиент и браузер знают только о `ProxyConfig`/`Config`;
логика индексеров не знает про маршруты сервера; `server.py` не знает про
CDP.

## Конфигурация

Все настройки — через переменные окружения (см. таблицу в `README.md`).
Ключевые инварианты дефолтов:

- `PROXY_URL` пуст — egress прямой, это нормальный режим по умолчанию;
  `REQUIRE_WARP=true` при пустом `PROXY_URL` — ошибка конфигурации.
- `PUBLIC_BASE_URL` по умолчанию `http://localhost:9117` — ссылки `/download`
  корректны при локальном запуске.
- `ALLOWED_HOSTS` не пуст — `validate()` падает, иначе индексер без фильтра.

Новые переменные добавляются в три места одновременно: `Config`/`_env_*` в
`config.py`, таблица в `README.md`, пример в `docker run`-секции при
необходимости.

## Релиз

- `master` — единственная ветка; CI (`.github/workflows/ci.yml`) гоняется на
  PR и push: тесты, `actionlint`, gitleaks, сборка образа без пуша.
- Тег `vX.Y.Z` → `.github/workflows/release.yml`: проверка «тег указывает на
  master» и «версия тега == `VERSION` в `tailorr/__init__.py`» (формат
  `tailorr-0.6` → тег `v0.6`), многоступенчатая сборка `linux/amd64` +
  `linux/arm64`, пуш в GHCR `ghcr.io/schebotar/tailorr` (теги `:latest`,
  `:vX.Y.Z`, `:X.Y-<sha7>`), идемпотентный GitHub Release.
- Версия в `tailorr/__init__.py` и `VERSION` повышаются заранее, в отдельном
  коммите до тега.
- Образ в Docker Hub больше не публикуется; `docker.io/schebotar/tailorr` —
  легаси, источник истины — GHCR.