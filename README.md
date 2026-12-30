# tailorr — индексер RuTracker + RuTor с Jackett/Torznab-совместимым API

Jackett/Torznab-совместимый индексер для **RuTracker.org** и **RuTor**
(`rutor.is` / `rutor.info`) в одном Docker-контейнере: один сервис на порту
`9117`, совместимый с API Lampa, qBittorrent (плагин Jackett), TorrServer и
*arr-приложений.

Название: `tailor` (шьём под себя) + `torr`, с двойной `r` как у торрент-сервисов.

Особенности:

- **Python 3, только стандартная библиотека** — без зависимостей и без
  внешних сборщиков;
- **RuTracker**: логин и решение Cloudflare managed challenge/Turnstile —
  через headful Chromium под Xvfb (CDP); поиск и скачивание — обычный HTTP
  через прокси (опционально, например WARP) или напрямую;
- **RuTor**: чистый HTTP без браузера и логина, с двумя зеркалами
  (`rutor.is` / `rutor.info`) и ретраями;
- один контейнер вместо связки «индексер + прокси для челенджей».

## Состав

```
/ (корень репозитория)
├── Dockerfile                 # Debian bookworm + Chromium (bookworm-security) + Xvfb + Python 3
├── tailorr/
│   ├── main.py                # точка входа python3 -m tailorr.main
│   ├── config.py              # env-конфигурация
│   ├── server.py              # HTTP: Jackett JSON, Torznab XML, download, /health, /metrics
│   ├── service.py             # поиск, кэш, Torznab-ответ, отдача .torrent
│   ├── indexers/
│   │   ├── rutracker.py       # RuTracker: логин/Cloudflare в браузере, поиск/скачивание HTTP
│   │   ├── rutor.py           # RuTor: HTTP + разбор HTML, категории по разделам
│   │   └── base.py            # модели ответов, размеры, ссылки
│   ├── categories.py          # карты категорий RuTracker/RuTor → Torznab
│   ├── htmltree.py            # минимальный HTML-дерево (stdlib)
│   ├── http_client.py         # HTTP через прокси/напрямую (stdlib)
│   ├── browser.py / cdp.py / challenge.py / sessions.py / proxy.py
│   │                          # браузер, CDP, Cloudflare/Turnstile, сессии, egress
│   ├── security.py / logging_utils.py / metrics.py
│   └── data/rutracker_categories.json  # разделы RuTracker → Torznab
└── tests/                     # unittest без внешних зависимостей
```

## API

Слушает `0.0.0.0:9117`; публикуйте только на `127.0.0.1` (или за реверс-прокси).
Авторизация: `apikey` (или заголовок `X-API-Key`) равен `API_KEY`; без/с
неверным ключом JSON-роуты отдают 401 JSON, Torznab — 401 XML `<error>`.

### Jackett-совместимый JSON (Lampa)

```
GET /api/v2.0/indexers/{rutracker|rutor|all|status:healthy}/results
    ?apikey=...&Query=matrix&Category[]=2000
```

Поддерживаются `Category[]` (несколько параметров и значения через запятую),
`Query`/`query`/`q`. Ответ — `{"Results": [...], "Indexers": [...]}` с полями
`Title`, `Tracker`, `Category`, `CategoryDesc`, `Size`, `Seeders`, `Peers`,
`PublishDate`, `Link`, `Details`, `Guid`, `MagnetUri`, `InfoHash` и др.
`Link` ведёт на `/api/v2.0/indexers/{indexer}/download?apikey=...&id=...`
(отдаёт `.torrent`), у RuTor также заполнен `MagnetUri`.

Lampa при поиске фильма шлёт `Category[]=2000`, сериала — `Category[]=5000`.
Чтобы такие запросы не пустые, RuTor опрашивается по своим разделам
(`/search/0/{cat}/0/0/{query}`) и получает корректные Torznab-категории:

| rutor cat | Раздел | Torznab |
|---|---|---|
| 1, 5, 12 | Зарубежные / Наши / Научно-популярные фильмы | 2000 |
| 4, 16, 6 | Зарубежные / Наши сериалы, Телевизор | 5000 |
| 7, 10 | Мультипликация, Аниме | 2000 / 5070 / 5000 |
| 2 | Музыка | 3000 |
| 8, 9 | Игры, Софт | 4050 / 4000 |
| 13, 15, 14, 3, 17 | Спорт и Здоровье, Юмор, Хозяйство, Другое, Иностранные релизы | 5060 / 8000 |
| 11 | Книги | 7000 |
| 0 | Все разделы (без Category[]) | категория угадывается по названию |

### Torznab XML (TorrServer, *arr)

```
GET /api/v2.0/indexers/{rutracker|rutor|all|status:healthy}/results/torznab/api
    ?apikey=...&t=caps|search|tvsearch|movie|get&q=...&cat=2000&limit=100&offset=0
```

- `t=caps` — категории, режимы поиска;
- `t=indexers&configured=true` — список индексеров (`rutracker`, `rutor`) для
  qBittorrent-плагина Jackett; в `<item>` есть `<jackettindexer>`;
- `t=search`/`tvsearch`/`movie`/`music` — RSS с `<torznab:attr>` (`seeders`,
  `peers`, `infohash`, `magneturl`, `category`, …); у RuTracker для
  `tvsearch` к запросу добавляется сезон/серия;
- `t=get&id=...` — `.torrent` (RuTracker — через сессию/прокси, RuTor — с
  `d.rutor.info`).

### Скачивание и служебное

- `GET /api/v2.0/indexers/{rutracker|rutor}/download?apikey=...&id=...` — `.torrent`
  с `Content-Disposition: attachment`.
- `GET /health` — статус, egress, браузер, последние успехи/ошибки индексеров,
  счётчики (техстраница).
- `GET /metrics` — Prometheus-счётчики `tailorr_*`.

## RuTracker: браузер и сессия

- Два зеркала: `https://rutracker.org` и `https://rutracker.net`. Через прокси
  периодически одно из них начинает отвечать таймаутами — сервис держит
  cookies/логин для обоих доменов, пробует основной (`RUTRACKER_BASE_URL`), при
  таймауте/5xx переключается на запасной (`RUTRACKER_FALLBACK_URL`) и запоминает
  рабочий. Оба домена входят в `ALLOWED_HOSTS`.
- Логин — `POST /forum/login.php` (`login_username`, `login_password`,
  `login=Login`) через headful Chromium под Xvfb/CDP: Cloudflare managed
  challenge/Turnstile решается браузером; сессия (cookies `bb_session`,
  `cf_clearance`, UA) хранится в профиле браузера.
- Поиск (`tracker.php?nm=...&f=...`) и скачивание (`dl.php?...`) — обычные
  HTTP-запросы через тот же прокси (`PROXY_URL`, если задан) с
  cookies/UA сессии. Если Cloudflare снова просит challenge или RuTracker
  перебрасывает на логин, сервис обновляет сессию через браузер/логин и
  повторяет запрос (не более двух попыток).
- Категории: 1325 разделов RuTracker сопоставлены с Torznab; `Category[]=2000`
  разворачивается в `f=...` только кино-разделов, `5000` — сериальных/ТВ, с
  чанками по 200 ID.
- При старте сервис в фоне прогревает сессию (`WARMUP=true`): GET/POST логина и
  решение challenge, чтобы первый поиск не ждал холодного входа. После
  логина/challenge Chromium и Xvfb закрываются (профиль/cookies остаются):
  headful Chromium с программным GL в простое жрёт ~100% ядра GPU-процессом.
- Капча при логине (если RuTracker её потребует): автоматически не решается,
  в лог пишется `ERROR rutracker_captcha_required`; нужен ручной вход/смена
  egress IP.

## RuTor

- Только HTTP, без браузера и логина.
- Поиск по разделам rutor (`/search/0/{cat}/0/0/{query}`), запросы к разным
  категориям одного поиска выполняются параллельно (до 2), с паузой
  `RUTOR_MIN_INTERVAL_S` между стартами. При 429/5xx/сетевых ошибках — до двух
  попыток на `rutor.is`, затем переключение на запасное зеркало `rutor.info`
  (`RUTOR_FALLBACK_URL`).
- Из строки выдачи достаются название, magnet, infohash, размер, сиды/пиры,
  дата, ссылка на `.torrent`; magnet отдаётся в `MagnetUri` и `magneturl`.
- При частичной ошибке категории возвращаются остальные; если не удалось ничего —
  ошибка индексера.

## Переменные окружения

Секреты (`API_KEY`, `RUTRACKER_USERNAME`, `RUTRACKER_PASSWORD`) — через
`--env-file` или переменные окружения; в репозиторий не коммитятся.

| Переменная | Назначение | По умолчанию |
|---|---|---|
| `PORT` | порт HTTP внутри контейнера | `9117` |
| `PUBLIC_BASE_URL` | внешний URL для ссылок `/download` | `http://localhost:9117` |
| `API_KEY` | apikey для Lampa/Torznab | пусто |
| `RUTRACKER_USERNAME` / `RUTRACKER_PASSWORD` | аккаунт RuTracker | пусто |
| `RUTRACKER_BASE_URL` / `RUTRACKER_FALLBACK_URL` | основной и запасной домены RuTracker (переключение при таймауте) | `https://rutracker.org` / `https://rutracker.net` |
| `RUTOR_BASE_URL` | базовый URL RuTor | `https://rutor.is` |
| `RUTOR_FALLBACK_URL` | запасное зеркало RuTor (при 502/сетевых ошибках) | `https://rutor.info` |
| `RUTRACKER_MIN_INTERVAL_S` | пауза между HTTP-запросами к RuTracker | `2` |
| `RUTOR_MIN_INTERVAL_S` | пауза между стартами запросов к RuTor | `0.4` |
| `CACHE_TTL_S` | кэш результатов поиска | `60` |
| `WARMUP` | при старте заранее логиниться в RuTracker в фоне | `true` |
| `MAX_TIMEOUT_MS` / `MIN_REQUEST_INTERVAL_S` | таймаут и пауза браузерных навигаций | `180000`, `8` |
| `SESSION_IDLE_S` | TTL сессий браузера (`0` — не удалять) | `0` |
| `CHROME_BIN`, `DISPLAY`, `XVFB` | Chromium/Xvfb | `/usr/bin/chromium`, `:99`, `1920x1080x24` |
| `PROXY_URL` | прокси для всего egress (`socks5://…`, `http://…`); **пусто — запросы идут напрямую** | пусто |
| `PROXY_USERNAME` / `PROXY_PASSWORD` | учётные данные прокси | пусто |
| `REQUIRE_WARP` | проверять `warp=on` в `cdn-cgi/trace` (имеет смысл только с `PROXY_URL`) | `false` |
| `ALLOWED_HOSTS` | allowlist хостов для HTTP/браузера | `rutracker.org,rutracker.net,rutor.is,rutor.info,d.rutor.info` |
| `CHALLENGE_QUIET_S` | окно авто-проверок Cloudflare без DOM-опроса | `28` |
| `SCREENSHOT_ON_ERROR`, `TZ`, `LOG_LEVEL` | диагностика/время/логи | `true`, `Europe/Moscow`, `info` |

## Сборка и запуск

Локальная сборка:

```sh
docker build -t tailorr .
```

Запуск (например, без прокси — напрямую):

```sh
docker run -d --name tailorr \
  --env-file tailorr.env \
  -p 127.0.0.1:9117:9117 \
  -v tailorr-data:/var/lib/tailorr \
  tailorr
```

`tailorr.env` — как минимум `API_KEY`, `RUTRACKER_USERNAME`, `RUTRACKER_PASSWORD`.
Для доступа через прокси добавьте `PROXY_URL` (и, если нужно, `REQUIRE_WARP=true`).

Проверка:

```sh
curl -s http://127.0.0.1:9117/health | jq .
KEY=...  # из вашего env-файла
curl -s 'http://127.0.0.1:9117/api/v2.0/indexers/all/results?apikey='"$KEY"'&Query=matrix&Category[]=2000' | jq '.Indexers, (.Results|length)'
```

## Тесты

```sh
python -m unittest discover -s tests -v
```

Тесты офлайн: живые трекеры не дёргаются.

## Релиз через CI

Тег `vX.Y.Z` в репозитории → GitHub Actions собирает образ (`linux/amd64`,
`linux/arm64`) и публикует его в GHCR **`ghcr.io/schebotar/tailorr`**
(`:latest`, `:vX.Y.Z`, `:X.Y-<sha7>`), создаёт GitHub Release. Версия тега
сверяется с `VERSION` в `tailorr/__init__.py`.

На каждый PR и push в `master` гоняются проверки (`.github/workflows/ci.yml`):
тесты, линт workflow-файлов, поиск утечек, сборка образа.

## Безопасность

- Публикуйте порт только на `127.0.0.1` или за реверс-прокси; `/health` и
  `/metrics` — служебные, снаружи их не публикуют.
- Контейнер: uid 1000, без привилегий; API-запросы — только под `API_KEY`.
- Трафик можно гнать через прокси (`PROXY_URL`, например WARP — тогда
  `REQUIRE_WARP=true` проверяет, что egress действительно через WARP); при
  пустом `PROXY_URL` — напрямую.
- Пароль RuTracker, cookies и HTML логина не пишутся в логи и ответы; пароль
  передаётся только в браузерный POST при логине.
- `ALLOWED_HOSTS` ограничивает и браузер, и HTTP-клиент; URL скачивания
  RuTracker проверяется регуляркой (только относительные `*.php?...`).