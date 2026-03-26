# MiniProxy

Минимальный HTTP-прокси для API-запросов на `node` без сторонних зависимостей.

## Цели архитектуры

- Проксирование запросов в потоковом режиме без буферизации тела в памяти.
- Конфигурирование только через переменные окружения.
- Прием соединений только от заранее разрешенных IP-адресов.
- Минимальная поверхность атаки и предсказуемое поведение.
- Простые структурированные логи в `stdout`.

## Границы решения

- Прокси слушает `MINIPROXY_LISTEN_ADDRESS:MINIPROXY_LISTEN_PORT`.
- Каждый HTTP-запрос перенаправляется на `MINIPROXY_REMOTE_ADDRESS:MINIPROXY_REMOTE_PORT`.
- Список разрешенных клиентов задается через `MINIPROXY_ALLOW_ADDRESS` как CSV-список IP-адресов.
- Поддерживается только HTTP-проксирование. `CONNECT` и произвольное туннелирование не реализуются.
- Запросы в absolute-form вроде `GET http://host/path HTTP/1.1` отклоняются, чтобы сервис не превращался в forward proxy.
- `Upgrade`-запросы отклоняются.
- Приложение не доверяет `X-Forwarded-For` и другим заголовкам источника. Разрешение доступа принимается только по `remoteAddress` сокета.

## Переменные окружения

- `MINIPROXY_LISTEN_ADDRESS` - локальный IPv4/IPv6 адрес для bind.
- `MINIPROXY_LISTEN_PORT` - локальный порт прослушивания.
- `MINIPROXY_LISTEN_TLS` - `true`, если прокси должен принимать HTTPS от клиентов.
- `MINIPROXY_TLS_KEY_FILE` - путь к TLS private key для входящего HTTPS.
- `MINIPROXY_TLS_CERT_FILE` - путь к TLS certificate для входящего HTTPS.
- `MINIPROXY_REMOTE_ADDRESS` - hostname или IP upstream-сервиса.
- `MINIPROXY_REMOTE_PORT` - порт upstream-сервиса.
- `MINIPROXY_REMOTE_TLS` - `true`, если upstream API работает по HTTPS.
- `MINIPROXY_REMOTE_SERVERNAME` - optional SNI/hostname для TLS-соединения с upstream.
- `MINIPROXY_ALLOW_ADDRESS` - список разрешенных IP через запятую, например `127.0.0.1,10.0.0.15,::1`.

## Разбор проблемы с LLM API

Лог `Parse Error: Invalid method encountered` в miniproxy означает, что HTTP-парсер получил не HTTP-запрос.

Для вашего случая это почти наверняка значит одно из двух:

- клиент подключается к miniproxy по `https://`, а listener у miniproxy был запущен как plain HTTP;
- или на HTTP-порт прилетает другой не-HTTP протокол.

С высокой вероятностью у вас именно первый случай: Kilo/OpenAI provider отправляет TLS ClientHello, а `http.createServer()` пытается прочитать его как HTTP method и пишет `Invalid method encountered`.

Для LLM API есть и второй важный аспект:

- большинство upstream LLM endpoint работают по HTTPS;
- если прокси подключается к ним через plain `http.request()` на порт `443`, это тоже приведет к ошибке, только уже на стороне upstream.

Поэтому исправление должно покрывать обе стороны:

- входящее TLS-соединение к самому прокси, если клиент использует `https://`;
- исходящее TLS-соединение к upstream LLM API.

## Архитектура

### 1. Конфигурация

На старте процесс:

- читает и валидирует все обязательные переменные окружения;
- проверяет диапазон портов;
- нормализует IP-адреса allowlist, включая IPv4-mapped IPv6 (`::ffff:127.0.0.1`);
- аварийно завершает запуск при любой некорректной конфигурации.

Это исключает скрытые дефолты и уменьшает риск запуска в небезопасном состоянии.

### 2. Контроль доступа

Фильтрация реализована в двух точках:

- на событии TCP `connection` для раннего дропа неразрешенных клиентов;
- повторно на уровне HTTP request handler как защитная проверка.

Преимущества:

- минимальные затраты памяти и CPU на неавторизованные соединения;
- отказ от доверия к прикладным заголовкам;
- более предсказуемое поведение при аномалиях стека или будущем рефакторинге.

### 3. Проксирование

Обработка запроса идет через стримы:

- входящий `req` напрямую pipe-ится в upstream request;
- ответ upstream напрямую pipe-ится в `res`;
- тело запроса и ответа не буферизуется целиком.

Это дает низкое потребление памяти и устойчивость при передаче крупных payload.

### 4. Обработка заголовков

Перед отправкой upstream удаляются hop-by-hop заголовки:

- `Connection`
- `Keep-Alive`
- `Proxy-Authenticate`
- `Proxy-Authorization`
- `TE`
- `Trailer`
- `Transfer-Encoding`
- `Upgrade`

Также прокси пересобирает `Host` под upstream и принудительно использует `Connection: close`.

Причины:

- исключение некорректной прокси-семантики;
- уменьшение риска header smuggling и неоднозначной интерпретации соединения;
- снижение сложности управления keep-alive.

Дополнительно прокси принимает только origin-form request target, то есть путь вида `/v1/resource`, а не полный URL. Это снижает риск случайно получить поведение открытого прокси.

### 5. Таймауты и ограничения

В коде заданы безопасные значения:

- `requestTimeout = 30s`
- `headersTimeout = 15s`
- `keepAliveTimeout = 5s`
- idle timeout сокета = `30s`
- `maxHeadersCount = 100`

Они нужны для снижения риска:

- slowloris-атак;
- зависших соединений;
- избыточного потребления дескрипторов и памяти.

### 6. Логирование

Логи пишутся в `stdout` в JSON-формате и включают:

- время;
- уровень;
- тип события;
- служебный контекст, если он нужен.

Это удобно для `systemd`, Docker, Kubernetes и внешних log collector'ов.

## Модель безопасности

### Принципы

- Fail closed: при некорректной конфигурации сервис не стартует.
- Least privilege: приложение не хранит лишнее состояние и не использует внешние пакеты.
- No trust in client headers: IP определяется только из TCP-сокета.
- Stream, don’t buffer: меньше риска memory pressure и DoS через большие тела.

### Основные угрозы и меры

1. Неавторизованный доступ

- Мера: allowlist по IP на уровне TCP.
- Остаточный риск: если сервис стоит за reverse proxy или NAT, `remoteAddress` будет адресом прокси/NAT. В таком режиме allowlist надо строить под фактический peer IP, а не под оригинального клиента.

2. Slowloris и зависшие соединения

- Мера: строгие timeouts на headers, request и idle socket.

3. Header smuggling / некорректная прокси-семантика

- Мера: удаление hop-by-hop заголовков и отказ от `insecureHTTPParser`.

4. Supply-chain риски

- Мера: отсутствие сторонних runtime-зависимостей.

5. Утечки чувствительных данных в логах

- Мера: в логи не пишется тело запросов и ответов.
- Мера: query string не пишется в request log, чтобы случайно не утащить токены из URL в stdout.
- Рекомендация: если URL может содержать токены в query string, стоит договориться о policy маскирования или запретить такие токены на стороне клиентов.

## Рекомендации по эксплуатации в Linux

- запускать под отдельным непривилегированным пользователем;
- ограничить сетевой доступ firewall'ом дополнительно к allowlist приложения;
- не слушать `0.0.0.0`, если это не требуется;
- если нужен порт `<1024`, использовать capability или внешний bind, но не запускать сервис как `root`;
- задавать upstream по внутреннему DNS-имени или фиксированному IP, если важна предсказуемость маршрута.

## Пример запуска

```bash
export MINIPROXY_LISTEN_ADDRESS=127.0.0.1
export MINIPROXY_LISTEN_PORT=8080
export MINIPROXY_LISTEN_TLS=false
export MINIPROXY_REMOTE_ADDRESS=10.10.0.20
export MINIPROXY_REMOTE_PORT=9000
export MINIPROXY_REMOTE_TLS=false
export MINIPROXY_ALLOW_ADDRESS=127.0.0.1,10.1.2.3

node src/index.js
```

Пример для LLM upstream по HTTPS:

```bash
export MINIPROXY_LISTEN_ADDRESS=0.0.0.0
export MINIPROXY_LISTEN_PORT=8080
export MINIPROXY_LISTEN_TLS=false
export MINIPROXY_REMOTE_ADDRESS=api.openai.com
export MINIPROXY_REMOTE_PORT=443
export MINIPROXY_REMOTE_TLS=true
export MINIPROXY_ALLOW_ADDRESS=172.17.0.1

node src/index.js
```

Если клиент подключается к самому прокси по `https://`, дополнительно нужны:

```bash
export MINIPROXY_LISTEN_TLS=true
export MINIPROXY_TLS_KEY_FILE=/run/secrets/miniproxy.key
export MINIPROXY_TLS_CERT_FILE=/run/secrets/miniproxy.crt
```

## Docker

Для контейнерного запуска добавлен [Dockerfile](C:/Users/Ярослав/Documents/miniproxy/Dockerfile#L1) с такими свойствами:

- официальный Linux-образ `node:20-bookworm-slim`;
- запуск от непривилегированного пользователя `node`;
- без установки пакетов и без сторонних runtime-зависимостей;
- в образ копируются только `package.json` и исходники из `src`.

Контекст сборки сокращается через [.dockerignore](C:/Users/Ярослав/Documents/miniproxy/.dockerignore#L1).

Сборка:

```bash
docker build -t miniproxy:latest .
```

Пример запуска:

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -e MINIPROXY_LISTEN_ADDRESS=0.0.0.0 \
  -e MINIPROXY_LISTEN_PORT=8080 \
  -e MINIPROXY_LISTEN_TLS=false \
  -e MINIPROXY_REMOTE_ADDRESS=10.10.0.20 \
  -e MINIPROXY_REMOTE_PORT=9000 \
  -e MINIPROXY_REMOTE_TLS=false \
  -e MINIPROXY_ALLOW_ADDRESS=172.17.0.1 \
  miniproxy:latest
```

Замечания по безопасности в Docker:

- `MINIPROXY_LISTEN_ADDRESS` внутри контейнера обычно должен быть `0.0.0.0`, иначе сервис не будет доступен через published port.
- `MINIPROXY_ALLOW_ADDRESS` должен содержать фактический IP peer, который увидит приложение внутри контейнера. Часто это адрес gateway Docker bridge или адрес внешнего reverse proxy, а не IP конечного клиента.
- Для LLM API почти всегда нужен `MINIPROXY_REMOTE_TLS=true`.
- Если клиент использует `https://` URL самого прокси, нужно включить `MINIPROXY_LISTEN_TLS=true` и смонтировать сертификат и ключ внутрь контейнера.
- Публиковать порт лучше на конкретный host address, например `127.0.0.1:8080:8080`, если внешний доступ не нужен.
- Для порта ниже `1024` контейнеру понадобятся дополнительные привилегии или иной способ bind, что лучше избегать.

## Docker Compose

Добавлен [docker-compose.yml](C:/Users/Ярослав/Documents/miniproxy/docker-compose.yml#L1) с базовым безопасным профилем запуска:

- контейнер публикуется только на `127.0.0.1:8080`;
- root filesystem read-only;
- отдельный `tmpfs` для временных файлов;
- `cap_drop: ALL`;
- `no-new-privileges`;
- лимиты на память, CPU и число процессов.

Пример запуска:

```bash
docker compose up --build -d
```

Остановка:

```bash
docker compose down
```

Перед запуском стоит отредактировать значения:

- `MINIPROXY_REMOTE_ADDRESS`
- `MINIPROXY_REMOTE_PORT`
- `MINIPROXY_REMOTE_TLS`
- `MINIPROXY_ALLOW_ADDRESS`

Если прокси должен быть доступен не только локально на host-машине, замените binding `127.0.0.1:8080:8080` на нужный адрес, но это лучше делать осознанно и вместе с сетевыми ограничениями на стороне Docker или firewall.

Для LLM API обычно стоит выставить:

- `MINIPROXY_REMOTE_PORT=443`
- `MINIPROXY_REMOTE_TLS=true`

Если клиент использует `https://` URL самого прокси, дополнительно включите `MINIPROXY_LISTEN_TLS=true` и примонтируйте сертификат и ключ.

## Структура проекта

```text
.
|-- .dockerignore
|-- Dockerfile
|-- docker-compose.yml
|-- package.json
|-- README.md
`-- src
    `-- index.js
```

## Дальнейшее развитие

Если захотим развивать продукт дальше без потери минимализма, следующими безопасными шагами будут:

- опциональная поддержка HTTPS upstream;
- systemd unit и пример hardening-настроек;
- health endpoint, доступный только на loopback;
- отдельные лимиты на размер URL или число одновременных сокетов.
