# Мост РФ для Claude Tunnel (`claude-tunnel-bridge`)

Лёгкий stateless HTTPS/WebSocket-мост на порту `443` для ситуаций, когда прямой трафик Tailscale (UDP / DERP) замедлен или недоступен.

- Трафик внутри моста остаётся зашифрованным сквозным TLS до целевых серверов (`CONNECT :443`), мост не видит содержимое запросов.
- Клиент автоматически пробует все настроенные мосты параллельно и использует первый ответивший.

---

## Переменные окружения контейнера

- `BRIDGE_SECRET` — **обязательный** общий секрет (не короче 16 символов, без пробелов). Выдаётся в `CTS` при подключении моста или генерируется вручную (`openssl rand -base64 24`).
- `PORT` — порт HTTP внутри контейнера (по умолчанию `8080`).
- `TRUST_PROXY` — читать реальный IP клиента из `X-Forwarded-For` / `X-Real-IP` (по умолчанию `true`).

---

## Вариант 1 — Yandex Cloud Serverless Containers

1. Создайте реестр и соберите образ из корня репозитория:
   ```sh
   docker build --platform linux/amd64 -f deploy/bridge/Dockerfile -t cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.11.0 .
   docker push cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.11.0
   ```
2. Разверните ревизию в **Yandex Cloud Serverless Containers** (порт `8080`, память `128 MB`, минимум экземпляров `1` или `0` по желанию, переменная среды `BRIDGE_SECRET=<ВАШ_СЕКРЕТ>`):
   ```sh
   yc serverless container create --name claude-tunnel-bridge
   yc serverless container revision deploy \
     --container-name claude-tunnel-bridge \
     --image cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.11.0 \
     --cores 1 --memory 128MB --concurrency 16 --execution-timeout 60s \
     --service-account-id <SA_ID> \
     --environment BRIDGE_SECRET=<ВАШ_СЕКРЕТ>
   ```
   Убедитесь, что контейнер доступен публично по HTTPS и WebSocket (`--allow-unauthenticated-invoke` / публичный вызов).
3. Вы получите адрес вида:
   `https://<CONTAINER_ID>.containers.yandexcloud.net`

---

## Вариант 2 — VK Cloud (Cloud Containers / Docker на ВМ с HTTPS :443)

1. В **VK Cloud** создайте контейнерный сервис или облачную ВМ с белым доменом на `:443` и передайте:
   - образ из `deploy/bridge/Dockerfile` (порт `8080`),
   - переменную `BRIDGE_SECRET=<ВАШ_СЕКРЕТ>`.
2. Либо на ВМ VK Cloud запустите Docker + Caddy (см. Вариант 3 ниже). Вы получите адрес вида `https://bridge.example.vk.ru`.

---

## Вариант 3 — Любая российская ВМ (Docker + Caddy TLS :443)

1. Запустите контейнер локально на `127.0.0.1:8080`:
   ```sh
   docker build -f deploy/bridge/Dockerfile -t claude-tunnel-bridge:latest .
   docker run -d --name claude-tunnel-bridge --restart unless-stopped \
     -p 127.0.0.1:8080:8080 \
     -e BRIDGE_SECRET="<ВАШ_СЕКРЕТ>" \
     claude-tunnel-bridge:latest
   ```
2. Поставьте **Caddy** с автоматическим TLS-сертификатом Let's Encrypt (`/etc/caddy/Caddyfile`):
   ```caddyfile
   bridge.example.org {
       reverse_proxy 127.0.0.1:8080
   }
   ```
   (Если используете **Nginx**, обязательно включите `proxy_http_version 1.1;`, `proxy_set_header Upgrade $http_upgrade;`, `proxy_set_header Connection "upgrade";` и `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.)

---

## Подключение в 1 клик (CTS -> Клиент)

1. Откройте меню **`CTS`** (сервер дома) и нажмите **«Подключить мост РФ (Yandex / VK)…»**.
2. Вставьте адрес вида `https://<CONTAINER_ID>.containers.yandexcloud.net` (или готовую строку `https://host#secret` / `ctbridge://...`).
3. `CTS` сгенерирует (или переиспользует) `BRIDGE_SECRET`, сохранит конфигурацию и **скопирует в буфер обмена** готовую памятку с `BRIDGE_SECRET=...` для облака и клиентской ссылкой `ctbridge://...`.
4. На стороне клиента в меню **`Claude Tunnel`** / **`T.exe`** выберите **«Подключить мосты РФ (из буфера)»** (или передайте `BRIDGES_FILE=...` при сборке).
5. Чтобы снова скопировать клиентскую ссылку, используйте пункт **`CTS`** → **«Скопировать ключ мостов для клиента»**.
