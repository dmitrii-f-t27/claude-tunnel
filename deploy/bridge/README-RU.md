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

1. Автоматический способ (из корня репозитория при настроенном `yc` CLI и Docker):
   ```sh
   bash scripts/deploy-yandex-bridge.sh
   ```
   Скрипт создаст реестр и контейнер `ternara-bridge`, соберёт образ `deploy/bridge/Dockerfile`, выставит `BRIDGE_SECRET` и сохранит URL в настройки `CTS`.
2. Или вручную: создайте реестр и соберите образ из корня репозитория:
   ```sh
   docker build --platform linux/amd64 -f deploy/bridge/Dockerfile -t cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.14.1 .
   docker push cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.14.1
   ```
3. Разверните ревизию в **Yandex Cloud Serverless Containers** (порт `8080`, память `128 MB`, минимум экземпляров `1` или `0` по желанию, переменная среды `BRIDGE_SECRET=<ВАШ_СЕКРЕТ>`):
   ```sh
   yc serverless container create --name claude-tunnel-bridge
   yc serverless container revision deploy \
     --container-name claude-tunnel-bridge \
     --image cr.yandex/<REGISTRY_ID>/claude-tunnel-bridge:v0.14.1 \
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

1. Откройте меню **`CTS`** (сервер дома) и нажмите **«Подключить мост РФ (Yandex / VK)…»**:
   - если в буфере обмена уже есть `ctbridge://...` или адрес облачного контейнера, либо `yc` CLI настроен локально, `CTS` подключит мост автоматически без диалога;
   - иначе вставьте адрес вида `https://<CONTAINER_ID>.containers.yandexcloud.net`.
2. `CTS` сгенерирует (или переиспользует) `BRIDGE_SECRET`, сохранит конфигурацию, раздаст её подключённым клиентам **автоматически через туннель** и скопирует в буфер обмена памятку для офлайн-импорта (`ctbridge://...`).
3. Подключённый клиент **`TernaraTunnel`** подтянет мосты с `CTS` сам при следующей проверке (или сразу по кнопке **«Обновить мосты РФ»**; в офлайн-режиме тот же пункт импортирует `ctbridge://...` из буфера обмена).
4. Чтобы снова скопировать клиентскую ссылку, используйте пункт **`CTS`** → **«Скопировать ключ мостов для клиента»**.
