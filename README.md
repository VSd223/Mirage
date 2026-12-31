# MIRAGE v1

**MIRAGE** — быстрый гибридный прокси-протокол и ядро (сервер + клиент) на Go, спроектированное для максимальной скрытности, низкого пинга и обхода современных систем DPI/ТСПУ.

> **Автор:** [VSd223](https://github.com/VSd223) · **Лицензия:** [MIT](LICENSE)  
> При использовании или форке кода, пожалуйста, сохраняйте указание автора (`Copyright (c) 2026 VSd223`).

---

## Ключевые особенности и транспорты

**MIRAGE** объединяет три адаптивных транспорта под единым бинарным протоколом `MirageWire`:

1. **Phantom-UDP (QUIC + Polymorph + Brutal + Port Hopping):**
   - **QUIC 1-RTT / VoIP RTP-SRTP Mimicry:** каждый UDP-пакет маскируется либо под короткий заголовок QUIC 1-RTT (`0x40..0x7f`), либо под голосовой звонок RTP/SRTP (`Opus 48kHz`), после чего шифруется потоковым ключом `BLAKE2b-256(PSK || 8B salt)` со случайным джиттером длины (`0..48` байт).
   - **Multi-Port Hopping:** сервер слушает несколько UDP-портов одновременно, а клиент автоматически переключается между ними каждые 15–20 секунд без разрыва QUIC-сессии.
   - **Brutal Congestion Control:** удерживает заданный битрейт (`brutal_mbps`) даже при искусственных потерях пакетов.
2. **SplitHTTP (`GET` + `POST` поверх HTTP/2 + TLS 1.3):**
   - Раздельные полнодуплексные потоки `GET` (скачивание) и `POST` (выгрузка) с ротацией путей и заголовков (`Multi-SNI`, `SNI+Path Binding`, `Cookie Jar`, `Dynamic Link Harvester`).
   - **Pre-Warmed Connection Pool:** заранее прогревает пул HTTP/2-соединений для мгновенного старта.
   - **Auto-SNI Quarantine:** автоматически отправляет в карантин проблемные маршруты после 2 сбоев подряд.
   - **Fake Error Responses:** посторонним/зондирующим запросам отвечает реалистичными страницами `403`/`404`/`502` (Cloudflare / nginx).
3. **Mirror-TLS (Stealth TCP + Yamux):**
   - `uTLS` отпечатки реальных браузеров (`chrome106`, `firefox`, `safari`, `ios`, `random`) с аутентификацией `X25519 + HKDF-SHA256 + HMAC` внутри `SessionId`.
   - **`ReplayGuard`:** защита от повторного воспроизведения `ClientHello`.
   - **Active Probing Immunity:** чужие подключения прозрачно зеркалируются на реальный сайт (`mirror_dest`).
4. **Happy Eyeballs Racing (300 мс) + `PaddedConn`:**
   - При недоступности UDP клиент за 300 мс автоматически переключается на `SplitHTTP` или `Mirror-TLS`.
   - Первые 6 фреймов каждого потока дополняются случайным паддингом, затем включается прямой режим без оверхеда (`raw fast-path` с пулом 64 КБ буферов и `TCP_NODELAY`).

---

## Сборка из исходников

Требуется **Go 1.25+** (проверено на Go 1.27).

```bash
git clone https://github.com/VSd223/Mirage.git
cd Mirage
go mod tidy
```

### Сборка для Windows (x64)
```powershell
go build -ldflags="-s -w" -o mirage.exe ./cmd/mirage
```

### Сборка для Linux VPS (amd64)
```bash
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o mirage-linux ./cmd/mirage
```

### Запуск тестов
```bash
go test -v ./core
```

---

## Быстрый старт

1. **Открыть визуальный Web-конструктор (как 3x-ui) или сгенерировать парные конфиги:**
   ```bash
   ./mirage panel -listen 127.0.0.1:20530
   ```
   В браузере откроется конструктор, где можно настроить каждый параметр (транспорты, мульти-SNI, пути, кастомные заголовки, `Query`, `VoIP/QUIC` персону, паддинг, тайминги) и получить `server.custom.json`, `client.custom.json` и ссылку `mirage://...`.

   Или через CLI:
   ```bash
   ./mirage init -ip ВАШ_IP_СЕРВЕРА
   ```

2. **Запуск сервера (Linux VPS):**
   ```bash
   ./mirage-linux server -c server.json
   ```
   Пример юнита `systemd` (`/etc/systemd/system/mirage.service`):
   ```ini
   [Unit]
   Description=MIRAGE v1 Anti-DPI Proxy Server
   After=network.target

   [Service]
   Type=simple
   ExecStart=/usr/local/bin/mirage server -c /etc/mirage/server.json
   Restart=always
   RestartSec=2
   LimitNOFILE=65536

   [Install]
   WantedBy=multi-user.target
   ```

3. **Запуск клиента (Windows):**
   ```powershell
   .\mirage.exe client -c client.json
   ```
   Или через интерактивное меню [`start_mirage.bat`](start_mirage.bat) (автоматически включает системный прокси Windows на `127.0.0.1:10899` и выключает при `Ctrl+C`).
   Локальный порт `127.0.0.1:10899` принимает одновременно **SOCKS5** и **HTTP CONNECT**.

---

## Лицензия и авторство

Проект распространяется под лицензией **MIT** ([`LICENSE`](LICENSE)).  
Автор: **VSd223** (`https://github.com/VSd223/Mirage`).
