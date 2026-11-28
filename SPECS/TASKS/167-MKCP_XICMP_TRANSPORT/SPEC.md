# SPEC 167 — транспорт `mkcp` с XICMP: совместимый с Xray mKCP поверх UDP или ICMP Echo

| Поле | Значение |
|------|----------|
| Тип | F (feature) — клиентский v2ray-транспорт |
| Статус | I (implemented) — код, юниты и ручная проверка против Xray 26.11.9 (UDP на Windows, ICMP в Linux-контейнерах); на телефоне не прогонялось |
| Ветка | `lx-mkcp-xicmp` |
| Build-tag | `with_mkcp`; входит в `LX_TAGS` и в AAR |
| Связанные | [[SPECS/TASKS/002-XHTTP_CLIENT_TRANSPORT]] (образец: реестр клиентских транспортов, тег, нативный порт вместо вендоринга Xray) |

## 0. TL;DR

Новый `transport.type: "mkcp"` для VLESS (и любого outbound'а с v2ray-транспортом). На проводе — mKCP
Xray-core 26.x (`streamSettings.network: "kcp"` без `mkcp-legacy`), TLS из outbound'а идёт поверх
KCP-потока, как в Xray. С объектом `xicmp` датаграммы KCP едут в ICMP Echo — эквивалент Xray
`finalmask.udp: [{"type": "xicmp"}]`. На Android ICMP-сокет непривилегированный (`dgram: true`) и
проходит `VpnService.protect()` через ICMP-контроль диалера, как ping в `direct`.

## 1. Проблема

Резервный вход для мобильных сетей, где режут UDP/TCP до наших адресов, — Xray с mKCP+TLS в ICMP Echo
(служба `celerity-usa-beta`). Клиентов под него было только сторонних (Happ). В sing-box нет ни mKCP
(апстрим [PR #3879](https://github.com/SagerNet/sing-box/pull/3879) с KCP закрыт без ревью), ни
ICMP-туннеля.

## 2. Требования

1. Совместимость с сервером Xray ≥ 26.x бит в бит: формат сегментов, окна, таймеры, ping/terminate,
   закрытие сессии. Ядро — построчный порт `transport/internet/kcp` (буферы Xray заменены срезами).
2. Параметры KCP — как у Xray, `0` значит значение Xray по умолчанию: `mtu` 1350 (≥ 21), `tti` 50
   (10..1000), `uplink_capacity` 5, `downlink_capacity` 20, `cwnd_multiplier` 1,
   `max_sending_window` 2 MiB.
3. Без `xicmp` пакетный слой — UDP-дозвон диалера outbound'а (работают `detour`, домены,
   `network_strategy`).
4. `xicmp` (формат Xray 26.x): запрос = ICMP Echo Request, данные `clientID(8) ‖ датаграмма`; ответ
   сервера = Echo Reply с датаграммой. Ответы ядра сервера на наш же запрос (в них эхом наш clientID)
   отбрасываются; в raw-режиме чужие `id` — тоже. `seq` растёт с 1 по модулю 65536, `id` случайный.
   - `dgram: true` — `SOCK_DGRAM`/`IPPROTO_ICMP` (ping-сокеты Linux/Android, macOS), без прав;
     `dgram: false` — raw-сокет (`CAP_NET_RAW`, на Windows — администратор).
   - `ips` — адреса назначения (случайный на каждый запрос); обязателен, если сервер задан доменом.
   - Сокет открывается через `DefaultDialer.ICMPControl()`: protect на Android, привязка к интерфейсу
     по `network_strategy`. `detour` с `xicmp` — ошибка загрузки (ICMP не проксируется).
   - Открывается сокет только нужного семейства (Xray открывает оба и падает, если нет IPv6).
5. TLS (в т.ч. `certificate_public_key_sha256`) — из `tls` outbound'а, рукопожатие поверх KCP.

## 3. Конфиг

```json
{
  "type": "vless",
  "server": "5.59.205.184",
  "server_port": 10099,
  "uuid": "…",
  "tls": {
    "enabled": true,
    "server_name": "usa-beta.invalid",
    "min_version": "1.3",
    "certificate_public_key_sha256": ["<base64 SHA-256 SubjectPublicKeyInfo>"]
  },
  "transport": { "type": "mkcp", "mtu": 800, "xicmp": { "dgram": true } }
}
```

Соответствие Xray: `kcpSettings.*` → одноимённые поля в snake_case; `finalmask.udp[xicmp].settings.dgram/ips`
→ `xicmp.dgram/ips`. **Пин сертификата другой:** Xray `pinnedPeerCertSha256` — hex SHA-256 всего
сертификата, sing-box `certificate_public_key_sha256` — base64 SHA-256 публичного ключа (SPKI). Панель
должна отдавать второй для sing-box-подписки.

Не поддержано: серверная сторона (inbound), `mkcp-legacy` (заголовки/seed), прочие finalmask'и.

## 4. Код

- `transport/v2raymkcp/` — `segment.go` (провод), `conn.go`/`sending.go`/`receiving.go` (ядро KCP),
  `config.go`, `xicmp*.go` (ICMP-сокеты unix/windows/прочие), `client.go`, `register.go` (`with_mkcp`).
- `option/v2ray_mkcp.go`, ветки `lx:begin mkcp` в `option/v2ray_transport.go`, константа в
  `constant/v2ray.go`, `include/v2raymkcp.go`.
- Тег: `Makefile.lx` `LX_TAGS`, `cmd/internal/build_libbox` `sharedTags`, шаги vet/test в `lx-ci.yml`.

## 5. Проверка

Юниты (`go test -race -tags with_mkcp ./transport/v2raymkcp/`): раскладка сегментов байт в байт,
склейка и обрезанные сегменты, передача 1 MiB в обе стороны между двумя сессиями при 0/5/10 % потерь,
закрытие с завершением обеих сторон, дедлайн чтения, раскладка и контрольная сумма ICMP-запроса,
фильтрация ответов ядра и чужих `id`.

Ручная проверка против Xray 26.11.9 (сервер с конфигом входа `beta-icmp` службы `celerity-usa-beta`):

| Стенд | Результат |
|------|-----------|
| Windows, UDP, mKCP+TLS 1.3, `mtu` 800, пин SPKI | 32 MiB ×2, хэш совпал, ~4,6 MB/s (потолок `uplinkCapacity` 5 сервера); 8 параллельных загрузок; на сервере 10/10 сессий созданы и завершены |
| Windows, неверный пин | отказ за 51 мс: `unrecognized remote public key` |
| Linux-контейнеры, xicmp, клиент uid 1000 без capabilities, `dgram: true` | 32 MiB ×2, хэш совпал; UDP-порта у сервера нет — трафик только ICMP |
| то же, `dgram: false` (root, raw) | 32 MiB ×2, хэш совпал |
| то же + netem на сервере: 40 мс, 5 % потерь | 32 MiB ×2 за 7–8 с, хэш совпал |

Осталось: прогон на телефоне через мобильную сеть против `celerity-usa-beta`.
