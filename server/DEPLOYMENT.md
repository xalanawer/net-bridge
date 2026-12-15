# Развёртывание NetBridge на VPS

Пример эталонной схемы на Ubuntu 24.04 LTS. В примерах ниже используются зарезервированные RFC 5737 / RFC 2606 плейсхолдеры: публичный IPv4 `203.0.113.10` и домен `dns.example.com`. DoH доступен по `https://dns.example.com/dns-query` с разрешённого IP клиента.

## Раздельные правила DNS и Proxy

`/dns-query` применяет серверный список DNS и SNI. `/dns-query/plain` с той же проверкой доступа передаёт обычный DNS-ответ. Windows TUN использует Smart DNS только для своего списка DNS. Для списка Proxy он помечает адреса локальными FakeIP и передаёт соединения NaïveProxy. Поддерживаемые имена и источники описаны в [каталоге доменов](DOMAIN-SOURCES.md).

Перед обновлением сохраняйте прежние Caddyfile, DNS-правила и Smart DNS-бинарник в каталог резервных копий (например, `/var/backups/netbridge-domains.<backup-id>` с правами `0700`). После рестарта проверяйте оба DoH-маршрута и контрольный HTTPS-запрос через прокси.

## UDP через Hysteria 2

Отдельная служба `netbridge-hysteria.service` принимает трафик на `203.0.113.10:443/UDP`. Бинарник Hysteria 2.14.0 находится в `/opt/netbridge-hysteria/hysteria`, настройки и TLS-материалы в `/etc/netbridge-hysteria`. Служба читает конфигурацию и ключ через systemd credentials. UFW разрешает UDP/443 с того же IPv4 клиента, который допущен к Smart DNS.

Для исходящих UDP-соединений Hysteria использует `netbridge-hysteria-dns.service` на `127.0.0.1:18055/UDP`. Служба запрашивает ответы у существующего `dnsproxy` и выбирает один IPv4 на срок TTL. Это удерживает пакеты соединения на одном сервере, когда DNS меняет порядок адресов. Обычные запросы DoH обслуживаются прежним путём.

Клиент проверяет отдельный сертификат Hysteria с именем `dns.example.com` и аутентифицируется отдельным паролем. Профиль хранится в DPAPI. Сертификат Hysteria доверен только этому подключению NetBridge. Для проверки срока действия используйте `openssl x509 -in /etc/netbridge-hysteria/server.crt -noout -dates`. При замене сертификата оператор заново выдаёт зашифрованный профиль Windows.

Hysteria разрешает UDP к доменам профиля и опубликованным IPv4-сетям Telegram. Для сетевой диагностики разрешён `stun.cloudflare.com:3478`. TCP, UDP/53, внутренние адреса и прочие назначения отклоняются. Оператор обновляет список командой `UpdateNetBridgeDomains.bat` с сохранённым профилем, в котором включён UDP. BAT сохраняет копию конфигурации и перезапускает только затронутую службу.

Проверка с Windows выполняется командой `go test -tags netbridge_integration -run '^TestHysteriaUDP$' -v .`. Журналы доступны через `journalctl -u netbridge-hysteria -u netbridge-hysteria-dns -n 50`. Для отката сначала отключите **UDP через Hysteria 2** в приложении и примените профиль. Затем остановите и отключите службу `netbridge-hysteria`, остановите `netbridge-hysteria-dns` и уберите из UFW правило `NetBridge Hysteria 2` для UDP/443. При смене клиентского IPv4 обновите разрешение UDP/443 вместе со списком доступа Smart DNS. Локальный и серверный резервные файлы следует хранить с ограниченным доступом.

### Голосовой UDP Discord

`netbridge-hysteria-discord.service` принимает UDP/8443 с разрешённого IP клиента. Служба использует отдельный пароль и тот же TLS-сертификат. Рабочая конфигурация находится в `/etc/netbridge-hysteria/discord.json`, профиль Windows в `%LOCALAPPDATA%\NetBridge\discord-hysteria.dpapi`. После запретов на DNS, собственные IP VPS и специальные IPv4 служба принимает публичный IPv4 и порт, выданные Discord. Windows направляет в этот профиль UDP процессов Discord. [Шаблон конфигурации](hysteria-discord.config.example.json)

## HTTPS-вход NaïveProxy и браузер

Тот же TCP/443 принимает защищённый CONNECT для NaïveProxy через Caddy 2.11.9, собранный с модулем `klzgrad/forwardproxy` на ревизии `e747854e7874`. Конфигурация DoH осталась на `/dns-query`, а CONNECT требует отдельные учётные данные. HAProxy сохраняет ограничение по исходному IP. Внутренние сети запрещены в ACL. Порты и действующая служба NaïveProxy через SSH сохранились. [Пример конфигурации](Caddyfile.naive.example)

Доступ загружается в Caddy через `LoadCredential` из `/etc/netbridge-smartdns/proxy-auth.caddy`. На компьютере пользователя адрес загружается из `%LOCALAPPDATA%\NetBridge\proxy.dpapi`. Windows раскрывает защищённые данные только в контексте этого пользователя. Локальный JSON и ZIP содержат приложение и обычные настройки.

С Windows через локальный SOCKS5 нового HTTPS-профиля получен HTTP 200 для `example.com`, `chatgpt.com` и `gemini.google.com`. Через прежний NaïveProxy снова получен HTTP 200. Незащищённый CONNECT без пароля и CONNECT к loopback проверены на закрытом тестовом слушателе и отклонены.

В глобальном режиме Windows активный системный прокси временно приостанавливается на время работы TUN-адаптера и автоматически восстанавливается после отключения или при повторном запуске после сбоя.

Для возврата к Caddy только с DoH сохраните резервную копию прежних Caddyfile, unit-файла и контрольных сумм (например, в `/var/backups/netbridge-https.<backup-id>`). Для отката восстановите эти два файла, выполните `systemctl daemon-reload` и перезапустите `netbridge-caddy`. Затем повторите проверки DoH и резервного SSH-пути.

## Схема и порты

На момент диагностики TCP/80 и TCP/443 были свободны. Существующий NaïveProxy использовал внутренний HTTP-слушатель и SSH. Это позволило добавить отдельный вход HAProxy без переноса существующих служб.

| Служба | Слушатель | Назначение |
| --- | --- | --- |
| `netbridge-ingress` | `203.0.113.10:443/TCP` | HAProxy 2.8. Проверяет CIDR клиента и направляет TLS по SNI |
| `netbridge-caddy` | `203.0.113.10:80/TCP` и `127.0.0.1:18444/TCP` | Caddy 2.11.9. HTTP-01 для ACME и TLS-фронтенд DoH + forward_proxy |
| `netbridge-smartdns` | `127.0.0.1:18053/TCP` и `127.0.0.1:18443/TCP` | RFC 8484 и TLS passthrough. Одна таблица правил для DNS и SNI |
| `netbridge-dns-cache` | `127.0.0.1:18054/TCP+UDP` | AdGuard `dnsproxy` 0.87.1. Кэш (`--cache-min-ttl=60 --cache-optimistic`), параллельный DoH/HTTP3 на Cloudflare (`1.1.1.1`) и нефильтрующий Quad9 (`9.9.9.10`, fallback `dns10.quad9.net`), без логирования запросов |

HAProxy отправляет `dns.example.com` в Caddy. Остальной допустимый TLS направляется в SNI-релей. Релей сверяет имя, резолвит его через отдельный кэш с настоящими ответами, исключает внутренние, специальные и собственные IP, затем передаёт исходный TLS до цели по TCP/443. Неизвестные имена отклоняются. Обычные сайты получают исходные DNS-ответы и подключаются напрямую. Публичный DNS на UDP/53 отключён. UDP/443 используется отдельной службой Hysteria.

Caddy автоматически получает и продлевает сертификат Let’s Encrypt для `dns.example.com` через публичный порт 80 (HTTP-01). Рабочие данные Caddy находятся в `/var/lib/netbridge-doh`.

## Правила и доступ

- `/etc/netbridge-smartdns/routes.json` содержит точные имена, суффиксы, исключения и публикуемый IPv4. Чтобы добавить сервис, внесите подтверждённые имена и проверьте TLS через SNI. Чтобы удалить сервис, уберите имена или добавьте их в `exclude`. Точное исключение `oaiusercontent.com` оставляет доступными протестированные поддомены этой зоны.
- `/etc/netbridge-smartdns/client-cidrs` ограничивает DoH и SNI исходными адресами. Изначально добавлен только IPv4 текущего SSH-клиента. При смене адреса войдите по SSH, сохраните копию файла, внесите новый доверенный IPv4 с маской `/32` и выполните `systemctl reload netbridge-ingress`. Проверьте DoH с нового адреса. Правила SSH и UFW при этом не меняются.
- `/etc/netbridge-smartdns/Caddyfile` и `/etc/netbridge-smartdns/haproxy.cfg` задают TLS-фронтенд и вход. Шаблоны без рабочего адреса находятся в [Caddyfile.ingress.example](Caddyfile.ingress.example) и [haproxy.cfg.example](haproxy.cfg.example).

Правила можно проверить в отдельном файле командой `/opt/netbridge-smartdns/smartdns -check -publish -allow-plain-doh -rules /путь/к/правилам.json`. После проверки сохраните копию текущего JSON, замените его атомарным переименованием и выполните `systemctl reload netbridge-smartdns`.

## Проверки и Windows

Локальный профиль `client.local.json` (или `%LOCALAPPDATA%\NetBridge\client.json`) заполнен адресом DoH и IPv4 сервера. Откройте NetBridge и нажмите **Подключиться**, затем **Проверить** — приложение поднимет глобальный адаптер `NetBridge` (Wintun) и проверит маршрутизацию DNS/HTTPS. Для ручной настройки DoH в Windows 11 или браузере см. [инструкции для Windows 10 и 11](README.md#windows-1011).

С Windows проверяйте A и AAAA обычного домена, синтетические A для выбранных сервисов, отсутствие синтетической AAAA при IPv4-only и сквозной HTTPS к выбранным сервисам. Обычный HTTPS должен идти напрямую до исходного IP, а выбранный SNI-трафик — через исходящее TCP-соединение процесса `smartdns` с публичного IP VPS (`203.0.113.10`).

| Проверка | Результат |
| --- | --- |
| NaïveProxy | HTTPS через прежний SSH-туннель вернул 200. PID, время запуска и хэши прежнего бинарника и unit-файла совпали с исходными |
| DoH | TLS 1.3, ALPN `h2`, публичный сертификат, GET и POST, обычные A/AAAA, синтетические A с TTL 30 секунд, корректный NXDOMAIN и отклонение повреждённого запроса |
| Защита SNI | Отклонена попытка с именем вне списка, вход заблокирован с адреса вне CIDR |
| AI через SNI | ChatGPT, Gemini и страница Antigravity вернули 200, AI Studio и вспомогательные имена OpenAI дали ожидаемые редиректы или HTTP-ответы |
| API | OpenAI и Anthropic `/v1/models` вернули 401 без ключа. Три обязательных Google API-хоста прошли TLS и вернули 404 на корневой URL |
| Claude | TLS прошёл. Веб-запрос к `claude.ai` получил Cloudflare challenge с HTTP 403, включая прямой контрольный запрос с VPS |
| Сайты и файрвол | До установки на VPS не было веб-слушателей. UFW и nftables совпали с исходным состоянием после исключения счётчиков пакетов |
| systemd | Четыре новые службы активны и включены в автозагрузку. Проверены unit-файлы и горячая перезагрузка HAProxy и правил |

Первый запрос сразу после перезапуска Smart DNS опередил открытие сокета. Сценарий вернул конфигурацию этапа проверки, после чего публикация прошла с ожиданием готовности. Весь VPS не перезагружался. Вход в аккаунты, запросы моделей и полноценная работа Antigravity из IDE требуют проверки в пользовательских сессиях.

## Журналы, обновление и откат

```bash
systemctl is-active netbridge-ingress netbridge-caddy netbridge-smartdns netbridge-dns-cache
systemctl is-enabled netbridge-ingress netbridge-caddy netbridge-smartdns netbridge-dns-cache
journalctl -u netbridge-ingress -u netbridge-caddy -u netbridge-smartdns -u netbridge-dns-cache --since today --no-pager
dig @127.0.0.1 -p 18054 example.com A
```

Бинарники находятся в `/opt/netbridge-smartdns`. HAProxy и liblua извлечены из подписанных пакетов Ubuntu в выделенный каталог. Обновляйте их из проверенных пакетов Ubuntu с проверкой зависимостей. Для Caddy и dnsproxy сверяйте SHA-256 релизных архивов. Перед заменой каждого бинарника сохраните предыдущий, запустите соответствующий валидатор и повторите тест DoH. Ключи Caddy и файл CIDR храните отдельно от публичного репозитория.

Перед развёртыванием сохраните снимок исходных конфигураций, прав, версий, хэшей, служб и файрвола в закрытый каталог (например, `/var/backups/netbridge-smartdns.<backup-id>`). Для мягкого отката очистите поля `ipv4` и `ipv6` в правилах, перезагрузите их и проверьте обычные DNS-ответы. Верните DNS Windows и дождитесь истечения TTL.

Для полного удаления отключите и остановите только `netbridge-ingress`, `netbridge-caddy`, `netbridge-smartdns` и `netbridge-dns-cache`. Затем удалите четыре одноимённых unit-файла из `/etc/systemd/system`, выполните `systemctl daemon-reload` и по необходимости удалите каталоги `/opt/netbridge-smartdns`, `/etc/netbridge-smartdns`, `/var/lib/netbridge-doh` и временные staging-каталоги. При использовании dynamic user systemd может хранить состояние Caddy в `/var/lib/private/netbridge-doh`. Сохраните закрытый резервный снимок. Управление DNS-зоной остаётся у регистратора.
