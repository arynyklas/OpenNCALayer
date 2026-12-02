# Политика конфиденциальности / Privacy Policy

OpenNCALayer (приложение рабочего стола, командная строка `oncl`, HTTP-сервис `oncl-server` и расширение браузера) **не собирает телеметрию, аналитику и персональные данные** на серверы проекта. Программа не передаёт данные по сети без запроса пользователя или предусмотренной операции (проверка сертификатов, метка времени, обновления, разрешённые действия плагинов).

## Что остаётся на устройстве

- **Ключи, пароли и PIN-коды:** читаются локально и никогда не отправляются проекту. Пароли файловых хранилищ и PIN-коды носителей не сохраняются на диск.
- **Каталог данных приложения:** хранит только локальные настройки (`settings.json`), локальные TLS-сертификаты (`tls/`), журналы работы (`logs/`), кэш CRL (`crl/`), установленные плагины (`plugins/`) и случайный локальный идентификатор установки (`install_id`), который используется исключительно на самом устройстве для расчёта процента раскатки обновлений и никуда не передаётся.

## Внешние сетевые запросы

1. **Сервисы PKI НУЦ РК (OCSP, CRL, TSP):** при проверке сертификата или постановке метки времени программа обращается к адресам из сертификата или запроса сайта (например, `ocsp.pki.gov.kz`, `crl.root.gov.kz`, `tsp.pki.gov.kz`). Передаются только стандартные данные протокола (идентификатор сертификата `CertID`, хеш данных для TSP — не сам документ).
2. **Обновления и каталог плагинов:** если автообновление включено или пользователь запустил проверку вручную, программа загружает подписанный индекс с `https://arynyklas.github.io/OpenNCALayer/` и пакеты с `https://github.com/arynyklas/OpenNCALayer/releases`. Эти ресурсы размещены на инфраструктуре GitHub, Inc. и подчиняются политике конфиденциальности GitHub (стандартные технические логи HTTP-запросов).
3. **Плагины:** каждый сторонний плагин исполняется в песочнице WebAssembly и может обращаться по сети только к префиксам адресов, явно показанным пользователю при установке и подтверждённым им.

## Расширение браузера OpenNCALayer

Расширение запрашивает доступ ко всем сайтам (`<all_urls>`) и `nativeMessaging` только для перехвата локальных подключений `WebSocket` к `127.0.0.1`, `localhost` и `[::1]` на портах `13579–13679` на любых сайтах (государственных, банковских, внутренних корпоративных) и передачи их локальному процессу `nmhost` на том же компьютере.

- Расширение **не читает и не передаёт** содержимое веб-страниц, файлы cookie, историю просмотров или вводимые формы.
- Единственный контекст, передаваемый локальному демону, — `Origin` страницы (как стандартный заголовок `Origin` у `WebSocket`).

---

## English summary

OpenNCALayer (desktop app, `oncl` CLI, `oncl-server`, and browser extension) **does not collect telemetry, analytics, or personal data** on project servers, and does not transfer information to other networked systems unless specifically requested by the user or required by an explicit operation:

- **Local only:** Private keys, passwords, and PINs are processed locally and are never sent to the project. The local data directory stores only configuration, local TLS certificates, local diagnostic logs, CRL cache, installed plugins, and a random local installation ID used solely on-device for update rollout bucketing (never transmitted).
- **NCA RK PKI (OCSP, CRL, TSP):** When checking certificates or requesting timestamps, the program contacts URLs from the certificate or website request with standard protocol payloads (certificate ID, document hash for TSP — never the document itself).
- **Updates & plugin catalog:** When enabled or triggered manually, the program fetches signed update/TUF metadata from GitHub Pages (`arynyklas.github.io/OpenNCALayer/`) and release packages from GitHub Releases (`github.com/arynyklas/OpenNCALayer/releases`), hosted by GitHub, Inc. under GitHub's standard server logging.
- **Plugins:** Sandboxed WebAssembly plugins can only contact URL prefixes explicitly shown and approved by the user during installation.
- **Browser extension:** Requests `<all_urls>` and `nativeMessaging` solely to intercept local `WebSocket` connections to `127.0.0.1`, `localhost`, and `[::1]` on ports `13579–13679` and relay them to the local `nmhost` process on the same machine. Page contents, cookies, and browsing history are never read or transmitted.

Questions regarding privacy can be raised in [GitHub Issues](https://github.com/arynyklas/OpenNCALayer/issues).
