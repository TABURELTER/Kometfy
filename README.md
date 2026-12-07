<div align="center">

<img src=".github/assets/logo.png" width="88" alt="">

# Kometfy

**Обход замедления YouTube, Discord и Telegram и бесплатный WARP для заблокированных сайтов. Без регистрации, прямо на устройстве.**

[![Релиз](https://img.shields.io/github/v/release/TABURELTER/Kometfy?label=%D1%80%D0%B5%D0%BB%D0%B8%D0%B7&color=a3e635)](https://github.com/TABURELTER/Kometfy/releases/latest)
[![Лицензия ядра](https://img.shields.io/badge/%D1%8F%D0%B4%D1%80%D0%BE-GPL--3.0-4f86ff)](LICENSE)
[![Платформы](https://img.shields.io/badge/Windows%20%C2%B7%20macOS%20%C2%B7%20Android-1b232e)](https://kometfy.com/#download)
<br>
[![Тесты](https://github.com/TABURELTER/Kometfy/actions/workflows/ci.yml/badge.svg)](https://github.com/TABURELTER/Kometfy/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TABURELTER/Kometfy/actions/workflows/codeql.yml/badge.svg)](https://github.com/TABURELTER/Kometfy/actions/workflows/codeql.yml)
[![Зависимости и секреты](https://github.com/TABURELTER/Kometfy/actions/workflows/security.yml/badge.svg)](https://github.com/TABURELTER/Kometfy/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/TABURELTER/Kometfy/badge)](https://scorecard.dev/viewer/?uri=github.com/TABURELTER/Kometfy)

[Скачать](https://kometfy.com/#download) · [Сайт](https://kometfy.com) · [Канал в Telegram](https://t.me/Kometfy) · [Релизы](https://github.com/TABURELTER/Kometfy/releases) · [English](#english)

<br>

<img src=".github/assets/hero.jpg" alt="Kometfy: кнопка включения, через которую проходит свет, и обход YouTube, Discord и Telegram на телефоне" width="880">

</div>

## Скачать

| | Требования | |
|---|---|---|
| **Windows** | Windows 10 и 11, 64 бит | [Установщик](https://kometfy.com/download/windows) |
| **macOS** | macOS 13 и новее, Apple Silicon | [Образ DMG](https://kometfy.com/download/macos) |
| **Android** | Android 8 и новее | [Файл APK](https://kometfy.com/download/android) |

Все версии и что в них изменилось: [релизы](https://github.com/TABURELTER/Kometfy/releases). Новые версии приложение
находит само и ставит только файл с подписью проекта.

## Режимы

| | Нужно | Что происходит |
|---|---|---|
| **Бесплатно: Zapret** | ничего | Обход замедления YouTube и Discord идёт на вашем устройстве, без лимита: Zapret 2 на Windows, byedpi на Android и macOS. Ускоритель Telegram, блокировка рекламы, DNS для игр. IP остаётся вашим. |
| **Бесплатно: WARP** | ничего | Заблокированные зарубежные сайты идут через Cloudflare WARP, российские сайты, банки, игры и домашняя сеть — напрямую. 500 МБ в день, сброс в 00:00 по Москве; потом WARP не отключается, а работает на 800 кбит/с. |
| **Умный** | ключ VPN или Kometfy PRO | Заблокированное идёт через VPN, банки, госуслуги и остальные сайты напрямую. |
| **Весь VPN** | ключ VPN или Kometfy PRO | Весь трафик через сервер. |

Движок бесплатного режима переключается прямо на главном экране. За каждый включённый переключатель анонимной статистики
WARP даёт ещё 100 МБ в день.

**Kometfy PRO** открывает WARP в режимах «Умный» и «Весь VPN», в профилях и цепочках, двойной WARP (WARP внутри WARP) и
выбор точки выхода. PRO и дополнительный трафик WARP дают промокоды; несколько кодов складываются.

Kometfy не продаёт серверов. Он понимает ссылки и ключи `vless://`, `vmess://`, `trojan://`, `ss://`,
`hysteria2://`, `tuic://`, `anytls://`, конфиги WireGuard и AmneziaWG, подписки Clash и показывает остаток трафика и срок
подписки.

**Ссылки `kometfy://`.** Ключ, подписку или промокод можно отдать одной ссылкой: приложение откроется и спросит, добавить ли
их. Telegram не делает свои схемы кликабельными, поэтому в постах ссылка идёт через веб-страницу
Kometfy с кодом после `#`: эта часть не уходит на сервер, страница передаёт её приложению.

<table>
  <tr>
    <td width="33%"><img src=".github/assets/home-on.webp" alt="Главный экран: защита активна"></td>
    <td width="33%"><img src=".github/assets/servers.webp" alt="Серверы подписки с пингом"></td>
    <td width="33%"><img src=".github/assets/tools.webp" alt="Инструменты: ускорители и обход"></td>
  </tr>
</table>

## Что здесь открыто

Kometfy состоит из закрытого интерфейса и открытого сетевого ядра. В этом репозитории ядро: ссылки и подписки, запуск
сетевых движков, TUN, обход DPI, мост Telegram и всё, что уходит на сервер Kometfy. Его можно прочитать и собрать самому.
Модуль WARP (аккаунты, квота, ограничение скорости) и прокси Zapret 2 входят в закрытую часть приложения.

```mermaid
flowchart LR
  ui["Интерфейс Kometfy<br>(закрыт)"] --> core["Ядро prism-connect<br>(открыто, GPL-3.0)"]
  ui --> warp["WARP и Zapret 2<br>(закрыты)"]
  core --> engines["mihomo, Xray"]
  core --> dpi["Zapret, byedpi"]
  core --> tg["Мост Telegram"]
  core -. "только с вашего согласия" .-> srv[("Сервер Kometfy")]
```

| Что | Где |
|---|---|
| Ссылки, ключи и подписки | [`links.rs`](crates/prism-connect/src/links.rs), [`subscription.rs`](crates/prism-connect/src/subscription.rs), [`profiles.rs`](crates/prism-connect/src/profiles.rs) |
| Конфиг и запуск [mihomo](https://github.com/MetaCubeX/mihomo) и Xray, проверка скачанного ядра по SHA-256 | [`config.rs`](crates/prism-connect/src/config.rs), [`mihomo.rs`](crates/prism-connect/src/mihomo.rs), [`coredl.rs`](crates/prism-connect/src/coredl.rs) |
| TUN и системный прокси, возврат настроек после сбоя | [`sysproxy.rs`](crates/prism-connect/src/sysproxy.rs), [`proxy_recovery_model.rs`](crates/prism-connect/src/proxy_recovery_model.rs) |
| Обход DPI без VPN и подбор стратегии | [`zapret.rs`](crates/prism-connect/src/zapret.rs), [`byedpi.rs`](crates/prism-connect/src/byedpi.rs), [`dpi.rs`](crates/prism-connect/src/dpi.rs), [`third_party/byedpi`](third_party/byedpi) |
| Ускоритель Telegram: локальный MTProto-мост к веб-шлюзам Telegram | [`tgbridge.rs`](crates/prism-connect/src/tgbridge.rs) |
| Сетевой помощник macOS, который доверяет только приложению с подписью Kometfy | [`app/src-tauri/macos`](app/src-tauri/macos) |
| Всё, что уходит на сервер Kometfy, и при каком согласии | [`remote.rs`](crates/prism-connect/src/remote.rs), [`probes.rs`](crates/prism-connect/src/probes.rs), [`metrics.rs`](crates/prism-connect/src/metrics.rs) |

## Конфиденциальность

- До первого экрана с вопросами приложение ничего не отправляет. Каждый вид данных включается отдельно, и всё это
  можно выключить в настройках.
- Kometfy не отправляет и не хранит ваш IP-адрес, серверы, открытые сайты, ключи и ссылки на подписки.
- Адрес сервера Kometfy ядру передаёт сборка приложения при запуске ([`builtin.rs`](crates/prism-connect/src/builtin.rs)).
  В открытом ядре его нет, поэтому ядро, собранное отсюда, ни с каким сервером не связывается.

Что именно отправляется и зачем: [docs/PRIVACY.md](docs/PRIVACY.md). Уязвимость: [SECURITY.md](SECURITY.md).

## Проверить самому

Нужен Rust stable. Ядро собирается для Windows, macOS и Android (`aarch64-linux-android`).

```sh
git clone https://github.com/TABURELTER/Kometfy
cd Kometfy
cargo test -p prism-connect --lib
```

Каждый установщик в релизах подписан ключом проекта, им же приложение проверяет обновления. Файл `.sig` рядом с
установщиком — подпись [minisign](https://jedisct1.github.io/minisign/) в base64:

```sh
base64 -d Kometfy_1.0.0_x64-setup.exe.sig > setup.minisig
minisign -Vm Kometfy_1.0.0_x64-setup.exe -x setup.minisig -P RWRPHHvqa8knM07dYob66FrtMB9xtznFHRKoGvO/59QL2AXA0qj3HDeD
```

### Автоматические проверки

- **CodeQL** ищет уязвимости в ядре (Rust), в byedpi (C) и в самих workflow — на каждое изменение и раз в неделю.
- **cargo audit** и **cargo deny** сверяют зависимости с базой уязвимостей RustSec; исключения объяснены в
  [`deny.toml`](deny.toml).
- **gitleaks** ищет ключи и пароли во всей истории репозитория.
- **OpenSSF Scorecard** оценивает практики безопасности проекта; **Dependabot** присылает обновления зависимостей.
- Каждый релиз проверяется антивирусом **ClamAV** и движками **VirusTotal**
  ([`release-scan.yml`](.github/workflows/release-scan.yml)), рядом публикуются SHA-256 файлов.

## Связь

- Новости и новые версии: канал [t.me/Kometfy](https://t.me/Kometfy).
- Написать автору: [@TABURELTER](https://t.me/TABURELTER) в Telegram.
- Ошибки и идеи: [Issues](https://github.com/TABURELTER/Kometfy/issues/new/choose). Уязвимости: закрытым сообщением,
  как в [SECURITY.md](SECURITY.md).

## Лицензия

Ядро: [GPL-3.0-only](LICENSE). Сторонние компоненты и их лицензии: [NOTICE.md](NOTICE.md). Как предложить изменение:
[CONTRIBUTING.md](CONTRIBUTING.md). Интерфейс приложения закрыт.

---

## English

**Kometfy gets YouTube, Discord and Telegram past throttling, free, with no sign-up, right on your device.**

Kometfy is an app for Windows 10/11, macOS 13+ on Apple Silicon and Android 8+
([download](https://kometfy.com/#download)). Its modes:

- **Free: Zapret** needs nothing. Unlimited DPI bypass runs on the device (Zapret 2 on Windows, byedpi on Android and
  macOS), with a Telegram accelerator and ad blocking. Your IP stays yours.
- **Free: WARP** needs nothing. Blocked foreign sites go through Cloudflare WARP, Russian sites stay direct. 500 MB a
  day, reset at 00:00 Moscow time; after that WARP stays on at 800 kbps.
- **Smart** needs a VPN key from your provider or Kometfy PRO. Blocked services go through the VPN, everything else
  goes direct.
- **Full VPN** sends all traffic through the server.

Kometfy sells no servers. A `kometfy://` link adds a key, a subscription or a promo code after you confirm it.

This repository holds the app's network core, `crates/prism-connect`, under GPL-3.0: everything the app does with your
traffic. The core covers:

- share links and subscriptions;
- the mihomo and Xray cores, checked against their published SHA-256;
- TUN and the system proxy;
- DPI bypass;
- the Telegram bridge;
- the macOS network helper;
- in `remote.rs` and `probes.rs`, everything the app sends to Kometfy's server and under which consent.

The WARP module (accounts, quota, throttling) and the Zapret 2 proxy are part of the closed app.

Nothing is sent before the welcome screen asks, and every kind of data has its own switch. The server's address comes
from the app build at start (`builtin.rs`), so a core built from here talks to no server.

Build and test with Rust stable: `cargo test -p prism-connect --lib`. Every installer is signed with the project's
minisign key (above), the same key the app checks updates with.

News: [t.me/Kometfy](https://t.me/Kometfy). The author: [@TABURELTER](https://t.me/TABURELTER) on Telegram.

## Star History

<a href="https://www.star-history.com/?repos=taburelter%2Fkometfy&type=date&legend=top-right">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=taburelter/kometfy&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=taburelter/kometfy&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=taburelter/kometfy&type=date&legend=top-left" />
 </picture>
</a>

License: [GPL-3.0-only](LICENSE). Third-party notices are in [NOTICE.md](NOTICE.md), contributions go as in
[CONTRIBUTING.md](CONTRIBUTING.md). The app's interface is closed.
