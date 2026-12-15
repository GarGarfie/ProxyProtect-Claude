<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh.svg" alt="简体中文" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en.svg" alt="English" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru-active.svg" alt="Русский (текущий язык)" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Сетевая защита и диагностика для Claude Desktop и Claude Code / CLI</h1>

<p align="center">Служба защиты поддерживает v2rayN, семейство Clash / Mihomo, универсальный sing-box, любой локальный прокси и виртуальные VPN-адаптеры, приостанавливая доступ Claude к сети при обрыве прокси, переходе в режим DIRECT или отключении VPN-интерфейса.</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v1.1.0"></a>
</p>

<p align="center">
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#основные-возможности">Возможности</a> ·
  <a href="#поддержка-и-границы-защиты">Поддержка</a> ·
  <a href="#командная-строка">CLI</a> ·
  <a href="#примечания-и-отказ-от-ответственности">Справка</a> ·
  <a href="#динамика-звёзд-на-github">Динамика звёзд</a>
</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe"><img src="docs/readme/download-ru.svg" alt="Скачать установщик для Windows x64"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe.sha256">SHA-256 установщика</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip">Портативный ZIP</a> (<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip.sha256">SHA-256</a>) ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0">Описание выпуска</a> ·
  <a href="docs/TestReport.md">Отчёт о тестировании (на китайском)</a>
</p>

## Быстрый старт

1. **Установите или запустите портативно**
   - **Установщик (рекомендуется):** скачайте и запустите `ProxyProtect-Claude-Setup-1.1.0-win-x64.exe`. Мастер автоматически настроит службу защиты и добавит стандартное удаление в «Параметры Windows → Приложения».
   - **Портативная версия:** распакуйте `ProxyProtect-Claude-1.1.0-win-x64.zip` и запустите `app\ProxyProtect-Claude.exe` (на вкладке «Обзор» есть кнопка «Установить службу» в один клик).
2. **Определите или выберите прокси:** при первом запуске программа автоматически ищет активные прокси; также можно нажать **«Автоопределение прокси»** в разделе «Прокси» или выбрать один из 5 режимов вручную.
3. **Проверьте статус и запустите:** когда на панели загорится зелёный статус **«Защищено»**, нажмите «Запустить», «Claude Code» или «Браузер» в правом верхнем углу.

Интерфейс поддерживает **Русский, English и 简体中文** (автоопределение языка Windows и переключение в «Настройках» без перезапуска), все настройки сохраняются автоматически. Без установленной службы доступна только диагностика без блокировки прямых соединений.

![Предпросмотр главной панели](docs/dashboard.png)

Панель автоматически меняет иллюстрацию и подсказки в зависимости от состояния защиты; все изображения загружаются локально.

## Основные возможности

- **Блокировка прямого выхода на уровне ядра:** правила брандмауэра Windows (WFP) удерживают Claude Desktop (включая вспомогательные процессы) и подписанный Claude Code в выделенном локальном туннеле, автоматически перекрывая сеть при обрыве прокси, переходе в DIRECT, смене Wi-Fi/сети или выходе из сна. Доступны ранняя защита загрузки, сохранение блокировки после выхода и синхронизация официальной политики прокси Desktop.
- **Защита Claude Code / CLI и локальных MCP:** автоматически находит копии `claude.exe` из всех источников и автономно проверяет подпись `Anthropic, PBC`, позволяя в один клик перейти к проблемным копиям и подсказкам по исправлению. Встроены обёртка PowerShell, двойной Hook-шлюз, синхронизация переменных IDE и выборочный адресный прокси для локальных MCP с полным откатом.
- **Панель мониторинга и 21 сетевая проверка:** компактная боковая панель из 5 разделов (**Обзор / Прокси / Диагностика / Журнал / Настройки**). На главной странице видны регион выхода, IP/провайдер, защищённые компоненты, активные TCP-соединения, журнал перехватов ядра и риски утечек; в «Диагностике» доступны локальные проверки, проверка канала (включая STUN/WebRTC и прямой IPv6) и углублённая проверка сети (сверка выхода, проверка MITM и автоматическое отключение при нарушении политики выхода).
- **Утилиты против утечек:** встроенный изолированный «Браузер» для входа (отключены QUIC, непроксированный WebRTC и расширения), очистка остаточных процессов в один клик, безопасная очистка следов входа Desktop с предпросмотром и автопроверка обновлений.

## Поддержка и границы защиты

| Режим | Поддерживаемые клиенты | Уровень изоляции |
| --- | --- | --- |
| **v2rayN** | v2rayN (ядра sing-box / Xray) | Уровень узла: разрешены только IP и порт выбранного узла |
| **Семейство Clash / Mihomo** | Clash Verge Rev, Mihomo Party, FlClash, Nyanpasu и др. | Уровень узла: отслеживает выбранную группу или GLOBAL |
| **Ядро sing-box** | Hiddify, NekoBox, Karing и автономный sing-box | Уровень узла: чтение локальной конфигурации и API |
| **Локальный прокси** | Любой локальный HTTP / SOCKS5-клиент | Уровень порта: доступ только к указанному порту с проверкой процесса |
| **VPN-адаптер (TUN)** | WireGuard, OpenVPN, Tailscale и другие VPN с виртуальным адаптером | Kill-Switch адаптера: исходящий трафик только через выбранный VPN |

Точные режимы уровня узла поддерживают протоколы Shadowsocks, VLESS (включая Reality), Trojan, VMess, Hysteria2 и TUIC.

- **Под защитой:** Claude Desktop (версия из Microsoft Store и официальный автономный установщик, включая вспомогательные процессы и хостовый `cowork-svc.exe`) и подписанный `Anthropic, PBC` файл `claude.exe`.
- **Вне попроцессного WFP:** обычные внешние браузеры, Linux-ВМ Cowork и сторонние локальные MCP-процессы (для отдельных MCP можно включить адресный прокси в «Настройках» или глобальный TUN в прокси-клиенте).

## Командная строка

Запускайте `ppc.exe` из папки `app` (для сетевых проверок нужен активный канал в приложении и флаг `--allow-network`):

~~~powershell
.\ppc.exe --check local                 # Быстрая локальная проверка (офлайн)
.\ppc.exe --check deep --allow-network  # Углублённая сетевая проверка
.\ppc.exe claude [аргументы...]         # Запуск Claude Code через защищённый канал
.\ppc.exe --hook-gate                   # Проверка Hook-шлюза (блокировка при сбое канала)
.\ppc.exe --browser                     # Открыть изолированный браузер входа
.\ppc.exe --clean-orphans               # Очистить остаточные процессы
.\ppc.exe --install-shell               # Установить обёртку PowerShell
.\ppc.exe --install-hook                # Установить двойной Hook-шлюз Claude Code
.\ppc.exe --install-ide-env             # Синхронизировать переменные среды для IDE
.\ppc.exe --rules clash|singbox|v2rayn  # Экспорт правил прокси (--help — все команды)
~~~

## Примечания и отказ от ответственности

- **Проверка и удаление:** после первой установки или обновления Claude Desktop следуйте [руководству по проверке](docs/Verification.md) (результаты тестов на реальной системе см. в [отчёте о тестировании](docs/TestReport.md)). Удалить программу можно через «Параметры Windows → Приложения» или запустив `Uninstall.ps1` от имени администратора (настройки и журнал сохраняются).
- **Отказ от ответственности:** это независимый проект, не связанный с Anthropic. Инструмент снижает риск случайных прямых подключений, но не гарантирует статус аккаунта; соблюдайте применимые правила и условия использования сервиса.

## Лицензия

Собственный исходный код ProxyProtect-Claude распространяется под [лицензией MIT](LICENSE). Сторонние компоненты в составе дистрибутива (включая `sing-box` под лицензией GPL-3.0, среду выполнения .NET и др.) сохраняют свои исходные лицензии; подробности см. в [docs/ThirdParty.md](docs/ThirdParty.md) и каталоге [licenses/](licenses/).

## Динамика звёзд на GitHub

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="Количество звёзд ProxyProtect-Claude на GitHub по датам" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
