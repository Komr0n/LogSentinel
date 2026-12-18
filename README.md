# LogSentinel

**LogSentinel** — локальная программа для анализа журналов безопасности. Она собирает выбранные записи из файлов или системных журналов, приводит их к общему формату, ищет известные подозрительные последовательности, сохраняет события и сигналы в SQLite и позволяет просматривать или экспортировать результаты.

Журналы обрабатываются на компьютере пользователя. Программа не отправляет их в облако, не требует SIEM и не выполняет команды, найденные в журнале. Сигнал означает «проверьте это событие», а не «атака подтверждена».

## Для чего нужна программа

Системные журналы содержат записи об успешных и неудачных входах, работе `sudo`, изменениях конфигурации и системных ошибках. Вручную искать среди них повторяющиеся или связанные записи трудно. LogSentinel автоматизирует первичную сортировку:

1. Вы читаете файл журнала или выбираете системный источник.
2. LogSentinel нормализует важные поля: время, тип события, имя пользователя, IP и источник.
3. Аналитический движок применяет правила к событиям и коротким последовательностям.
4. События и сигналы сохраняются в локальную базу SQLite.
5. Вы просматриваете результаты, фильтруете их или выгружаете в JSON/CSV.

Программа рассчитана на разработчиков, студентов и системных администраторов, которым нужен небольшой автономный анализатор для лаборатории, проверки подготовленных журналов или первичного обзора машины. Это не антивирус, не EDR и не замена полноценному SIEM.

## Что обнаруживается

| Правило | Что означает сигнал |
| --- | --- |
| AUTH-001 | Пять или более неудачных входов с одного IP в пределах настроенного временного окна. |
| AUTH-002 | Успешный вход после серии неудачных попыток для того же IP и пользователя. |
| AUTH-003 | Неудачные входы с одного IP для нескольких имён пользователей. |
| AUTH-004 | Успешный прямой вход в учётную запись `root`. |
| AUTH-005 | В журнале обнаружена команда `sudo`; проверьте, была ли она ожидаемой. |
| WIN-001 | В Windows Security найдено событие неудачного входа 4625. |
| WIN-002 | В Windows Security найдено событие успешного входа 4624. |
| WIN-003 | Windows сообщает об удалённом интерактивном входе (тип 10); проверьте учётную запись и IP. |
| WIN-004 | Создана или удалена учётная запись Windows (4720/4726). |
| WIN-005 | Изменён состав группы безопасности (4732/4733). |
| WIN-006 | Очищен журнал Windows Security (1102). |
| WIN-007 | Входу назначены особые привилегии (4672); возможны штатные срабатывания. |
| WIN-008 | Установлена служба Windows (4697). |
| SYS-001 | В строке журнала найден известный маркер изменения параметров безопасности. |

Порог AUTH-001/AUTH-002 по умолчанию — 5 событий за 300 секунд. Его можно изменить в `config/config.toml`. Правила являются эвристиками: ошибочный пароль, фоновые службы и административная работа могут создавать сигналы без атаки. WIN-003/WIN-008 — сигналы для проверки контекста, а не доказательство атаки. Общие события Windows System собираются и сохраняются, но отдельного набора правил для них пока нет.

## Поддерживаемые источники и форматы

- **Linux auth-файлы:** `/var/log/auth.log` (Debian/Ubuntu) и `/var/log/secure` (Fedora/RHEL).
- **Linux systemd journal:** поток JSON от `journalctl`.
- **Windows Security:** события 4624, 4625, 4672, 4697, 4720, 4726, 4732, 4733 и 1102 через Windows PowerShell `Get-WinEvent`.
- **Windows System:** последние до 10 000 записей уровней Critical, Error и Warning.
- **Файлы:** традиционные syslog/auth строки, нормализованный JSON Lines (`.jsonl`, `.ndjson`) и CSV экспорт Windows (`.csv`). CSV может содержать `TimeCreated`, `EventID` или `Id`, `TargetUserName`, `IpAddress` и необязательно `RecordId`. Если полей пользователя/IP нет, парсер пытается извлечь их из текста `Message`.

Windows Security может требовать PowerShell, запущенный с правами администратора. Аудит входов нужен для событий 4624/4625. Live-запрос ограничен последними 100 000 событиями; укажите временной диапазон, чтобы ограничить выборку. Linux journal и файлы системных журналов могут требовать членства в группе с правом чтения журнала. Для подготовленных файлов права администратора не нужны.

## Требования

- Windows 10/11 с Windows PowerShell 5.1 или Linux с Python 3.12+.
- Python 3.12 или новее.
- Rust stable нужен только для Rust-движка. Без собранного бинарника режим `auto` использует Python-реализацию.
- На Linux источник `linux-journal` требует `journalctl` и systemd journal.
- Внешние Python-библиотеки для работы программы не нужны; `pip install -e .` использует `setuptools` как сборочный инструмент.

## Установка на Windows

Откройте PowerShell в каталоге проекта. Если проект ещё не загружен:

```powershell
git clone https://github.com/Komr0n/LogSentinel.git
Set-Location LogSentinel
```

Проверьте Python:

```powershell
py -3.12 --version
```

Создайте виртуальное окружение и установите CLI:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip setuptools
.\.venv\Scripts\python.exe -m pip install -e .
```

Соберите Rust-движок (необязательно, но рекомендуется):

```powershell
cargo build --release --locked --manifest-path engine-rust/Cargo.toml
```

Проверьте установку:

```powershell
.\.venv\Scripts\logsentinel.exe --version
.\.venv\Scripts\logsentinel.exe --help
```

Если Rust не установлен или его не нужно собирать, команды будут работать через Python-движок. После установки можно вызывать `logsentinel` в активном виртуальном окружении; без активации используйте путь `.\.venv\Scripts\logsentinel.exe`.

## Установка на Linux

На Ubuntu/Debian установите Python и инструменты окружения; Rust нужен только для Rust-движка:

```bash
sudo apt update
sudo apt install python3 python3-tk python3-venv python3-pip
# Необязательно: установите rustup и stable Rust с официального сайта Rust.
```

Загрузите проект и установите его в виртуальное окружение:

```bash
git clone https://github.com/Komr0n/LogSentinel.git
cd LogSentinel
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip setuptools
python -m pip install -e .
```

Необязательная сборка Rust и проверка CLI:

```bash
cargo build --release --locked --manifest-path engine-rust/Cargo.toml
logsentinel --version
logsentinel --help
```

## Запуск из исходников без установки

Это удобно для разработки или если `pip` не может загрузить сборочные инструменты.

Windows PowerShell:

```powershell
$env:PYTHONPATH = 'app'
python -m logsentinel.cli --help
```

Linux:

```bash
PYTHONPATH=app python3 -m logsentinel.cli --help
```

Запуск из исходников требует находиться в корневом каталоге проекта. Если Rust бинарник собран, `--engine auto` найдёт его в `engine-rust/target`; иначе будет выбран Python.

## Быстрый старт

Проверьте пример Linux журнала:

```powershell
logsentinel scan --file .\tests\fixtures\linux\auth.log
```

Linux/macOS shell:

```bash
logsentinel scan --file ./tests/fixtures/linux/auth.log
```

Ожидаемо появятся события и тестовые AUTH-сигналы. Пример синтетический: IP-адреса взяты из диапазона документации и не относятся к реальным компьютерам.

## Использование на Windows

### Сканирование живых журналов

Откройте PowerShell. Для Security запустите PowerShell от имени администратора, затем выполните:

```powershell
logsentinel scan --source windows-security
logsentinel scan --source windows-system
```

Или без установленной команды:

```powershell
$env:PYTHONPATH = 'app'
python -m logsentinel.cli scan --source windows-security
python -m logsentinel.cli scan --source windows-system
```

Если Security-сканирование завершилось с нулём событий, это значит, что запрос не получил записей 4624/4625. Проверьте, что журнал Security читается, и посмотрите аудит входов:

```powershell
Get-WinEvent -LogName Security -MaxEvents 5 |
  Select-Object Id, RecordId, TimeCreated

auditpol /get /subcategory:"Logon"
```

Если первая команда выдаёт `Access is denied`, текущая консоль не имеет прав на чтение журнала. Если события есть, но аудит `Logon` выключен или журнал не содержит 4624/4625, сначала включите нужную политику аудита согласно правилам вашей организации. LogSentinel сам настройки аудита не меняет.

### Анализ CSV экспорта Windows

Если прямое чтение журнала недоступно, экспортируйте выбранные события в CSV из консоли с правами чтения:

```powershell
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625,4672,4697,4720,4726,4732,4733,1102 } -MaxEvents 10000 |
  ForEach-Object {
    $data = @{}
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object {
      $data[$_.Name] = [string]$_.'#text'
    }
    [pscustomobject]@{
      TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
      EventID = $_.Id
      RecordId = $_.RecordId
      TargetUserName = $data['TargetUserName']
      SubjectUserName = $data['SubjectUserName']
      IpAddress = $data['IpAddress']
      LogonType = $data['LogonType']
      GroupName = $data['GroupName']
      ServiceName = $data['ServiceName']
    }
  } | Export-Csv -NoTypeInformation -Encoding UTF8 .\security.csv
```

Затем импортируйте CSV:

```powershell
logsentinel scan --file .\security.csv
```

Можно проверить импорт на синтетическом CSV в репозитории:

```powershell
logsentinel scan --file .\tests\fixtures\windows\security.csv --engine rust
```

## Использование на Linux

Анализ конкретного файла не требует root:

```bash
logsentinel scan --file /path/to/auth.log
```

Автоматический выбор `/var/log/auth.log`, затем `/var/log/secure`:

```bash
logsentinel scan --source linux-auth
```

Чтение systemd journal:

```bash
logsentinel scan --source linux-journal
```

Если журнал недоступен обычному пользователю, запустите команду с правами, разрешёнными администратором системы, или экспортируйте нужный журнал в файл и анализируйте этот файл. Программа не изменяет настройки Linux и не включает аудит автоматически.

## Графический интерфейс

LogSentinel поставляется с лёгким настольным окном на Tkinter (входит в стандартную библиотеку Python). Окно показывает количество событий и сигналов, последние находки, риск, правило, пользователя, IP и время. Двойной щелчок по строке открывает подробности. Есть поиск, фильтры по риску/статусу, а также действия «проверен», «игнорировать» и «снова открыть». Можно выбрать временной диапазон, системный источник или файл журнала; долгий скан можно отменить, а счётчик показывает число обработанных событий. Сигналы выгружаются в JSON/CSV. Сканирование и экспорт выполняются в фоне.

Список источников формируется по операционной системе: на Windows показываются только Windows Security/System, на Linux — auth-файл и systemd journal. Файлы `.log`, `.txt`, `.csv`, `.jsonl` и `.ndjson` доступны в обеих системах.

Запуск установленной версии:

Windows PowerShell:

```powershell
.\.venv\Scripts\logsentinel-gui.exe
```

Linux:

```bash
logsentinel-gui
```

Без установки из каталога проекта:

```powershell
$env:PYTHONPATH = 'app'
python -m logsentinel.gui
```

Linux без установки из каталога проекта:

```bash
PYTHONPATH=app python3 -m logsentinel.gui
```

Готовые пакеты собираются workflow `desktop packages` в GitHub Actions. В его последнем успешном запуске скачайте `LogSentinel-Windows-installer` (Setup `.exe`) или `LogSentinel-Linux-deb` (`.deb`) в разделе Artifacts. Windows Setup создаёт ярлык LogSentinel; на Ubuntu/Debian установите скачанный пакет командой `sudo apt install ./LogSentinel-0.1.0-linux-amd64.deb` (имя файла зависит от архитектуры). Готовые пакеты не требуют отдельной установки Python.

На Windows приложение при старте запрашивает повышение прав штатным диалогом UAC, чтобы получить доступ к системному Security журналу. Подтверждение UAC нельзя отключить или обойти: Windows всегда оставляет пользователю контроль над повышением. Если пользователь отменит запрос, GUI откроется с обычными правами; импорт подготовленных файлов останется доступен, а Security-журнал потребует повторного запуска с подтверждением UAC. Само приложение никогда не включает аудит и не меняет политику безопасности.

На Linux GUI не запускается от root автоматически. Файлы анализируются с правами текущего пользователя. Для `journalctl` может потребоваться разрешение на чтение системного журнала; в таком случае используйте доступный файл или настройте права чтения средствами вашей системы.

GUI хранит свою базу в каталоге данных пользователя:

- Windows: `%LOCALAPPDATA%\LogSentinel\logsentinel.db`.
- Linux: `$XDG_DATA_HOME/LogSentinel/logsentinel.db`, либо `~/.local/share/LogSentinel/logsentinel.db`.

CLI и GUI используют одну и ту же базу по умолчанию. Выбор базы в GUI запоминается для CLI в `database-path.txt` рядом с базой пользователя. Переменная `LOGSENTINEL_DATABASE` или CLI-параметр `--database` может переопределить путь.

## Команды CLI

Глобальные `--database` и `--config` ставятся **до** подкоманды:

```text
logsentinel [--database PATH] [--config PATH] COMMAND
```

- `scan --file PATH` — разобрать файл по его расширению/формату.
- `scan --source linux-auth|linux-journal|windows-security|windows-system` — прочитать системный источник.
- `scan ... --engine auto|python|rust` — выбрать движок; `auto` предпочитает собранный Rust.
- `scan ... --batch-size 2000` — число событий на один пакет анализа; уменьшите для снижения пика памяти.
- `scan ... --since 2026-12-01T00:00:00Z --until 2026-12-02T00:00:00Z` — ограничить сканирование временным диапазоном ISO 8601.
- `alerts list` — список сигналов.
- `alerts list --status open|reviewed|ignored` — выбрать статус сигнала.
- `alerts update ALERT_ID --status reviewed` — отметить сигнал проверенным; поддерживаются `open`, `reviewed`, `ignored`.
- `alerts list --severity high --ip 192.0.2.50 --username admin` — фильтры по серьёзности, IP и пользователю.
- `alerts list --since 2026-12-15T00:00:00Z --until 2026-12-16T00:00:00Z` — фильтр по времени в ISO 8601.
- `alerts show ALERT_ID` — подробности сигнала и связанные event ID.
- `stats` — количество событий, сигналов и распределение по типам.
- `export --format json|csv --output PATH` — экспорт сигналов.
- `db backup --output PATH` — сделать согласованную резервную копию SQLite.
- `db prune --older-than-days 365 --backup PATH` — перед удалением старых событий обязательно сохранить резервную копию.
- `rules-validate` — проверить TOML-настройки.

Например, отдельная база для тестирования:

```powershell
logsentinel --database .\demo.db scan --file .\tests\fixtures\linux\auth.log
logsentinel --database .\demo.db stats
logsentinel --database .\demo.db export --format json --output .\report.json
```

## Конфигурация

Файл `config/config.toml`:

```toml
[auth]
threshold = 5
window_seconds = 300
```

`threshold` и `window_seconds` задают исходный порог для AUTH-001/AUTH-002. Настройте значения под нормальную активность конкретной машины; более низкий порог повышает число ложных сигналов. Остальные правила сейчас фиксированы в движках.

## Где хранятся данные и как они защищаются

По умолчанию CLI и GUI используют одну базу в каталоге пользовательских данных (`%LOCALAPPDATA%\LogSentinel` на Windows; `$XDG_DATA_HOME/LogSentinel` или `~/.local/share/LogSentinel` на Linux). Чтобы выбрать другую базу, используйте кнопку «База…» в GUI либо `--database PATH` в CLI. Существующая база `logsentinel.db` в каталоге проекта сохраняется; выберите её кнопкой «База…» либо явно укажите через `--database`, чтобы продолжить работу с ней. В базе хранятся нормализованные события, сигналы, связи с событиями и история запусков. Повторный импорт тех же событий не создаёт копии. Команда `db prune` требует отдельный backup-путь, удаляет связанные с удалёнными событиями сигналы и старую историю сканирований, затем уплотняет SQLite-файл. Автоматический таймер очистки пока не включён.

LogSentinel не сохраняет полный XML Windows-событий. Для Linux он сохраняет нормализованное сообщение с базовым удалением распространённых полей `password`, `token`, `secret`, `api_key` и `authorization`. Перед анализом реальных журналов учитывайте, что имена пользователей, IP-адреса и другие поля могут быть чувствительными. Защищайте файл базы системными разрешениями доступа и удаляйте его, когда он больше не нужен.

## Проверки для разработчиков

Из корня проекта:

```powershell
$env:PYTHONPATH = 'app'
python -m unittest discover -s tests -v
cargo fmt --manifest-path engine-rust/Cargo.toml -- --check
cargo clippy --locked --manifest-path engine-rust/Cargo.toml -- -D warnings
cargo test --locked --manifest-path engine-rust/Cargo.toml
```

GitHub Actions запускает Python проверки и GUI smoke-test на Ubuntu и Windows, Rust format/lint/test/build — на Ubuntu, а также собирает пакеты для двух систем.

CI также запускает smoke-test Tkinter-окна на Windows и Linux под виртуальным X-дисплеем. Workflow `desktop packages` собирает Windows-установщик и Linux `.deb`; скачайте их в разделе Artifacts соответствующего GitHub Actions запуска. Windows-приложение запрашивает UAC при запуске. Rust-компонент необязателен: собранные пакеты работают на Python-движке.

## Ограничения текущей версии

- Набор правил намеренно небольшой; SYS-001 ищет только известные текстовые маркеры, произвольные YAML-правила не загружаются. Настройки выполнены в TOML.
- Обычные события Windows System собираются и хранятся, но специфических правил для Event ID System пока нет.
- Windows Security анализирует 4624/4625 и отдельные события изменения учётных записей/групп, очистки журнала, привилегий и установки служб. Для специальных событий аудит и политики зависят от конфигурации Windows.
- Традиционные syslog строки не содержат год; парсер использует текущий год UTC.
- Windows System читает до 10 000 последних записей уровня Warning/Error/Critical и пока только сохраняет их. Windows Security читает до 100 000 событий; предел можно обойти анализом нескольких временных диапазонов.
- Это локальный инструмент первичного анализа. Он не блокирует учётные записи, не завершает процессы и не подтверждает компрометацию.

Дополнительные сведения: [архитектура](docs/ARCHITECTURE.md), [правила](docs/DETECTION_RULES.md), [структура базы](docs/DATABASE_SCHEMA.md), [безопасность](docs/SECURITY.md).
