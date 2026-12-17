# LogSentinel

Локальный анализатор журналов безопасности для Linux и Windows. Журналы не отправляются в облако. Обнаружения являются эвристическими сигналами для проверки оператором.

## Установка и запуск

Нужны Python 3.12+ и, для Rust-движка, Rust stable. Установка CLI:

```powershell
py -m pip install -e .
logsentinel --help
```

Без установки из корня репозитория: `$env:PYTHONPATH='app'; python -m logsentinel.cli --help`.

Соберите Rust-движок: `cargo build --release --locked --manifest-path engine-rust/Cargo.toml`. Режим `scan --engine auto` использует Rust бинарник, если он собран, иначе Python-движок. `--engine rust` требует бинарник.

## Примеры

```powershell
logsentinel scan --file .\tests\fixtures\linux\auth.log
logsentinel scan --file .\events.jsonl
logsentinel scan --source linux-auth
logsentinel scan --source windows-security
logsentinel alerts list --severity high --ip 192.0.2.50
logsentinel alerts list --username admin --since 2026-12-15T00:00:00Z
logsentinel alerts show <alert-id>
logsentinel stats
logsentinel export --format json --output alerts.json
logsentinel export --format csv --output alerts.csv
logsentinel rules-validate
```

Глобальные `--database path` и `--config path` размещаются перед командой. Например: `logsentinel --database local.db scan --file auth.log`. `config/config.toml` задаёт `auth.threshold` и `auth.window_seconds`. SQLite по умолчанию создаётся в текущей папке; повторный импорт событий защищён от дублей.

## Реализовано

- Потоковое чтение файлов auth/secure и JSON Lines, нормализация, проверка IP, лимит длины строки и базовое скрытие inline password/token/secret.
- Источник Windows Security 4624/4625 через фиксированный запрос PowerShell `Get-WinEvent`.
- SQLite события, сигналы, связи, история сканирований и источники; фильтры по severity/IP/username/времени; JSON/CSV экспорт.
- Правила AUTH-001…AUTH-005, WIN-001/WIN-002 и SYS-001.
- Rust analyzer через JSONL stdin/stdout протокол и эквивалентный Python fallback.

## Ограничения

Файл читается построчно, однако нормализованные события пока удерживаются в памяти до завершения корреляции, поэтому пиковая память растёт с размером журнала. Настройки правил используют TOML, а не YAML. Windows сбор требует права чтения Security log и Windows PowerShell. Linux `--source` проверяет `/var/log/auth.log`, затем `/var/log/secure`; journald и Windows System log пока не подключены. SYS-001 распознаёт только перечисленные маркеры в строках, а не все варианты изменений конфигурации. Формат syslog не содержит год, поэтому используется текущий год UTC.

Формат событий и архитектура: [ARCHITECTURE](docs/ARCHITECTURE.md). Логика правил: [DETECTION_RULES](docs/DETECTION_RULES.md). Схема SQLite: [DATABASE_SCHEMA](docs/DATABASE_SCHEMA.md). Модель угроз: [SECURITY](docs/SECURITY.md).
