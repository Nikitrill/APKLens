# Semgrep CE: поиск секретов в декомпилированном APK

Исходники скопированы из `/home/kali/semgrep`, версия 1.178.0, commit
`c9ebd1a0ead40f81302c72d60cc73c444a4afe87`, в `vendor/semgrep`.
Код CLI и OCaml-движка не изменён. LICENSE/COPYRIGHT и лицензии библиотек
сохранены; тесты upstream, изображения и Git-метаданные не нужны для сборки.
`Dockerfile.apklens` содержит оригинальный Dockerfile и добавленную стадию
с внутренним HTTP-сервисом. В Compose выбирается CE-стадия `semgrep-oss`;
платные движки и Semgrep Secrets Platform не подключаются.

## Правила

`security_scan/semgrep_rules/android-secrets.yaml` — локальный набор
`apk-lens-android-secrets/1` из 21 правила, написанного для APK Lens на штатном
языке правил Semgrep. Это не выгрузка всех правил Registry. Формат JSON в этом
файле также является допустимым YAML. Правила исполняет сам Semgrep; Python
не ищет секреты и не пересчитывает находки.

Категории: пароли; логины; API keys и API/access/auth/refresh/id tokens;
Bearer; JWT; client/secret/signing/encryption/HMAC keys; AWS access/secret/session
credentials; Google API keys, OAuth tokens и service-account конфигурации;
Azure client secrets, ключи connection string и SAS signatures; URI подключения
к БД с credentials и JDBC/ADO-пароли; PEM/OpenSSH private-key markers;
буквальные session/cookie значения и cookie-заголовки.

Используется `languages: [regex]` и `pattern-regex` оригинального Semgrep:
это позволяет искать и в некорректно декомпилированном Java, smali, XML,
JSON, JS, Dart и текстовых конфигурациях. Проверяются существующие каталоги
`java android csharp native flutter payload` из `output/`. Повторяющиеся
совпадения в разных файлах сохраняются как в CLI. Служебные отчёты APK Lens
и журналы не передаются на анализ.

Именованные значения ищутся в строковых присваиваниях, парах ключ/значение
и Android string resources, а также в незаключённых в кавычки значениях `.properties`.
Сигнатуры ищутся независимо от имени переменной.
Логин, API key, service-account marker или PEM-заголовок сами по себе не доказывают
наличие рабочего секрета. Плейсхолдеры и тестовые значения могут давать находки.
Нет анализа действительности credentials, расшифровки, восстановления строк из
частей или переменных. Обфускация имён может скрыть именованные значения.
Значения сохраняются без маскирования для совпадения с оригинальным JSON.

## Запуск

```bash
cd ~/Projects/android-framework-detector
sudo env PORT=8081 docker compose up --build -d --wait --wait-timeout 600
```

Первая сборка компилирует оригинальный OCaml core и устанавливает CLI.
Интернет требуется для сборки зависимостей. Для `additional_contexts` нужен
Docker Compose 2.17 или новее с BuildKit. Анализ использует локальные правила,
телеметрия и проверка обновлений отключены. Порт Semgrep не публикуется на хост.
Worker обращается к `http://semgrep:8000`; сервис читает `job-data` только для чтения
и работает с UID/GID 10001. Запись временных данных идёт в `/tmp`.

Настройки `.env`: `SEMGREP_MEMORY=3g`, `SEMGREP_CPUS=2`,
`SEMGREP_API_KEY` (общий внутренний ключ клиента и сервиса).
Два процесса анализа, 10 000 000 байт на файл, 10 секунд на правило/файл,
порог 3 тайм-аута. Внешний лимит анализа — 10 минут и 64 MiB stdout+stderr.
Штатная фильтрация бинарных файлов и Semgrep ignore остаются частью CLI.
Ошибки и пропуски сохраняются; превышение внешнего лимита не выдаётся за чистый
результат. При удалении задания группа процессов Semgrep завершается.

## Оригинальный вывод и сравнение

В истории сохраняются исходный JSON, stderr, exit code, команда и SHA-256 правил.
В ZIP: `security/semgrep-original.json`, `security/semgrep-stderr.txt`,
`security/semgrep-android-secrets.yaml` и обёртка `security/semgrep.json`.
Вкладка показывает `check_id`, message, severity, path, line/column, текст
совпадения, все поля находки и полный отчёт. Файлы открываются из архива как текст.
Для старых сканов нужно заново загрузить APK.

Для сравнения распакуйте ZIP и перейдите в `apk-code/`. Запускайте ту же версию
Semgrep CE 1.178.0, желательно образ, собранный из этих исходников:

```bash
semgrep scan --config security/semgrep-android-secrets.yaml \
  --json --verbose --metrics=off --disable-version-check --no-git-ignore \
  --no-rewrite-rule-ids --jobs=2 --max-target-bytes=10000000 \
  --timeout=10 --timeout-threshold=3 java android csharp native flutter payload
```

В конце команды оставьте только существующие каталоги: точный список сохранён
в поле `command` отчёта. Используйте одинаковые ignore-файлы и окружение.
Сравнивайте `results`, `errors` и `paths`; служебное время и пути правил могут
отличаться между запусками. `raw_json` сохраняет текст одного запуска без правок.
Совпадение с произвольным запуском `--config auto` не обещается.

## Проверка разработки

```bash
PYTHONPATH=. SEMGREP_BIN=/absolute/path/to/semgrep python tests/semgrep_cli_parity.py
```

Тест сравнивает настоящие CLI и интеграцию на одинаковых файлах: все 21 правило
должны сработать на положительных примерах, `Safe.java` должен остаться чистым,
а поля version/results/errors/paths должны совпасть. В текущем окружении
проверены CLI из локального checkout и опубликованный core 1.178.0, включая
настоящий HTTP-вызов клиента, 21 правило/24 находки, безопасные примеры и
частичный статус при пропуске слишком большого файла. Сборка Docker-образа из исходников
требует доступа к Docker и здесь не проверена.

Официальный синтаксис правил:
https://semgrep.dev/docs/writing-rules/rule-syntax/#pattern-regex
