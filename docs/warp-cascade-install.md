# Каскадная автоматическая установка Cloudflare WARP

## 0. Статус и исходные положения

Документ является техническим заданием на проектирование и последующую реализацию. Он не описывает уже внесённые изменения. Источник истины по текущей реализации — чистое дерево ветки `feat/warp-cascade-install`; ссылки ниже имеют вид `файл:строка`.

Основные факты о текущем поведении:

- Целями установки являются инстансы AmneziaWG и Xray; `awg_legacy` не поддерживается (`warp_runtime.py:37-42`, `warp_runtime.py:265-276`). Для AmneziaWG профиль находится в каталоге внутри контейнера, для Xray — в каталоге конфигурации инстанса (`warp_runtime.py:153-158`, `managers/xray_manager.py:1907-1909`).
- Запуск `install` без `protocol` охватывает все поддерживаемые инстансы сервера, а с `protocol` — один (`warp_runtime.py:265-276`, `app.py:8337-8344`). Остановленные контейнеры сейчас пропускаются с записью `skip` (`warp_runtime.py:846-853`).
- Текущий `install` для каждой цели вызывает загрузку `wgcf` и `_register_and_write_conf`; каскада источников в этом пути нет (`warp_runtime.py:857-873`).
- Копирование от соседа существует только в пути `link` для AmneziaWG, но не в `install` (`warp_runtime.py:1496-1528`). Сосед выбирается только среди AmneziaWG-инстансов и обязан быть зарегистрирован, залинкован, иметь оба файла и поднятый dataplane (`warp_runtime.py:421-454`).
- Ручной импорт с другого сервера уже записывает профиль и проверяет его на цели через `_profile_proof`; для AmneziaWG это временный `warp0` и хендшейк, для Xray — `warp_prove_identity` (`warp_runtime.py:1003-1022`, `warp_runtime.py:1077-1121`).
- Ограничение регистраций составляет 3 за скользящие 7 дней (`warp_service.py:70-72`, `warp_service.py:648-649`). Учёт объединяет старые записи `data.json` и записи state store (`warp_service.py:676-705`).
- Сейчас ручной импорт заранее проверяет квоту цели, даже если будет только копирование (`warp_runtime.py:1064-1065`), а после успеха добавляет запись `import` на цели (`warp_runtime.py:1151-1156`). Это несовместимо с новым правилом «квоту тратит только фактическая регистрация» и подлежит исправлению без изменения формы API.
- Приватные данные уже записываются через SFTP-heredoc с режимом `0600`, а не через аргументы `docker exec` (`warp_runtime.py:456-486`). Этот способ обязателен для всех новых путей.
- Текущие стадии установки и импорта описаны в `WARP_INSTALL_STAGES` и `WARP_IMPORT_STAGES` (`app.py:10137-10146`), а их отображение в UI — в `INSTALL_STAGE_TRANSLATIONS` (`templates/server.html:2093-2128`).

## 1. Цель

При штатной установке WARP панель должна автоматически получить рабочий профиль в следующем строгом порядке:

1. использовать пригодный профиль самой цели;
2. скопировать профиль другого инстанса того же сервера;
3. скопировать профиль неактивного инстанса другого сервера этой панели;
4. зарегистрировать новый аккаунт на целевом сервере;
5. если локальная регистрация невозможна из-за квоты или недоступности API регистрации, использовать другие серверы панели как шлюзы регистрации и перенести результат на цель.

Для каждой цели в журнал операции выводится однозначный путь получения профиля: `existing`, `sibling`, `remote`, `local` или `gateway`, а для заимствования — UID и протокол источника. Новых кнопок и обязательных действий оператора не добавляется.

Установка считается подтверждённой только после успешной проверки профиля на целевом инстансе. Копирование не расходует регистрационную квоту. Регистрация через шлюз расходует квоту шлюза, а не цели.

## 2. Не-цели

- Не добавлять новые эндпоинты, кнопки, отдельный режим установки или обязательный выбор источника.
- Не менять существующие URL, поля запросов и общий формат ответов ручного импорта `/warp/import` и проверки `/warp/import/sources` (`app.py:8386-8463`).
- Не включать WARP-линк и не менять маршрутизацию клиентов во время `install`: сейчас установка AmneziaWG не перезапускает контейнер и не активирует линк (`warp_runtime.py:865-873`).
- Не менять правила XOR с exit/Smart Route, MTU, DNS и переиздание клиентских конфигов.
- Не копировать профили извне инвентаря панели и не использовать сам хост панели как скрытый шлюз.
- Не отключать и не удалять чужой активный WARP ради заимствования, не переносить профиль с удалением оригинала.
- Не обходить ограничения Cloudflare, не распределять регистрации для сокрытия их происхождения и не списывать чужую квоту на цель.
- Не создавать `start.sh` для Xray: его туннель является outbound ядра (`warp_runtime.py:1133-1140`, `warp_runtime.py:1637-1644`).
- Не решать в этой фиче конфликты, созданные полностью вне панели ручным редактированием конфигов на нескольких хостах; такие случаи фиксируются как остаточный риск.

## 3. Пользовательские сценарии

### 3.1. Профиль уже на цели

Оператор запускает обычную установку или повторяет её после прерывания. Панель читает оба файла, нормализует профиль и выполняет `_profile_proof`. При успехе `wgcf register` не вызывается, новых записей квоты нет, в журнал попадает `kind=existing`.

Если проверка не прошла, прежние файлы сохраняются для отката, а панель переходит к соседям. Состояние `registered=True` само по себе не является доказательством рабочего профиля.

### 3.2. Профиль у соседнего инстанса

На том же сервере есть другой AmneziaWG или Xray с полным профилем. Панель читает источник без регистрации и без изменения его файлов, временно записывает кандидата на цель и проверяет хендшейк. После успеха в журнале фиксируются `kind=sibling`, `source_uid` и `source_protocol`.

Активный сосед разрешён: существующий код уже допускает копирование активного соседа внутри одного сервера (`warp_runtime.py:431-451`). Неактивный сосед тоже допускается, но только после обязательной проверки на цели. Это нужно хостовой установке: первый инстанс получил новый профиль, следующий копирует его без второй регистрации.

### 3.3. Профиль на другом сервере

На цели и соседях пригодного профиля нет. Панель параллельно обследует ограниченный список удалённых кандидатов, затем последовательно пробует неактивные источники. Активный источник пропускается с причиной `in_use`.

Перед чтением профиля и перед временной пробой на цели активность источника проверяется повторно. Успешная установка не меняет файлы источника и не создаёт записей регистрации ни на источнике, ни на цели.

### 3.4. Локальная регистрация

Пригодных сохранённых профилей нет. Панель проверяет квоту цели и доступность регистрационного пути, затем выполняет существующие `wgcf register` и `wgcf generate`. Текущая реализация уже различает сетевую недоступность API и прочий отказ регистрации (`warp_runtime.py:756-772`).

После генерации профиль проверяется на цели. В журнале — `kind=local`, квота записывается на целевой UID. Если аккаунт был создан, но хендшейк не прошёл, панель не начинает серию регистраций на шлюзах: профиль остаётся для повторной проверки, операция завершается `srv_warp_handshake_failed`.

### 3.5. Регистрация через шлюз

Локальный API недоступен по TLS/SNI или квота цели исчерпана. Панель выбирает запущенный пустой инстанс другого сервера с доступным API и свободной квотой. Регистрация и генерация выполняются там; готовый пакет identity переносится на цель и проверяется уже на ней.

В state store шлюза сохраняется запись `source=gateway`; в журнале цели — `kind=gateway`, UID и протокол шлюза. Профиль шлюза остаётся неактивным и может быть использован повторной установкой без новой регистрации. Механизм из раздела 4 не даёт одновременно залинковать его на двух хостах через панель.

### 3.6. Частичный отказ хостовой установки

Один инстанс остановлен, у второго не прошёл хендшейк, третий получил профиль. Первый получает `skip` с причиной `container_stopped`, второй — `failed` с конкретным кодом, третий завершается успешно. Общая операция успешна, если хотя бы одна цель подтверждена; её результат содержит списки `succeeded`, `skipped` и `failed`.

Если ни одна цель не подтверждена, операция завершается ошибкой. Сохраняется существующее правило возвращать первую конкретную причину вместо ложного `no_targets` (`warp_runtime.py:892-900`).

### 3.7. Повтор после частичного успеха

Успешные цели проходят путь `existing` без новой регистрации. Для неудавшейся цели сначала повторно проверяются ранее созданный локальный или шлюзовой профиль. Повтор не должен расходовать квоту только потому, что предыдущий запуск завершился после регистрации, но до подтверждения.

### 3.8. Конфликт при последующем линке

Профиль был скопирован с неактивного удалённого источника, после чего оператор пытается включить WARP одновременно на источнике и цели. Первый линк разрешается, второй получает `srv_warp_identity_in_use`. Два инстанса одного и того же UID сервера этому ограничению не подлежат.

## 4. Обязательная политика «один аккаунт на двух хостах»

### 4.1. Решение

**Удалённый источник копируется только когда он не использует WARP; активный удалённый источник всегда пропускается. Дополнительно вводится постоянный запрет на одновременный активный линк одной identity на разных UID серверов.** Одной проверки «неактивен сейчас» недостаточно: источник можно залинковать после копирования.

Основание для строгого запрета зафиксировано эксплуатационно: одинаковые ключи одного аккаунта на разных хостах конфликтуют (`HANDOFF.md:3314-3317`). Внутри одного сервера соседние инстансы являются осознанным исключением; текущий runtime уже копирует активный соседний профиль (`warp_runtime.py:421-454`).

### 4.2. Что считается активным источником

- Для любого типа инстанса — существующий `warp_link.active`, включая линк с пометкой `stale`; accessor считает активным именно флаг `active` (`warp_service.py:507-509`).
- Для AmneziaWG дополнительно — фактически поднятый dataplane по `_warp_dataplane`, даже если запись линка потеряна; текущие факты проверки — интерфейс, таблица, правило и маркер (`warp_runtime.py:370-406`).
- Для Xray дополнительно — `warp-out` в живой конфигурации по `live_config()` и `config_warp_bound()`, даже без записи линка (`managers/xray_manager.py:2170-2172`, `warp_service.py:882-890`).
- Если живое состояние прочитать нельзя, источник получает `unknown` и не используется. Неизвестность не приравнивается к неактивности.

Остановленный источник пропускается с `no_instance`, как и в текущем probe (`warp_runtime.py:637-643`). Панель не извлекает профиль из остановленного инстанса в обход этого правила.

### 4.3. Идентификатор identity и атомарный запрет

Идентификатором служит существующий `conf_hash` — SHA-256 санитизированного `warp0.conf`; текущий код уже вычисляет и сохраняет его (`warp_runtime.py:798-813`). Приватный ключ, access token и содержимое `account.toml` в новый идентификатор не входят. Перед любым линком хэш перечитывается с диска; пустой или не совпадающий с записью хэш сначала актуализируется из фактического файла.

Добавляются два связанных механизма:

1. **Постоянная проверка в `WarpStateStore.mutate`.** Перед записью активного `warp_link` выполняется поиск другого UID с активным линком и тем же непустым `conf_hash`. Совпадение запрещает запись с `srv_warp_identity_in_use`. Проверка и установка линка должны быть одной атомарной мутацией store; текущий `mutate` выполняется под общей блокировкой store (`warp_service.py:458-469`).
2. **Процессная блокировка identity.** Для удалённого чтения, временной пробы и включения линка используется `threading.Lock` по `conf_hash`. Блокировки нескольких identity берутся в лексикографическом порядке. Она закрывает окно между второй проверкой источника и временным хендшейком на цели.

Перед `remote`/`gateway` пробой под тем же lock выполняется `find_active_identity_conflict` по всем UID, а не только по серверу-донору. Если клон этой identity уже активен на третьем сервере, кандидат пропускается с `identity_in_use` и на цель ничего не записывается. Для sibling на том же UID это правило не применяется.

Проверка в store обязательна в AmneziaWG `link`, Xray `_link_xray`, а также в путях `repair`, которые восстанавливают активный линк; текущие места записи линков находятся в `warp_runtime.py:1532-1548`, `warp_runtime.py:1728-1736` и `warp_runtime.py:1817-1831`. Один и тот же UID разрешён явно.

После отвязки или удаления WARP постоянный запрет исчезает естественным образом, поскольку активный линк удаляется; отдельной «аренды» с истечением срока не требуется. Откат неуспешного линка не должен оставлять блокировку или активную запись.

### 4.4. Поведение ручного импорта

Ручной импорт использует ту же политику безопасности. Активный источник не используется: POST принимает операцию и возвращает HTTP 200 с `operation_id` (как и остальные фоновые операции панели), а сама операция завершается состоянием `error` с кодом `srv_warp_source_in_use`; цель, файлы и квоты не изменяются. Синхронный HTTP 409 не возвращается, потому что проверка живого источника требует SSH и не должна задерживать ответ API. Probe возвращает строку `in_use`, которую UI показывает, но не даёт выбрать. Текущий probe считает источник `ready` только по наличию файлов и не проверяет линк (`warp_runtime.py:644-648`), поэтому одной доработки автоматического каскада недостаточно.

Форма существующих запросов и ответов сохраняется. Новые поля в строках probe являются аддитивными; изменяются только небезопасное разрешение активного источника и ошибочный учёт квоты цели при простом копировании.

## 5. Квоты и учёт регистраций

### 5.1. Основные правила

- `existing`, `sibling` и `remote` не создают элементов `registers_ts` и не проверяют квоту как условие копирования.
- `local` создаёт одну запись на целевом UID только для фактического вызова `wgcf register`.
- `gateway` создаёт одну запись **в bucket шлюза**. Поля: `source='gateway'`, `source_uid=<UID шлюза>`, `protocol=<протокол шлюза>`, `target_uid=<UID цели>`, `target_protocol=<протокол цели>`. Так `source_uid` сохраняет своё прямое значение, а сервер-получатель виден для аудита.
- Ручная регистрация на источнике сохраняет `source='import_source'` в bucket источника; цель записи `import` больше не получает. Текущая запись такого `import` на цели находится в `warp_runtime.py:1151-1156` и удаляется из новой логики.
- `merged_registers()` продолжает объединять legacy и store; нормализация и дедупликация дополнительно сохраняют `target_uid` и `target_protocol` (`warp_service.py:652-705`). Старые записи без новых полей остаются валидными.

Если цель исчерпала квоту, это не блокирует `sibling`/`remote`. Если шлюз исчерпал квоту, он пропускается, а причина записывается с его UID. Когда все регистрационные пути упираются только в квоту, финальным кодом является существующий `srv_warp_quota_exhausted`, а не общий отказ источника.

### 5.2. Атомарная резервация попытки

Текущая последовательность «проверка квоты → `wgcf register` → запись результата» находится под per-UID lock (`warp_runtime.py:21-35`, `warp_runtime.py:748-775`), но запись после успеха при обычной ошибке store только логируется (`warp_runtime.py:724-731`). Для новой реализации этого недостаточно.

Требуется следующая транзакция:

1. Под `_register_lock(uid)` повторно проверить наличие `account.toml`: другой поток мог уже создать профиль.
2. В одной `state_store.mutate` повторно проверить `merged_registers` и добавить попытку с `attempt_id`, `ts`, `status='pending'` и полями источника/цели. `pending` входит в квоту наравне с остальными записями.
3. Только после успешной записи резервации вызывать `wgcf register`.
4. При доказанном отказе до создания аккаунта, включая явную недоступность TLS, удалить именно эту резервацию. При успехе отметить `status='registered'`.
5. При таймауте или неизвестном исходе оставить запись со `status='unknown'`; она консервативно расходует квоту, чтобы повтор не создал неучтённые аккаунты.

Если резервацию записать нельзя, SSH и `wgcf` не выполняются. Если store отказал после регистрации, операция останавливается с ошибкой, а сохранённая `pending`/`unknown` запись не позволяет обойти лимит повтором.

## 6. Полный алгоритм каскада

### 6.1. Общие структуры

Вводится внутренний неизменяемый пакет `WarpIdentityBundle`: `account_toml`, санитизированный `warp0_conf`, необязательный `client_id`, `conf_hash`, `source_uid`, `source_protocol`, `kind`. Секреты существуют только в памяти задачи и в SFTP-heredoc; в state, argv и сообщения журнала попадают только метаданные.

Внутренний `WarpSourceCandidate` содержит UID, индекс сервера, протокол, признаки `running`, `has_profile`, `active`, `live_known`, `api_reachable`, `quota_exhausted`, `conf_hash` и машинную `reason`. Он не содержит пароли SSH или материал identity.

Для каждой цели создаётся `TargetTransaction`: снимок прежних `account.toml`, `warp0.conf`, `client_id` и прежней записи state. Кандидат записывается только после снимка. При неуспешной пробе прежние файлы восстанавливаются теми же SFTP-методами; если их не было, удаляются только три перечисленных созданных файла. Текущее безусловное удаление обоих файлов после неудачного импорта (`warp_runtime.py:987-1000`) заменяется транзакционным восстановлением.

### 6.2. Псевдокод верхнего уровня

```text
install(server_id, uid, requested_protocol):
    require_supported_state_before_ssh()
    targets = _targets(server, requested_protocol)
    outcomes = []

    for target in targets:                         # последовательно
        if job_soft_deadline_exceeded():
            outcomes.skip(target, "deadline")
            continue

        manager = manager_for(target)
        running = strict_container_state(manager, target)
        if running is not True:
            outcomes.skip(target, running.reason) # stopped или unknown
            continue
        if active_warp_link(uid, target):
            if requested_protocol:
                fail("srv_warp_registered_unlink_first")
            outcomes.skip(target, "already_linked")
            continue

        transaction = TargetTransaction(manager, target)
        try:
            acquired = acquire_profile(transaction, server, uid, target)
            commit_profile_state_only_after_proof(acquired)
            if target is AmneziaWG:
                write_start_script_without_activating_link()
            outcomes.success(target, acquired.kind)
        except error:
            transaction.restore_files_if_uncommitted()
            outcomes.fail(target, stable_code(error))

    recount_installed_from_store()                 # не bool(done)
    finish_success_if_any_target_is_ready(outcomes)
    otherwise_raise_prioritized_concrete_error(outcomes)
```

Вызов `_recount_installed` использует существующее состояние registered/link (`warp_runtime.py:252-261`) и не сбрасывает `warp.installed` при повторном запуске, где всё уже было установлено. Текущая запись `bool(done)` (`warp_runtime.py:902-904`) заменяется.

### 6.3. Псевдокод получения профиля

```text
acquire_profile(tx, target_server, target_uid, target_protocol):
    # 1. Сам инстанс
    if complete_valid_identity(tx.manager, target_protocol):
        report("reuse", target_protocol)
        if tx.write_and_prove(existing_bundle):
            return acquired("existing")
        note_handshake_failure_and_restore()

    # 2. Соседи того же UID
    for sibling in ordered_siblings(target_server, target_protocol):
        report("sibling", sibling)
        bundle = read_identity_read_only(sibling)   # никогда не register здесь
        if bundle is None:
            continue
        if tx.write_and_prove(bundle):
            return acquired("sibling", sibling)
        tx.restore_previous()

    # 3. Другие серверы: только сохранённые неактивные профили
    candidates = discover_remote_candidates_bounded(target_uid)
    for donor in candidates.ready_inactive_profiles:
        with identity_lock(donor.conf_hash):
            if donor_is_active_or_unknown_again(donor):
                report_skip(donor, "in_use_or_unknown")
                continue
            if find_active_identity_conflict(donor.conf_hash, target_uid):
                report_skip(donor, "identity_in_use")
                continue
            report("remote", donor)
            bundle = read_identity_read_only(donor)
            if bundle is None:
                continue
            if tx.write_and_prove(bundle):
                return acquired("remote", donor)
            tx.restore_previous()

    # 4. Новая локальная регистрация
    report("download")
    report("register", "local")
    local = try_local_registration_once(target_uid, target_protocol)
    if local.created_profile:
        if tx.prove(local.bundle):
            return acquired("local")
        raise "srv_warp_handshake_failed"           # не жечь квоты шлюзов
    if local.reason not in ("quota", "api_unreachable"):
        raise local.concrete_error                  # не маскировать отказ

    # 5. Шлюзы, не более MAX_GATEWAY_ATTEMPTS
    for gateway in candidates.registration_gateways[:MAX_GATEWAY_ATTEMPTS]:
        gateway = revalidate_gateway(gateway)       # running/empty/API/quota
        if not gateway.usable:
            report_skip(gateway, gateway.reason)
            continue
        report("gateway", gateway)
        result = register_on_gateway_once(gateway, target_uid, target_protocol)
        if result.account_was_created:
            bundle = read_gateway_bundle_and_optional_client_id(gateway)
            with identity_lock(bundle.conf_hash):
                if donor_is_active_or_unknown_again(gateway):
                    raise "srv_warp_identity_in_use"
                if find_active_identity_conflict(bundle.conf_hash, target_uid):
                    raise "srv_warp_identity_in_use"
                if tx.write_and_prove(bundle):
                    return acquired("gateway", gateway)
            raise "srv_warp_handshake_failed"
        if result.reason == "unknown_after_register":
            raise result.concrete_error
        note_gateway_failure_and_continue(gateway, result.reason)

    raise prioritized_acquisition_error()
```

### 6.4. Порядок и критерии выбора

- Соседи перечисляются в порядке `_consumer_protocols` из `data.json`; сначала активные с подтверждённым dataplane, затем неактивные с полной парой и совпадающим `conf_hash`, затем остальные полные пары. Текущий порядок обхода протоколов наследуется от словаря сервера (`warp_runtime.py:138-141`).
- Удалённые серверы сохраняют порядок инвентаря, как в текущем `probe_sources` (`warp_runtime.py:677-695`). Внутри сервера — порядок протоколов инвентаря. Случайность и «наименее загруженный» сервер не вводятся.
- Для удалённого `ready` обязательны: запущенный контейнер, полная читаемая пара, валидная санитизация, непустые `PrivateKey`/`PublicKey`, вычисленный `conf_hash`, отсутствие активности и известное живое состояние. Текущая минимальная проверка ключей профиля уже есть в `_source_profile` (`warp_runtime.py:954-959`).
- Для Xray пакет дополнительно должен проходить построение `warp_outbound`: валидны адрес, endpoint, ключи и `device_id` (`warp_service.py:786-816`). Эта проверка выполняется до записи на цель, но не заменяет живую пробу.
- Источник никогда не «чинится» и не регистрирует новый аккаунт на этапе чтения. Для этого создаётся отдельный read-only helper; текущий `_source_profile` может регистрировать на источнике (`warp_runtime.py:936-953`) и в каскаде используется только явным gateway/import-flow.
- Шлюзом становится только запущенный инстанс без `account.toml`, без активного линка и без registered-state, с доступным API и свободной квотой. Перезаписывать существующий профиль ради шлюзовой регистрации запрещено.
- Для Xray-цели шлюз до переноса запрашивает registration `client_id` через общий безопасный helper, если он нужен; текущая модель Xray показывает, что этот sidecar принадлежит конкретному `device_id` (`managers/xray_manager.py:1971-1987`). Уже существующий `client_id` источника копируется вместе с парой файлов.

### 6.5. Пригодность и хендшейк

Проверка `tx.write_and_prove` сначала сообщает стадию `profile`, затем записывает пакет через `_write_warp_creds`/`_write_warp_profile` и необязательный `client_id` SFTP-heredoc с `0600`, вычисляет хэш, сообщает `handshake` и вызывает `_profile_proof`. Для AmneziaWG применяется временный интерфейс без маршрутов, как в текущей пробе (`warp_runtime.py:542-566`); для Xray — отдельное ядро и `warp_prove_identity` (`warp_runtime.py:1011-1022`, `managers/xray_manager.py:2244-2251`).

`registered=True`, `conf_hash`, `profile_origin`, `last_handshake_at` и сброс карантина записываются только после успеха. Состояние источника при `remote` не меняется. При ошибке пробы цель возвращается к снимку, а не остаётся с неподтверждённым профилем.

## 7. Ограничения перебора, таймауты и отказоустойчивость

### 7.1. Константы

| Параметр | Значение | Правило |
|---|---:|---|
| `CASCADE_REMOTE_SERVER_LIMIT` | 16 | Не более 16 удалённых серверов на цель, в порядке инвентаря; остаток получает одну строку `source_limit`. |
| `CASCADE_PROBE_CONCURRENCY` | 4 | Параллельны только read-only probe; текущий `probe_sources` уже использует semaphore с тем же значением по умолчанию (`warp_runtime.py:663-695`). |
| `CASCADE_SOURCE_PROBE_TIMEOUT` | 20 с | Один read-only probe сервера; ошибка даёт `unknown/unreachable`, а не остановку каскада. |
| `CASCADE_DISCOVERY_DEADLINE` | 90 с | Общий дедлайн discovery; регистрации в этой фазе нет, поэтому отмена безопасна. |
| `CASCADE_GATEWAY_ATTEMPTS` | 2 | Не более двух новых шлюзовых попыток на одну цель. |
| `CASCADE_TARGET_SOFT_DEADLINE` | 600 с | Проверяется перед каждым новым кандидатом; уже запущенная мутирующая команда не отменяется. |
| `CASCADE_JOB_SOFT_DEADLINE` | 1800 с | Проверяется между целями хостовой установки; оставшиеся получают `skip/deadline`. |

Существующие командные ограничения сохраняются: TLS probe — 8 секунд внутри SSH timeout 25 (`warp_runtime.py:599-618`), регистрация и генерация — по 120 секунд (`warp_runtime.py:756-781`), хендшейк — 25 секунд ожидания с внешним запасом (`warp_runtime.py:500-555`).

`asyncio.wait_for` не оборачивает `wgcf register`, запись профиля или изменение линка: отмена coroutine не гарантирует остановку потока SSH. Мягкий дедлайн запрещает начинать следующий шаг, а текущий завершается собственным командным таймаутом. Так исключаются одновременно «заброшенная» регистрация и новая попытка на другом шлюзе.

### 7.2. Fail-soft и блокировки

- Discovery выполняется пакетами не более четырёх SSH-соединений; копирование, пробы и регистрации идут последовательно.
- Каждый кандидат имеет собственный `try/except`; его отказ записывается как машинная причина без секретов и не отменяет остальные.
- Per-target `_WARP_JOBS` сохраняется; текущий реестр допускает один WARP job на UID (`app.py:846-858`). Per-UID registration lock и новый per-identity lock решают другие гонки и не заменяются job lock.
- Неизвестный статус контейнера цели даёт `skip/container_unknown`, а не запуск по предположению. Текущий `_container_running` при отсутствии снимка возвращает `True` (`warp_runtime.py:289-318`), поэтому для каскада нужен строгий трёхзначный helper.
- Любая финальная ошибка освобождает job в `finally`; существующий путь уже использует `_finish` (`warp_runtime.py:912-913`, `warp_runtime.py:1171-1172`).

## 8. Журнал, стадии и итоговые ошибки

### 8.1. Обязательные строки журнала

После выбора пути для каждой цели добавляется отдельная строка, не содержащая имя хоста, IP, ключи, токены или содержимое профиля:

```text
profile_path target=<protocol> kind=existing
profile_path target=<protocol> kind=sibling source_uid=<uid> source_protocol=<protocol>
profile_path target=<protocol> kind=remote source_uid=<uid> source_protocol=<protocol>
profile_path target=<protocol> kind=local
profile_path target=<protocol> kind=gateway source_uid=<uid> source_protocol=<protocol>
```

Пропуски оформляются как `source_skip kind=<kind> source_uid=<uid> source_protocol=<protocol> reason=<machine_reason>`. Для квоты причина — `quota_exhausted`, для активности — `in_use`, для остановленного — `container_stopped`, для неизвестного — `unknown`.

### 8.2. Стадии установки

`WARP_INSTALL_STAGES` становится строго возрастающей картой:

```text
start=1, reuse=2, sibling=3, remote=4, arch=5, download=6,
register=7, gateway=8, profile=9, handshake=10, startsh=11, done=12
```

`WARP_INSTALL_TOTAL=12`. Этапы, которых не было в конкретном пути, просто отсутствуют в `lines`; `op_log` уже не уменьшает номер достигнутого шага (`app.py:10282-10300`). `skip` и `failed` не двигают числовой прогресс, но получают перевод заголовка.

Новые соответствия в `INSTALL_STAGE_TRANSLATIONS.warp`:

- `reuse → srv_warp_stage_reuse`;
- `sibling → srv_warp_stage_sibling`;
- `remote → srv_warp_stage_remote`;
- `gateway → srv_warp_stage_gateway`;
- `skip → srv_warp_stage_skip`;
- `handshake → srv_warp_stage_handshake` — переиспользуется существующий ключ;
- `failed → error` — переиспользуется существующий общий ключ.

Остальные стадии используют текущие ключи (`templates/server.html:2115-2128`). Карта и `WARP_IMPORT_STAGES` ручного импорта не меняются: адаптер progress ручного импорта отображает `remote/gateway` в его существующий `source`, а проверку — в `handshake`. Это сохраняет его текущий UI-контракт и монотонную последовательность (`app.py:10141-10146`).

### 8.3. Новые коды ошибок

| Код | HTTP | Когда возвращается | Ключ перевода |
|---|---:|---|---|
| `srv_warp_source_in_use` | 409 | Ручной импорт явно выбрал активный удалённый источник. | `srv_warp_err_source_in_use` |
| `srv_warp_identity_in_use` | 409 | Линк/восстановление активирует ту же identity на другом UID. | `srv_warp_err_identity_in_use` |
| `srv_warp_cascade_exhausted` | 502 | Ни один путь не подтвердил профиль, а причины смешанные и не сводятся к существующему конкретному коду. | `srv_warp_err_cascade_exhausted` |

Приоритет финализации: конкретная ошибка созданного нового профиля; `srv_warp_handshake_failed`; `srv_warp_quota_exhausted`, если все регистрационные пути закрыты квотой; `srv_warp_register_api_unreachable`, если локальный SNI/TLS-блок не удалось обойти; затем `srv_warp_cascade_exhausted`. Ошибки загрузки `wgcf`, неподдерживаемой архитектуры и прочие конкретные отказы не заменяются общим кодом.

Все три кода добавляются в `WARP_ERROR_KEYS` (`templates/server.html:12060-12095`). Автоматический тест AST проверяет, что каждый `SrvWarpError` имеет представление в этой карте (`tests/test_warp_xray.py:2433-2476`).

## 9. Изменения по файлам

### 9.1. `warp_runtime.py`

1. **`install` (`warp_runtime.py:817-913`).** Заменить прямой вызов регистрации на последовательный `_acquire_profile` для каждой цели; добавить strict-running, transaction, обязательную пробу, provenance, частичные результаты и `_recount_installed`.
2. **Новый `_acquire_profile`.** Реализовать точный порядок `existing → sibling → remote → local → gateway`, deadlines, выбор ошибки и журнал `profile_path`.
3. **Новые read-only helpers.** `_read_identity_bundle`, `_validate_identity_bundle`, `_remote_candidates`, `_donor_is_active`, `_gateway_is_usable`. Они не вызывают регистрацию и не изменяют источник.
4. **`_sibling_warp_source` (`warp_runtime.py:421-454`).** Заменить одним перечислением кандидатов для всех consumer-протоколов, включая Xray и неактивные профили. Менеджер соседа получать через `_manager`, а не использовать один AWG manager для всех.
5. **`_source_profile` (`warp_runtime.py:926-959`).** Разделить безопасное чтение и явную регистрацию. Случайный fallback на регистрацию в живом соседе/источнике исключить.
6. **`_write_imported_profile` и `_remove_imported_profile` (`warp_runtime.py:961-1000`).** Расширить до `TargetTransaction`: необязательный `client_id`, снимок, восстановление прежнего состояния, отсутствие полузаписанной пары.
7. **`_profile_proof` (`warp_runtime.py:1003-1022`).** Переиспользовать без ослабления для всех путей, включая `existing` и локальную регистрацию.
8. **`_register_and_write_conf` (`warp_runtime.py:733-813`).** Добавить повторную проверку account под lock, резервацию квоты, `source_uid`, `target_uid/target_protocol`; не помечать цель registered до пробы. Существующая генерация и санитизация сохраняются.
9. **`probe_sources`/`_probe_source` (`warp_runtime.py:620-695`).** Вернуть аддитивные `in_use`, `quota_exhausted`, `usable_protocols`; `ready` означает только неактивный пригодный профиль, `can_register` — конкретный пустой шлюз с API и квотой. Переиспользовать общий discovery каскада.
10. **`import_profile` (`warp_runtime.py:1024-1172`).** Сохранить аргументы и flow, подключить read-only donor, активность, identity-lock и транзакцию. Убрать предварительную квоту цели и запись `import` на цели; регистрация источника остаётся на источнике.
11. **`link`, `_xray_ready`, `_link_xray`, `repair`, `_repair_xray`.** Использовать общий acquisition при отсутствии identity, чтобы неявная установка из `link` не обходила каскад. Перед активацией и при атомарной записи линка применять cross-host guard. Текущая неявная регистрация Xray находится в `_xray_ready` (`warp_runtime.py:1646-1657`).
12. **Новые locks.** `_identity_lock(conf_hash)` и helper атомарной проверки активной identity. Не держать `DATA_LOCK` во время SSH; существующий `_mutate_data` специально перечитывает данные после SSH (`warp_runtime.py:166-176`).

### 9.2. `warp_service.py`

1. Добавить pure-helper `find_active_identity_conflict(state, conf_hash, uid)`, возвращающий другой UID/протокол или `None`; одинаковый UID исключается.
2. Расширить `_normalize_register` и dedup-ключ полями `target_uid`, `target_protocol`, `attempt_id`, не меняя окно и лимит (`warp_service.py:628-705`).
3. Добавить helpers создания/завершения pending-резервации; `pending` и `unknown` учитываются существующим `register_timestamps` без отдельного исключения.
4. Описать additive-поля `warp.profile_origin` и `warp.last_handshake_at` в схеме-комментарии (`warp_service.py:8-30`). Версию state не повышать: текущая миграция намеренно сохраняет неизвестные поля и не меняет `STATE_VERSION` (`warp_service.py:360-393`).
5. `classify_instance_state` не менять: отсутствие нового поля не влияет на текущие переходы состояний (`warp_service.py:1078-1113`).

Формат `profile_origin`:

```json
{
  "kind": "gateway",
  "source_uid": "uid-source",
  "source_protocol": "awg2",
  "acquired_at": 1765500000
}
```

Допустимые `kind`: `sibling`, `remote`, `local`, `gateway`, `import`. Для `existing` прежний origin сохраняется; если его не было, новый не синтезируется. В state не записываются account, приватный ключ, token или `client_id`.

### 9.3. `app.py`

1. **`_warp_install_guard` (`app.py:8124-8140`).** Убрать общий запрет на любой registered-инстанс: он блокирует требуемые reuse и sibling-copy. При явной цели с активным линком сохранить `srv_warp_registered_unlink_first`; при host-level активные цели передаются runtime для `skip/already_linked`. Store-only registered-запись больше не является причиной новой регистрации, поскольку второй аккаунт не создаётся до исчерпания всех reuse-путей.
2. **`_warp_link_preflight` (`app.py:8241-8248`).** Добавить раннюю проверку `conf_hash` для понятного 409; окончательная проверка всё равно выполняется атомарно в runtime.
3. **`WARP_INSTALL_STAGES`, `WARP_INSTALL_TOTAL` (`app.py:10137-10139`).** Обновить по разделу 8.2; `FLOW_STAGES` и `FLOW_TOTALS` продолжают ссылаться на те же объекты (`app.py:10152-10167`).
4. **`_run_warp_install` (`app.py:8361-8383`).** Добавить в success-result `succeeded`, `skipped`, `failed`; код и flow ответа не менять. Повторный `done` из runner и runtime не должен порождать две разные финальные строки.
5. **`_warp_post`, `_warp_job_begin`, `/warp/install`, `/warp/import`, `/warp/import/sources`.** Сигнатуры и URL сохранить; новые эндпоинты не создавать. Текущая общая предпроверка и запуск job находятся в `app.py:8251-8301`.

### 9.4. `managers/xray_manager.py`

1. Вынести безопасное получение `client_id` из приватного shell-пути в переиспользуемый helper, который runtime может выполнить на любом gateway-инстансе. Существующий `_WARP_CLIENT_ID` уже читает token внутри контейнера и передаёт его в curl через stdin (`managers/xray_manager.py:1971-1999`).
2. Сохранить существующие `warp_outbound`, `warp_prove_identity`, `live_config` как единственную Xray-специфичную реализацию; дублировать пробу в каскаде не требуется.
3. Не добавлять start.sh и не менять расположение identity (`managers/xray_manager.py:1887-1896`).

### 9.5. `templates/server.html`

1. Дополнить `INSTALL_STAGE_TRANSLATIONS.warp` шестью соответствиями из раздела 8.2; `warp_import` не трогать (`templates/server.html:2115-2128`).
2. Добавить три новые ошибки в `WARP_ERROR_KEYS` (`templates/server.html:12060-12095`).
3. Добавить в `WARP_IMPORT_STATUS_KEYS` и `WARP_IMPORT_STATUS_CLASS` статусы `in_use` и `quota_exhausted`; текущие карты находятся в `templates/server.html:12470-12485`.
4. `warpImportSourceUsable` по-прежнему разрешает только `ready` и `can_register`, поэтому новые статусы остаются невыбираемыми (`templates/server.html:12488-12490`). Выбор протокола ограничивается аддитивным `usable_protocols`; при его отсутствии используется прежнее `protocols` для совместимости.
5. Новых кнопок, модальных окон и обязательных подтверждений не добавлять. Существующий `installWarp(protocol)` продолжает вызывать тот же `warp/install` (`templates/server.html:12670-12680`).

### 9.6. Пять файлов `translations/*.json`

Изменяются `en.json`, `ru.json`, `fr.json`, `fa.json`, `zh.json`. В каждый добавляется один и тот же набор из десяти ключей с осмысленным переводом:

```text
srv_warp_stage_reuse
srv_warp_stage_sibling
srv_warp_stage_remote
srv_warp_stage_gateway
srv_warp_stage_skip
srv_warp_err_source_in_use
srv_warp_err_identity_in_use
srv_warp_err_cascade_exhausted
srv_warp_source_status_in_use
srv_warp_source_status_quota_exhausted
```

Ключ `srv_warp_stage_handshake` уже существует и повторно не добавляется (`translations/ru.json:1641-1642`). Тест `SRV_WARP_KEYS` требует точного совпадения наборов во всех локалях (`tests/test_warp_template.py:471-495`).

### 9.7. Тестовые файлы

- Добавить `tests/test_warp_cascade.py` для алгоритма, гонок, квот, транзакций и лимитов.
- Обновить `tests/test_warp_runtime.py`, `tests/test_warp_import.py`, `tests/test_warp_api.py`, `tests/test_warp_service.py`, `tests/test_warp_xray.py`, `tests/test_warp_template.py`, `tests/test_ipv6_ui_fixes.py`.
- В `tests/test_ipv6_ui_fixes.py` завести `SRV_WARP_CASCADE_KEYS` и включить его в вычитание из frozen-хэша и проверки наличия; текущие списки WARP и формула хэша находятся в `tests/test_ipv6_ui_fixes.py:463-499` и `tests/test_ipv6_ui_fixes.py:794-840`.
- `tests/test_warp_start_script.py` и `tests/test_warp_client_ctx.py` не редактировать без необходимости, но обязательно включить в регрессионный прогон.

## 10. Тестовый план

### 10.1. Подход

Все новые юнит-тесты используют fake SSH/fake managers, временный `WarpStateStore` и `run_coro` по образцу текущего harness (`tests/test_warp_runtime.py:23-35`, `tests/test_warp_runtime.py:52-176`). Реальные Cloudflare, Docker и SSH не вызываются. Для Xray применяются существующие fake host и проверки identity (`tests/test_warp_xray.py:160-180`, `tests/test_warp_xray.py:1045-1080`).

Fake SSH должен различать серверы и протоколы, возвращать управляемые ответы на `test/cat/sha256sum/curl/wgcf`, записывать argv и SFTP scripts отдельно. Дедлайны проверяются подменёнными часами; concurrency — счётчиком активных probe; гонки — `threading.Event`, как текущий тест регистрационной квоты (`tests/test_warp_runtime.py:276-313`).

### 10.2. Новые обязательные юнит-тесты

1. `existing`: валидная пара переиспользуется, `wgcf register` отсутствует, `registers_ts` пуст, журнал содержит `kind=existing`.
2. `existing` с неуспешным хендшейком: старая пара восстановлена, registered-state не появился, выполнен переход к sibling.
3. `sibling` активный AmneziaWG: копирование разрешено, источник не изменён, квота не потрачена.
4. `sibling` неактивный после первой цели host-install: вторая цель копирует первую, за весь host-install только одна регистрация.
5. `sibling` с одним отсутствующим файлом: источник пропущен, `_source_profile`/register на нём не вызывались.
6. `sibling` между AmneziaWG и Xray: пакет применим, Xray использует `warp_prove_identity`, `start.sh` не создаётся.
7. `remote` неактивный: успешная запись на цели, ни источник, ни цель не получают `registers_ts`, provenance содержит UID/протокол источника.
8. `remote` с `warp_link.active`, включая stale: пропуск `in_use`, попытки записи на цель нет.
9. `remote` без state-линка, но с живым AWG dataplane: пропуск; то же для Xray с `warp-out` в `live_config`.
10. `remote` с неизвестным живым состоянием: fail-closed `unknown`, копирование запрещено.
11. Источник стал активным между discovery и чтением: повторная проверка отклоняет его; гонка между чтением и пробой закрывается identity-lock. Отдельно: клон той же identity уже активен на третьем UID — проба на цели не начинается.
12. Два cross-host линка одной identity: ровно один успешен, второй получает `srv_warp_identity_in_use`; два линка одного UID разрешены.
13. Последующий линк источника после завершения remote-copy: постоянный store-guard запрещает одновременную активацию на втором UID.
14. `local`: ни сохранённых профилей, ни donors; регистрация на цели, одна запись квоты цели, `kind=local`.
15. Исчерпанная квота цели не мешает remote-copy; при отсутствии donors цель пропускает local и переходит к gateway.
16. SNI/TLS-блок цели: регистрация выполнена на шлюзе, на шлюзе ровно одна запись `source=gateway/source_uid=шлюз/target_uid=цель`, на цели записи нет.
17. Первый шлюз с исчерпанной квотой пропущен, второй использован; если все в квоте — `srv_warp_quota_exhausted`, а не generic source error.
18. Отказ API до создания аккаунта снимает pending-резервацию; неизвестный исход оставляет `unknown`, который учитывается `quota_exhausted`.
19. Два потока на одном UID не проходят reservation-gate одновременно; после создания account второй поток переиспользует его, а не регистрирует снова.
20. Новый профиль создан, но целевой хендшейк не прошёл: нет второй регистрации на шлюзе, профиль сохранён для retry, код `srv_warp_handshake_failed`.
21. Неудачный candidate после успешного снимка: прежние account/profile/client_id восстановлены побайтно; не созданные ранее файлы отсутствуют.
22. Частичный host-install: running + stopped + failed; success-result содержит все три списка, `warp.installed` соответствует фактическому store.
23. Все цели остановлены: `srv_warp_no_targets`, регистраций нет, job освобождён.
24. Retry после `interrupted`: успешные цели идут `existing`, ранее созданный gateway-профиль идёт `remote`, новых регистраций нет.
25. Discovery никогда не превышает 4 параллельных probe, 16 серверов, 90 секунд; лишние источники помечаются причиной, а не зависают.
26. На цель выполняется не более двух gateway-attempt; после исчерпания soft deadline новая регистрация не начинается.
27. Приватный ключ, token и `client_id` отсутствуют в argv, `op_log`, state и logger; присутствуют только в SFTP script с `chmod 600`.
28. Ручной импорт активного источника возвращает 409 `srv_warp_source_in_use`; probe содержит `in_use` и UI не делает строку selectable.
29. Ручной импорт простого копирования больше не создаёт `import` в квоте цели; регистрация источника по-прежнему учитывается на источнике.
30. Все новые стадии имеют переводы в пяти локалях, `WARP_INSTALL_STAGES` уникальна и возрастает, `WARP_IMPORT_STAGES` осталась прежней.

### 10.3. Существующие тесты, требующие особого внимания

- `tests/test_warp_api.py:110-150`: два теста сейчас закрепляют отказ host-install при любом registered-инстансе. Их ожидания меняются на допуск каскада; добавляется отдельный запрет только для явной активной цели.
- `tests/test_warp_runtime.py:213-423`: install-harness должен мокать успешный `_profile_proof`; иначе новая обязательная проверка сделает прежние happy-path неуспешными. Проверки квоты, stopped, isolation и стабильного кода сохраняются.
- `tests/test_warp_runtime.py:524-627`: тесты sibling-link обновляются под общий acquisition и обязательную пробу; важное исходное свойство — не вызывать регистрацию в живом соседе — сохраняется.
- `tests/test_warp_import.py:311-357`: probe-fakes должны явно возвращать живое неактивное состояние. Добавляются `in_use/quota_exhausted`, а прежние `ready/can_register/blocked/unknown/no_instance/unreachable` сохраняются.
- `tests/test_warp_import.py:403-424`: точная карта `WARP_IMPORT_STAGES` не меняется и служит регрессией совместимости.
- `tests/test_warp_import.py:503-526`: ожидание одной записи `import` на цели заменяется ожиданием нуля записей при copy. Это намеренное исправление квоты, а не случайное удаление учёта.
- `tests/test_warp_import.py:528-542`: исчерпание квоты источника по-прежнему не маскируется в `srv_warp_source_register_failed`.
- `tests/test_warp_xray.py:1449-1477`: install в каталоге Xray получает mock identity-proof; stopped по-прежнему пропускается. Тесты link/repair дополняются cross-host guard.
- `tests/test_warp_xray.py:2433-2476`: AST-тест автоматически потребует все три новых кода в `WARP_ERROR_KEYS` и переводы значений во всех локалях.
- `tests/test_warp_template.py:27-139`: `SRV_WARP_KEYS` и `WARP_STAGE_KEYS` расширяются ровно новыми ключами. Проверки import stage map остаются без изменений (`tests/test_warp_template.py:247-273`).
- `tests/test_ipv6_ui_fixes.py:794-840`: без декларации нового набора frozen-хэш упадёт; старый эталонный хэш не пересчитывается и не ослабляется.
- `tests/test_warp_service.py:156-171` и `tests/test_warp_service.py:387-426`: добавляются pending/unknown и новые поля dedup, прежний лимит 3/7 дней должен остаться неизменным.
- `tests/test_warp_start_script.py` и `tests/test_warp_client_ctx.py`: изменений не ожидается; падение считается регрессией интеграции acquisition с link, а не поводом удалить проверки.

### 10.4. Команды проверки после реализации

```bash
python -m pytest -q tests/test_warp_cascade.py
python -m pytest -q tests/test_warp_runtime.py tests/test_warp_import.py tests/test_warp_api.py tests/test_warp_service.py
python -m pytest -q tests/test_warp_xray.py tests/test_warp_template.py tests/test_warp_start_script.py tests/test_warp_client_ctx.py
python -m pytest -q tests/test_ipv6_ui_fixes.py tests/test_translation_completeness.py
python -m compileall -q app.py warp_runtime.py warp_service.py managers/xray_manager.py
```

Запуск выполняется из venv проекта. Если конкретный файл тестов отсутствует в реализующей ветке, это фиксируется явно, а команда корректируется по фактическому набору; отсутствие runner или браузера не засчитывается как успешная проверка.

Дополнительно рендерится реальная `server.html` с фикстурной WARP-операцией. В браузерном дымовом тесте проигрываются строки пяти путей, `skip`, частичный успех и три новые ошибки; проверяются отсутствие сырых translation keys, ошибок консоли и обращений к новым неопределённым функциям. Существующий UI-инцидентный тест уже проверяет объявленность WARP-обработчиков (`tests/test_warp_template.py:220-227`).

## 11. Проверяемые критерии приёмки

1. Обычный `/warp/install` без каких-либо новых параметров реализует порядок `existing → sibling → remote → local → gateway` для AmneziaWG и Xray.
2. Для каждой успешной цели журнал содержит ровно одну финальную строку `profile_path` с правильным `kind`; для borrowed-путей указаны UID и протокол источника.
3. Ни один сценарий copy не вызывает `wgcf register` и не меняет `registers_ts`.
4. Удалённый активный или неизвестный по активности источник никогда не используется; одноимённые активные identity на разных UID невозможно создать через install/link/import/repair панели.
5. Несколько инстансов одного UID могут использовать соседний профиль; host-install тратит не более одной новой регистрации на цепочку успешных целей.
6. Регистрация через шлюз оставляет учёт только на шлюзе с `source=gateway`, `source_uid=шлюз` и `target_uid=цель`; исчерпание квоты шлюза видно и не маскируется.
7. Любой путь, включая `existing` и `local`, фиксирует registered только после успешного `_profile_proof` на цели.
8. Неудачная проба восстанавливает прежние файлы либо удаляет только вновь созданные; полупрофиль и ложное `registered=True` не остаются.
9. Повтор установки идемпотентен и не создаёт новый аккаунт при наличии ранее полученного профиля.
10. Хостовая установка изолирует отказ каждой цели, явно пропускает stopped/unknown, сохраняет конкретную ошибку полного провала и освобождает job.
11. Discovery ограничен 4 параллельными probe и 16 серверами; новых регистраций не более двух шлюзов на цель; после soft deadline новые шаги не начинаются.
12. Ни приватный ключ, ни access token, ни `client_id` не попадают в argv, state, operation log или сообщения logger. Файлы identity создаются через SFTP-heredoc с `0600`.
13. Ручной импорт сохраняет URL, request schema, flow и stage map; активный источник завершает операцию с `srv_warp_source_in_use` (HTTP 200 + `operation_id`, затем `state=error`), простое копирование не тратит квоту цели.
14. Все новые стадии, статусы и ошибки переведены в пяти локалях; WARP, translation и frozen-каталог тесты зелёные.
15. Весь перечисленный WARP-набор и новый браузерный дымовой тест проходят без реального Cloudflare. Отчёт содержит команды и фактический вывод, пропуски из-за отсутствующего ПО не выдаются за успех.

## 12. Риски и способы ограничения

| Риск | Ограничение |
|---|---|
| Источник становится активным во время копирования. | Повторная проверка, per-identity lock, атомарный store-guard перед линком. |
| Источник включают после успешной установки цели. | Постоянный cross-host guard возвращает `srv_warp_identity_in_use` второму линку. |
| Аккаунт изменён вручную вне панели. | Live-check источника снижает риск, но не доказывает отсутствие внешнего второго туннеля; это явный остаточный риск, обходить его скрытым удалением нельзя. |
| Старые записи не имеют `conf_hash`. | Перед donor/link хэш вычисляется из фактического санитизированного профиля; пустой хэш не участвует в copy и блокирует активацию до валидации. |
| Панель перезапускается после регистрации, но до записи результата. | Pending/unknown-резервация консервативно тратит квоту; журнал операции после рестарта становится interrupted (`app.py:10205-10239`); retry ищет уже созданный профиль. |
| SSH-поток не отменяется вместе с coroutine. | Мутирующие вызовы не отменяются; мягкие дедлайны проверяются только между ними, собственные command timeout обязательны. |
| Большой инвентарь увеличивает установку. | 16 серверов, 4 probe, 90 секунд discovery, 2 gateway-attempt и два soft deadline. |
| Профиль шлюза позже понадобится самому шлюзу. | Он не удаляется и не перезаписывается; cross-host guard позволяет активировать его только после отвязки цели либо предлагает выбрать другой аккаунт. |
| Старый UI или сторонний клиент не знает новых статусов. | Поля аддитивны; неизвестные статусы не должны считаться usable. Backend повторно валидирует каждый выбор. |
| Ошибка в одной из пяти локалей. | Точечные key-set/frozen-hash тесты и реальный браузерный дымовой тест обязательны. |

Предполагается один процесс панели, как и у текущего in-memory реестра `_WARP_JOBS` (`app.py:833-858`). Постоянный store-guard сохраняет запрет после рестарта, но process-local identity lock не является распределённой блокировкой. Запуск нескольких writer-процессов панели без общей файловой блокировки не поддерживается этой фичей и должен быть запрещён эксплуатационной конфигурацией.

## 13. Откат

1. Откатываются только код, шаблон, переводы и тесты через проверенный релизный бэкап; `data.json`, его ключ и WARP state store не затираются.
2. Миграции версии state нет. Старый код сохраняет неизвестные поля при миграции (`warp_service.py:360-393`), а старый подсчёт квоты продолжит видеть `pending/unknown` по `ts`.
3. Перед откатом кода выгружается список `profile_origin` и активных `conf_hash`. Если одна identity активна на нескольких UID из-за внепанельных действий, оставляется не более одна; новые записи не удаляются автоматически.
4. Уже созданные профили и учёт регистраций не удаляются: это предотвращает повторный расход квоты после возврата кода. Поля `profile_origin` и `last_handshake_at` старый runtime просто игнорирует.
5. После отката выполняются прежний WARP-набор, проверка `/warp/status` и контроль активных линков. Операции, бывшие `running`, не возобновляются автоматически; текущий loader уже помечает их interrupted (`app.py:10225-10239`).

## 14. Матрица сценариев приёмки

| Сценарий | Ожидаемое поведение | Как проверяется |
|---|---|---|
| Полный рабочий профиль на цели | `existing`, нет регистрации и квоты | Юнит 1; журнал `profile_path` |
| Битый/нерабочий профиль цели и рабочий сосед | Снимок цели восстановим, затем `sibling` | Юниты 2, 21 |
| Активный сосед на том же UID | Копирование разрешено, источник не меняется | Юнит 3 |
| Host-install двух пустых инстансов | Первая регистрация, вторая sibling-copy | Юнит 4; один `wgcf register` |
| Неполный сосед | Пропуск без регистрации на соседе | Юнит 5 |
| Xray-цель и AmneziaWG-донор | Пакет скопирован, proof Xray, start.sh отсутствует | Юниты 6, 27 |
| Неактивный удалённый профиль | `remote`, квота не меняется | Юнит 7 |
| Удалённый state-link активен | `in_use`, переход дальше | Юнит 8 |
| Удалённый live tunnel активен без state-link | Fail-closed пропуск | Юнит 9 |
| Live state источника неизвестно | `unknown`, копирование запрещено | Юнит 10 |
| Гонка активации одной identity | Только один cross-host линк | Юниты 11–13 |
| Нет ни одного сохранённого профиля | `local`, квота цели | Юнит 14 |
| Квота цели исчерпана, donor существует | Copy разрешено | Юнит 15 |
| TLS/SNI на цели закрыт | `gateway`, учёт на шлюзе | Юнит 16 |
| Квота первого шлюза исчерпана | Пропуск с UID, попытка следующего | Юнит 17 |
| Неизвестный исход `wgcf register` | `unknown` остаётся в квоте, повтор не обходит лимит | Юниты 18–19 |
| Новый аккаунт не даёт хендшейк на цели | Нет серии новых аккаунтов; ошибка handshake | Юнит 20 |
| Одна цель stopped, другая успешна | Частичный успех и явный `skip` | Юнит 22 |
| Все цели stopped | `srv_warp_no_targets`, нет SSH-регистрации | Юнит 23 |
| Повтор после interrupted | Только reuse, новых регистраций нет | Юнит 24 |
| Больше 16 удалённых серверов | Ограниченный перебор и строка `source_limit` | Юнит 25 |
| Более двух потенциальных шлюзов | Не более двух попыток регистрации | Юнит 26 |
| Ручной импорт активного источника | 409 `srv_warp_source_in_use`, UI не выбирает источник | Юнит 28 + браузерный дымовой тест |
| Все пути закрыты разными причинами | `srv_warp_cascade_exhausted`, причины видны в `source_skip` | Юнит 30 + тест приоритета ошибок |
| Все регистрационные пути закрыты квотой | Существующий `srv_warp_quota_exhausted` | Юнит 17 |
| SNI закрыт, шлюзов нет | Существующий `srv_warp_register_api_unreachable` | Отдельный тест приоритета ошибок |

## 15. Принятые решения и допущения

Открытых вопросов к владельцу нет; потенциально спорные места решены следующим образом.

1. **Удалённый профиль копируется, а не перемещается.** Оригинал не удаляется и не отключается. Безопасность обеспечивается неактивностью на момент copy и постоянным запретом одновременного cross-host линка.
2. **Активный удалённый источник не используется даже при явном ручном выборе.** Это намеренное ужесточение небезопасного поведения, а не новая опция.
3. **Соседи на одном UID могут быть активными одновременно.** Исключение действует только внутри одного сервера и соответствует существующему sibling-path (`warp_runtime.py:421-454`).
4. **Неактивный сосед допустим.** Иначе host-install не мог бы передать только что созданный, но ещё не залинкованный профиль следующему инстансу без повторной регистрации.
5. **Квота учитывает только регистрации.** Исторические записи `import` не удаляются и продолжают участвовать в старом окне; новые copy-записи не создаются. За окном в семь дней поведение legacy-записей не меняется.
6. **`source_uid` в gateway-записи — это шлюз.** Цель обозначается отдельными `target_uid/target_protocol`, чтобы не менять смысл существующего поля (`warp_service.py:652-673`).
7. **Профиль шлюза сохраняется.** Это делает retry идемпотентным и не требует второй регистрации. Удаление оригинала после успеха не производится.
8. **После создания нового аккаунта неуспешный хендшейк прекращает регистрационный каскад.** Иная identity не решает доказанную проблему dataplane цели и не должна расходовать следующие квоты.
9. **Выбор детерминирован.** Используются порядок серверов и протоколов в инвентаре; активные проверенные соседи имеют приоритет над неактивными.
10. **Ограничения 16/4/90/2/600/1800 являются продуктовыми константами**, а не настройками UI. Их изменение возможно кодом после отдельного измерения на большом инвентаре.
11. **State version остаётся 1.** Поля аддитивны; повышение версии создало бы риск разрушительного отката, который текущая миграция специально предотвращает (`warp_service.py:360-367`).
12. **Одна панель и один writer-процесс.** Распределённая регистрация нескольких экземпляров панели не входит в объём; общий store-guard обязателен даже при этой допущении.
13. **Необязательный `client_id` входит в identity.** Иначе профиль, которому нужны registration bytes, может работать на источнике и не работать на Xray-цели; текущий Xray уже связывает этот файл с `device_id` (`managers/xray_manager.py:1971-1987`).
14. **Новые эндпоинты не нужны.** Расширяются существующий runtime и аддитивные строки `/warp/import/sources`; ручной UI остаётся доступным как запасной путь.
15. **Переводы готовятся для всех пяти локалей сразу.** Ни один новый машинный код не должен отображаться пользователю как сырой ключ.

## 16. Итоговый перечень файлов реализации

Обязательно изменить:

- `warp_runtime.py`;
- `warp_service.py`;
- `app.py`;
- `managers/xray_manager.py`;
- `templates/server.html`;
- `translations/en.json`;
- `translations/ru.json`;
- `translations/fr.json`;
- `translations/fa.json`;
- `translations/zh.json`;
- `tests/test_warp_runtime.py`;
- `tests/test_warp_import.py`;
- `tests/test_warp_api.py`;
- `tests/test_warp_service.py`;
- `tests/test_warp_xray.py`;
- `tests/test_warp_template.py`;
- `tests/test_ipv6_ui_fixes.py`.

Добавить:

- `tests/test_warp_cascade.py`.

Проверить без плановых изменений:

- `tests/test_warp_start_script.py`;
- `tests/test_warp_client_ctx.py`;
- смежные backup/state тесты, если реализация затронет сериализацию WARP state.

## 17. Критерии завершения реализации

- Все пункты разделов 1–9 реализованы без сокращения каскада и без новых обязательных действий пользователя.
- Добавлены все тесты раздела 10.2 либо эквивалентные по проверяемому свойству с явным соответствием номеров.
- Выполнены команды и браузерный дымовой тест из раздела 10.4; вывод записан в отчёт реализации.
- Матрица раздела 14 полностью закрыта проверками.
- Отчёт содержит список изменённых файлов, фактические результаты тестов, доказательство отсутствия секретов в argv/log/state, обнаруженные ограничения и план отката.
- Код не считается принятым, если успешная установка не имеет строки пути получения профиля, если copy расходует квоту, если активный удалённый источник можно выбрать или если registered фиксируется без целевого хендшейка.
