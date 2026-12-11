# P2: модель конкурентности чтения состояния data.json (T014)

Статус: дизайн, гейт для T015–T017. Поведение продакшн-кода этим документом
не меняется. База: ветка `feat/p2-state` от `ddcdbe5` (выложенный прод-код P1).
§«P2 design» и «P2 review outcome» в `plan.md` — требования к этому документу;
нумерация строк ниже — по дереву `ddcdbe5` (в других деревьях те же места
сдвинуты, напр. ветка uninstall в плане цитируется как `app.py:11059-11163`,
здесь это `app.py:13401-13535`).

Граф: запрос `graphify query "P2 чтение состояния data.json конкурентность
snapshot mtime cache perform_mass_operations api_delete_server commit_finalize"`
выполнен перед чтением кода; граф содержит исторические копии
(`backups/…`, `merge-work/`), поэтому каждая строка сверена с кодом ветки.

## 1. Примитивы сегодня

- `DATA_LOCK = asyncio.Lock()` — `app.py:830`. Сериализует только корутины
  одного event loop; синхронные потоки (threadpool sync-хэндлеров, Telegram)
  он не останавливает.
- `STATE_FILE_LOCK = threading.RLock()` — `peer_recovery.py:22`. Потоковый
  замок поверх физической замены файла.
- `load_data()` — `app.py:912-995`. Нет файла → `{}` с дефолтами
  (913-917); невалидный JSON → исключение `json.load` (не маскируется);
  дефолты settings/серверов вставляются в возвращаемый словарь при каждом
  чтении (918-985); legacy plaintext SSH-поля запечатываются и при этом
  чтение **пишет** через `save_data(data)` (988-994). Чтение не чистое.
- `save_data(data)` — `app.py:998-1012`. Только внутри `STATE_FILE_LOCK`:
  проверка `_recovery_generation` текущего файла против снимка
  (1002-1006, `peer_recovery.py:23`), запечатывание секретов (1011),
  `atomic_json(DATA_FILE, data)` (1012; `peer_recovery.py:126-128` →
  `atomic_bytes` 109-123: tempfile+fsync+`os.replace`+fsync каталога).
- `RecoveryStore.commit(...)` — `peer_recovery.py:337-371`. Готовит
  запечатанный recovery-снимок с аудитом (347-362), проверяет
  `sha256(current) == sha256(before)` (363-365), заменяет данные
  `atomic_bytes` (366), затем дописывает аудит `committed` (367-369).
  Контракт в docstring (338): «under DATA_LOCK + STATE_FILE_LOCK online, or
  PanelLease offline» — сам `commit` замок **не берёт**, это обязанность
  вызывающего.
- `commit_finalize(...)` — `peer_finalization.py:201-204`: тонкая обёртка
  `RecoveryStore(data_file).commit(...)`.
- Прямые вызывающие `store.commit` в обход `commit_finalize`: ordinary
  restore `app.py:18686`, orphan recovery `app.py:18883`,
  `panel_backup.py:355` (staged archive), `scripts/panel_recovery.py:52,78`
  (offline, под `PanelLease`).

## 2. Классификация: две независимые оси

Назначение чтения (ось 1) и область повторного использования (ось 2)
классифицируются **независимо**; тип запроса/роута значения не имеет.

Назначение:

| Класс | Смысл | Можно ли кэшировать/снапшотить |
|---|---|---|
| authoritative decision | значение кормит guard, ownership-проверку, read-modify-write или commit | нет: свежее чтение под локами прямо перед решением |
| display | значение только рендерится/возвращается | да: снимок запроса (T015) или opt-in mtime-кэш (T016) |
| read-only remote collection | снимок описывает только уже выполненную/планируемую удалённую работу (SSH-цели, собираемые счётчики) | да, но только как описание удалённой работы; после `await` он никогда не переавторизует операцию и не становится основой commit |

Область:

| Класс | Смысл |
|---|---|
| critical section | одно чтение внутри одного захвата `DATA_LOCK` (+ `STATE_FILE_LOCK`, где нужен commit) |
| request | один снимок на запрос (middleware/`request.state`), общий для хэндлеров и шаблонов этого запроса |
| cross-request | фоновые циклы, Telegram-бот, воркеры; живут дольше запроса |

Запрещено: глобальный изменяемый кэш без scope (request или generation);
превращение существующих `load_data()` вызовов в кэшированные чтения
(T016 — только новый явный API вида `load_display_data_cached()` для
одобренных display-потребителей; семантика `load_data()` не меняется).

## 3. Lock-модель

Порядок захвата — всегда один: **`DATA_LOCK` → `STATE_FILE_LOCK`** (никогда
наоборот). `DATA_LOCK` держит RMW-окно между корутинами; `STATE_FILE_LOCK`
держит физическую замену файла и проверку поколения внутри `save_data` /
явных секций. SSH **никогда** не выполняется под этими локами: паттерн
«короткое чтение под локом → SSH без лока → перечитывание и проверка под
локом → commit» повторяется в `_propagate_user_state` (`app.py:3433-3512`:
чтения 3434, 3446, перечитывание после connect 3465, после проверки пира
3481, финальное 3503), `_finalize_and_remove_peer` (SSH 3073-3087 вне лока,
commit-окно 3100-3121), `connection_service.create_user_connection`
(`connection_service.py:165-173` preflight → SSH 176-191 → повторная
валидация 197-213), `api_orphan_recovery` (digest до SSH `app.py:18846`,
probe 18854 вне лока, digest-повтор 18864), `sync_user_traffic_and_state`
(снимок 5047 → scrape вне лока → reload+apply+save 5053-5057),
`api_delete_server` (см. §6). Отдельно: `SERVER_MUTATION_LOCK`
(`app.py:836`) сериализует инвентарные операции над серверами и не заменяет
`DATA_LOCK`. Синхронные писатели (Telegram-поток, sync-хэндлеры threadpool)
берут только `STATE_FILE_LOCK` внутри `save_data` — их RMW не сериализован
`DATA_LOCK` (см. отклонение D7).

## 4. Правила свежести после `await`

1. Снимок никем не пересекает `await`, который может вести к записи. После
   любого SSH/`await` снимок годится только как read-only remote collection.
2. Перед каждым authoritative decision/commit — свежее `load_data()` под
   `DATA_LOCK` (+ `STATE_FILE_LOCK` для commit-путей, §5), взятое
   непосредственно перед решением.
3. Свежая копия сверяется с ожидаемым до коммита: identity/revision
   (`_propagate_user_state`: `access_revision` и `_user_connection_identity`
   на 3450, 3471, 3485, 3507), список ownership-id
   (`api_delete_server` 6963-6968), uid+id+baseline
   (`api_uninstall_protocol` 13467-13482), полный digest документа
   (`api_orphan_recovery` 18855, 18864-18868), endpoint-поля
   (`exit_link_service._record_link` 180-182), индекс+поля сервера
   (`_rkn_server_index`, `app.py:7378-7385`).
4. Несовпадение = отказ без записи (409/`recovery_state_changed`), а не
   «исправить по старому снимку».
5. `load_data()` внутри одной критической секции без `await`/решения/записи
   между чтениями может быть сокращён до одного снимка секции (это и есть
   объём T017); чтение после `await` сокращать нельзя.

## 5. Границы гарантий mtime-кэша (T016, только если будет оправдан)

Ключ записи: `(абсолютный путь, generation, mtime_ns, size)`. Гарантия
исчерпывается наблюдаемыми `mtime_ns`+`size`(+generation): совпадение ключа
доказывает лишь, что **наблюдаемые** метаданные не изменились. Оно не
доказывает неизменность содержимого: запись в тот же тик ФС с тем же
размером, `os.utime` с восстановлением mtime, внешняя замена файла другим
процессом с сохранёнными mtime/size — всё это неотличимо. Поэтому
кэшированные чтения **запрещены для security/decision/RMW** безусловно;
разрешены только opt-in display-потребителям. Дополнительно: кэш обязан
отдавать независимую копию (вызывающие мутируют возвращаемый словарь:
Bearer-путь переписывает запись токена `app.py:6002-6006`, `/users` пишет
`connections_count` в пользователей снимка); ошибка чтения никогда не
маскируется старой записью; отсутствующий файл никогда не кэшируется как
`{}`; неуспешный `stat` → свежее чтение (или ошибка для decision-путей,
которых кэш не касается). Generation — счётчик процесса per absolute path,
потокобезопасный, не путать с дисковым `_recovery_generation`
(`peer_recovery.py:23`).

Обязательные точки инвалидации (generation bump):

1. `save_data()` — после `atomic_json` (`app.py:1012`), внутри
   `STATE_FILE_LOCK`. Покрывает и чтение с запечатыванием (`app.py:994`).
2. Центрально в `RecoveryStore.commit()` — сразу после замены данных
   `atomic_bytes(self.data_file, output)` (`peer_recovery.py:366`) и **до**
   audit-write (369): авария между заменой и аудитом не должна оставлять
   кэш, отдающий до-коммитную версию. Хук только в `commit_finalize` не
   достаточен: прямые `store.commit` вызывающие перечислены в §1.

## 6. Минимальный инвентарь decision reads (обязателен для T014)

Все строки — дерево `ddcdbe5`. Класс: **D** = authoritative decision,
**R** = read-only remote collection, **V** = display. Область: **CS** =
critical section, **REQ** = request, **XR** = cross-request.

| Место | Что решает | Класс/область |
|---|---|---|
| `get_current_user` `app.py:3772` (чтение 3776) | сессионный пользователь жив/не disabled/не `role=none` | D / REQ, но свежее при каждом вызове |
| `_check_admin` `app.py:5969` (чтения 5990, свежее 6002) | Bearer-resolve токена; запись `last_used_at` (6006) | D / REQ (результат кэшируется на `request.state` 5978-5980 — только резолв, не документ) |
| `_require_admin_strict` `app.py:6045` (через `_check_admin` 6077) | admin-only + same-origin/host | D / REQ |
| `_refresh_panel_access` `app.py:404` (чтение 407) | наполняет cross-request кэш allowlist `_PANEL_ACCESS` (398-421) | D / XR — см. D5 |
| `_propagate_user_state` `app.py:3429` (3434, 3446, 3465, 3481, 3503) | revision/identity до и после каждого SSH | D+R / CS×5 |
| peer-accounting preflight: `_traffic_removal_guard` `app.py:3390`, `ownership_rows` `peer_accounting.py:42`, `guard_user_deletions` `peer_accounting.py:83-92` | блокировка деструктивных операций при живых ownership-строках | D / CS |
| mass-operation plan/commit `perform_mass_operations` `app.py:3532` | toggle-commit 3540-3545; plan-снимок 3547; `run_server_ops` 3566; delete-commit 3580-3582; create-commit 3612-3614; финальный cleanup 3627-3633 с `require_unowned` 3630 | D+R / CS на commit, R / XR-plan — см. D4 |
| `_server_identity` `app.py:6433` (чтение 6434) | индекс→uid, отказ 409 при смене identity | D / REQ |
| delete-server guard и два probe: `api_delete_server` `app.py:6831` | внешний guard по снимку 6851-6854; inner-check 6862; panel-only reload 6869; archive pre-probe 6935; probe вне лока 6937-6946; финальная свежесть+ownership 6949-6968 | D / CS; внешний снимок — только guard |
| RKN store/drop/identity: `_rkn_store_record` `app.py:7388` (7398), `_rkn_drop_record` `app.py:7409` (7411), identity-повтор `_rkn_ssh_run` 7424 | запись только в reload-под-локом после SSH | D / CS |
| traffic commit `sync_user_traffic_and_state` `app.py:5042` | снимок 5047 → scrape вне лока → reload+apply+save 5053-5057 | D+R / CS на commit |
| Telegram language `telegram_bot.py:1084` (1088→1092) и auto-create `telegram_bot.py:1130` (save 1195; данные вызывающего 1636/1653) | RMW из синхронного потока бота, колбэки `app.py:4710-4714` | D / XR — см. D7 |
| connection-service preflight `connection_service.py:160` (166), повторная валидация 198; delete `connection_service.py:239` (246, свежее 263) | eligibility/rate/ownership до и после SSH | D / CS |
| exit-link record write `exit_link_service.py:163` `_update_record` (165→171), `:174` `_record_link` (177→184, endpoint-сверка 180-182) | публикация link только при неизменных endpoint | D / CS |

## 7. Существующие отклонения (задокументированы, не благословлены)

- **D1. Uninstall без финального reload (non-archive ветка).** Данные
  загружены до SSH (`app.py:13407`), `remove_container` выполняется
  13452-13458, затем до-SSH снимок мутируется и сохраняется дважды
  (`save_data` 13500 и 13511) без финального перечитывания. Параллельный
  писатель во время SSH теряется. Archive-ветка того же хэндлера делает
  правильно: reload под `DATA_LOCK`+`STATE_FILE_LOCK`, сверка uid+id+baseline
  (`app.py:13461-13493`).
- **D2. `commit_finalize` без явного `STATE_FILE_LOCK` у вызывающего.**
  Panel-only delete (`app.py:6910-6914`, под `DATA_LOCK` 6867), archive
  delete (`app.py:6985`, под `DATA_LOCK` 6948), `_finalize_and_remove_peer`
  (`app.py:3115-3117`) и unlink (`app.py:16718-16720`) полагаются на
  контракт `RecoveryStore.commit` (§1), который сам замок не берёт.
  Синхронный писатель через `save_data` между проверкой before-hash
  (`peer_recovery.py:363-365`) и заменой (366) может быть перезаписан.
  Контраст — правильные секции: uninstall-archive `app.py:13462`,
  ordinary restore `app.py:18683`, orphan recovery `app.py:18841,18862`.
- **D3. Bearer `last_used_at` без `DATA_LOCK`.** `_check_admin` перечитывает
  свежее перед записью (`app.py:6002-6006`), но RMW-окно между чтением и
  `save_data` не сериализовано; `STATE_FILE_LOCK` защищает только запись.
- **D4. Plan-снимок `perform_mass_operations`.** `data = load_data()`
  (`app.py:3547`) вне `DATA_LOCK` строит список SSH-операций (3555-3561) и
  пересекает SSH-`await`. Допустим только как R: commits перечитывают
  (3580, 3612, 3627), удаление идёт по id, финал — `require_unowned` (3630).
- **D5. `_PANEL_ACCESS` cross-request security-кэш.** Пересобирается только
  на старте (`app.py:4723`) и при сохранении настроек (`app.py:18128`);
  внешние правки `panel_access`/хостов серверов не видны до рестарта. Для
  T016 это прецедент с противоположной семантике: mtime-ключ изменил бы
  поведение security-потребителя.
- **D6. `load_data()` не является чистым чтением** (§1): дефолты в
  возвращаемом словаре и запечатывание с записью. Кэш, отдающий общий
  словарь, заморозил бы дефолты и пропустил мутации вызывающих в кэш.
- **D7. Синхронные RMW-писатели вне `DATA_LOCK`.** Telegram-бот получает
  `load_data`/`save_data` колбэками (`app.py:4710-4714`); sync-хэндлеры
  FastAPI идут в threadpool. `asyncio.Lock` из этих потоков не берётся —
  сериализуется только физическая запись. RMW-дисциплина там держится на
  коротком окне чтение→запись, а не на локе.
- **D8. Частичная защита `save_data`.** Отказ по stale-снимку срабатывает
  только если текущий файл несёт `_recovery_generation`, отличный от
  снимка (`app.py:1002-1006`). Обычные пути полагаются на reload-дисциплину
  вызывающих (§4), а не на этот guard.

## 8. Тест-требования (из P2 review outcome)

1. Request-снимок — per request и никогда не шарится между запросами.
2. Каждый писатель инвалидирует кэш, в т.ч. при принудительно одинаковых
   mtime/size.
3. Truncate → невалидный JSON = ошибка, а не старое значение.
4. Мутация возвращённого словаря не трогает ни кэш, ни диск.
5. Параллельные читатели/писатели никогда не видят частично обновлённый
   документ.
6. Generation различается per `DATA_FILE`.
7. Mass-operations: гонка два сервера + параллельный писатель сохраняет все
   изменения.
8. Late connection перед plain delete → 409.
9. Новые тесты обязаны падать на варианте «один снимок на всю операцию».

Характеризация T017 (этот шаг, без изменения продакшн-кода) реализована
тестами: `test_server_crud_races` —
`test_delete_preserves_parallel_writer_on_other_servers_and_settings`,
`test_plain_delete_late_connection_on_removed_server_returns_409`,
`test_panel_only_delete_preserves_writer_after_outer_snapshot`,
`test_archive_blocking_delete_preserves_writer_during_probe`,
`test_perform_mass_operations_two_server_barrier_preserves_writer`;
`test_server_delete_accounting` —
`test_archive_aborts_when_blocked_row_moves_server_after_probe`,
`test_archive_preserves_parallel_writer_changes_made_during_probe`,
`test_panel_only_delete_preserves_writer_after_outer_snapshot`
(дополняя существующие `test_archive_aborts_when_ownership_changes_after_the_probe`,
`test_row_appearing_during_plain_delete_is_not_dropped`,
`test_delete_merges_concurrent_user_and_connection_changes`).

## 9. Порядок дальнейших шагов

T014 (этот документ) → T017 characterization (тесты выше; сокращать можно
только повторные чтения внутри одной критической секции без
`await`/решения/записи между ними) → T015 (`/users` пилот, честная цель
~4 → 2 физических чтений, auth не кэшируется) → T016 (последним и
опционально: один display-потребитель, отдельный API, центральная
инвалидация §5). Подсчёт по дереву `ddcdbe5` — приложения A/B ниже.

## Приложение A. Полный инвентарь чтений `load_data` (дерево `ddcdbe5`)

Метод подсчёта: строка продакшн-кода, содержащая вызов `load_data(` /
`self.load_data(` / `self._load_data(` (включая wiring лямбды `app.py:3004` и
декоратор `app.py:3531`; определение `app.py:912` помечено отдельно).
Владелец — ближайшая окружающая функция по AST. Классификация остатка
вне §6: владелец, который в той же функции сохраняет данные, — D (RMW);
страничные/GET-владельцы без записи — V/REQ; мониторы и фоновые циклы —
XR; чтения перед SSH-сбором — R. Точные decision-владельцы — таблица §6.

### A1. `app.py` (часть 1)

- `_refresh_panel_access`: app.py:407 · `_lifecycle_identity_for`: app.py:790 ·
  `_lifecycle_dependents`: app.py:807 · определение `load_data`: app.py:912 ·
  module wiring: app.py:3004 · `_finalize_and_remove_peer`: app.py:3032, app.py:3102
- `_propagate_user_state`: app.py:3434, app.py:3446, app.py:3465, app.py:3481, app.py:3503 ·
  decorator `guard_user_deletions`: app.py:3531
- `perform_mass_operations`: app.py:3540, app.py:3547, app.py:3627 ·
  `run_server_ops` (влож.): app.py:3566, app.py:3580, app.py:3612
- `sync_users_with_remnawave`: app.py:3696, app.py:3715, app.py:3743 ·
  `get_current_user`: app.py:3776 · `cheburcheck_enabled`: app.py:3809 ·
  `tpl`: app.py:3862 · `web_manifest`: app.py:3907
- `_torrent_prune_marks`: app.py:4597 · `_subscriptions_monitor_loop`: app.py:4666 ·
  `_conn_monitor_loop`: app.py:4686 · `startup`: app.py:4722
- `run_auto_backups_if_due`: app.py:4940, app.py:4949 ·
  `sync_user_traffic_and_state`: app.py:5047, app.py:5054
- `cheburcheck_targets`: app.py:5113 · `_cheburcheck_enabled_servers`: app.py:5147 ·
  `_cheburcheck_wait_out_quiet_hours`: app.py:5183 · `cheburcheck_background_loop`: app.py:5197 ·
  `_run_cheburcheck_one`: app.py:5292 · `periodic_background_tasks`: app.py:5583
- `login_page`: app.py:5623 · `index`: app.py:5663 · `server_detail`: app.py:5693 ·
  `worker_page`: app.py:5717 · `users_page`: app.py:5733 · `my_connections_page`: app.py:5751
- `api_initial_setup`: app.py:5792 · `api_telegram_webapp_auth`: app.py:5888, app.py:5903 ·
  `api_login`: app.py:5924, app.py:5948 · `_check_admin`: app.py:5990, app.py:6002
- `_ssh_onboarding_endpoint`: app.py:6136 · `api_ssh_onboarding_confirm`: app.py:6198 ·
  `api_worker_install`: app.py:6240, app.py:6254 · `api_worker_settings`: app.py:6281, app.py:6301 ·
  `api_worker_section`: app.py:6315 · `api_ssh_trust_inspect`: app.py:6348 ·
  `api_ssh_trust_status`: app.py:6363 · `api_ssh_trust_confirm`: app.py:6416 ·
  `unchanged` (влож.): app.py:6425 · `_server_identity`: app.py:6434
- `api_add_server`: app.py:6663 · `edit` (влож.): app.py:6690, app.py:6720 ·
  `api_server_ping`: app.py:6755 · `api_reorder_servers`: app.py:6798, app.py:6809

### A2. `app.py` (часть 2)

- `api_delete_server`: app.py:6851 · `delete` (влож.): app.py:6862, app.py:6869, app.py:6935, app.py:6949 ·
  `api_reboot_server`: app.py:7019 · `api_clear_server`: app.py:7044 ·
  `clear` (влож.): app.py:7064, app.py:7075, app.py:7106 · `api_server_stats`: app.py:7144
- `_rkn_store_record`: app.py:7398 · `_rkn_drop_record`: app.py:7411 ·
  `_rkn_ssh_run`: app.py:7424, app.py:7432 · `_rkn_ssh_capture`: app.py:7454, app.py:7462 ·
  `api_rknblock_install`: app.py:7485 · `_rkn_install_phases`: app.py:7514, app.py:7539 ·
  `_run_rknblock_install`: app.py:7551 · `api_rknblock_uninstall`: app.py:7627 ·
  `api_rknblock_enable`: app.py:7663 · `api_rknblock_update`: app.py:7693 ·
  `api_rknblock_repair`: app.py:7726 · `api_rknblock_options`: app.py:7796
- `_fetch_rkn_scan_output`: app.py:7981 · `api_rkn_scans`: app.py:7997, app.py:8010 ·
  `api_rkn_scans_clear`: app.py:8049 · `_warp_store_tos`: app.py:8194 ·
  `_warp_post`: app.py:8346 · `api_srv_warp_status`: app.py:8399 ·
  `api_srv_warp_install`: app.py:8415 · `api_srv_warp_import`: app.py:8487 ·
  `api_srv_warp_import_sources`: app.py:8540 · `api_srv_warp_failover`: app.py:8665, app.py:8677 ·
  `api_rkn_scan_flags`: app.py:8704
- `api_cheburcheck_run_all`: app.py:8771 · `api_cheburcheck_flags`: app.py:8806 ·
  `api_cheburcheck_get`: app.py:8833 · `api_cheburcheck_run`: app.py:8871 ·
  `api_cheburcheck_settings_get`: app.py:8896 · `api_cheburcheck_settings_set`: app.py:8947 ·
  `api_cheburcheck_token_check`: app.py:9040 · `_rkn_note_boot_state`: app.py:9081 ·
  `rkn_boot_restore_migration`: app.py:9111 · `_rkn_migration_finish`: app.py:9175 ·
  `icmp_echo_unblock_migration`: app.py:9241 · `_icmp_echo_migration_finish`: app.py:9277
- `api_check_server`: app.py:9291 · `api_used_ports`: app.py:9589 ·
  `api_xray_selfsteal_plan`: app.py:9659 · `api_xray_selfsteal_apply`: app.py:9720 ·
  `api_ipv4_status`: app.py:9969 · `api_ipv4_egress`: app.py:10005 ·
  `api_ipv4_ingress`: app.py:10106 · `api_ipv4_ingress_recreate`: app.py:10144

### A3. `app.py` (часть 3)

- `api_install_protocol`: app.py:10602, app.py:10999 · `api_socks5_get_credentials`: app.py:11050 ·
  `api_socks5_update_credentials`: app.py:11073 · `api_proxy_status`: app.py:11232 ·
  `api_proxy_install`: app.py:11314 · `api_proxy_settings`: app.py:11401 ·
  `api_proxy_port_check`: app.py:11474 · `api_proxy_create_account`: app.py:11506 ·
  `api_proxy_update_account`: app.py:11546 · `api_proxy_delete_account`: app.py:11593 ·
  `api_proxy_toggle_account`: app.py:11629 · `api_proxy_account_key`: app.py:11667
- `api_exit_peers`: app.py:11699 · `api_exit_peer_add`: app.py:11726 ·
  `api_exit_peer_remove`: app.py:11753 · `api_exit_nodes`: app.py:11783 ·
  `api_exit_link`: app.py:11795 · `api_exit_link_dns`: app.py:11874 ·
  `api_exit_link_failover_check`: app.py:11955 · `api_smartroute_install`: app.py:11982
- `_awg_plugin_updater`: app.py:12280 · `_run_awg_plugin_update`: app.py:12421 ·
  `api_awg_settings_get`: app.py:12542 · `api_awg_settings_save`: app.py:12566 ·
  `api_xray_fingerprint_get`: app.py:12667 · `api_xray_fingerprint_save`: app.py:12693 ·
  `api_xray_encryption_state`: app.py:12727 · `api_xray_encryption_toggle`: app.py:12751 ·
  `api_xray_core_version`: app.py:12788 · `api_xray_update`: app.py:12827 ·
  `_run_xray_update`: app.py:12855 · `_invalidate_ip_status_for_server`: app.py:13026 ·
  `api_ip_status`: app.py:13088 · `api_server_ipv6_preference`: app.py:13136 ·
  `api_docker_ipv6_apply`: app.py:13176 · `api_instance_ipv6`: app.py:13273 ·
  `api_ipv6_operation`: app.py:13380
- `api_uninstall_protocol`: app.py:13407, app.py:13435, app.py:13450, app.py:13463 ·
  `api_protocol_backups_list`: app.py:13564 · `api_protocol_backup_create`: app.py:13591 ·
  `api_protocol_backup_download`: app.py:13630 · `api_protocol_backup_upload`: app.py:13695 ·
  `api_protocol_backup_restore`: app.py:13740 · `api_protocol_backup_delete`: app.py:13793
- `_instance_copy_apply`: app.py:13939 · `_instance_copy_rollback_panel`: app.py:13995 ·
  `_run_instance_copy`: app.py:14040 · `api_instance_copy_preflight`: app.py:14128 ·
  `api_instance_copy_start`: app.py:14170 · `api_container_toggle`: app.py:14280 ·
  `api_server_config`: app.py:14364, app.py:14372, app.py:14401 ·
  `api_ssh_cooldown`: app.py:14429 · `api_peer_poll_interval`: app.py:14458 ·
  `api_host_tuning`: app.py:14472 · `api_wgeasy_preview`: app.py:14496

### A4. `app.py` (часть 4)

- `api_rename_protocol`: app.py:14538 · `api_set_protocol_public_endpoint`: app.py:14573 ·
  `api_set_protocol_config_name`: app.py:14643 · `smartroute_timer_migration`: app.py:14725 ·
  `_smartroute_timer_migration_finish`: app.py:14749 · `restore_public_port_forwards`: app.py:14797 ·
  `current` (влож.): app.py:14926 · `api_check_protocol_port`: app.py:14982 ·
  `api_wgeasy_import`: app.py:15018 · `api_server_config_save`: app.py:15077, app.py:15164, app.py:15195, app.py:15250
- `api_nginx_site_get`: app.py:15319 · `api_nginx_site_save`: app.py:15343 ·
  `api_get_connections`: app.py:15367 · `api_add_connection`: app.py:15431 ·
  `api_remove_connection`: app.py:15503 · `api_edit_connection`: app.py:15529 ·
  `api_clear_conn_warnings`: app.py:15561 · `api_torrent_plugin_state`: app.py:15649 ·
  `api_torrent_plugin_flags`: app.py:15661 · `_torrent_plugin_persist`: app.py:15675 ·
  `_torrent_plugin_finish`: app.py:15707 · `api_torrent_plugin_install`: app.py:15726 ·
  `api_torrent_plugin_uninstall`: app.py:15753 · `api_torrent_plugin_settings`: app.py:15777 ·
  `api_torrent_plugin_enabled`: app.py:15805 · `api_torrent_plugin_mode`: app.py:15827 ·
  `api_torrent_plugin_refresh`: app.py:15854 · `api_torrent_plugin_marks_clear`: app.py:15875
- `api_rename_connection`: app.py:15895, app.py:15943 · `api_set_connection_speed`: app.py:15983 ·
  `api_save_connection_config`: app.py:16052 · `api_get_connection_config`: app.py:16087, app.py:16142 ·
  `api_toggle_connection`: app.py:16185 · `api_list_users`: app.py:16210 ·
  `api_add_user`: app.py:16273, app.py:16351 · `api_update_user`: app.py:16370 ·
  `api_delete_user`: app.py:16438 · `api_toggle_user`: app.py:16458, app.py:16468 ·
  `api_reset_user_traffic`: app.py:16482
- `api_add_user_connection`: app.py:16514, app.py:16523, app.py:16595 ·
  `api_unlink_user_connection`: app.py:16646, app.py:16708 · `api_get_user_connections`: app.py:16736 ·
  `api_my_connections`: app.py:16923 · `api_user_share_setup`: app.py:16979 ·
  `share_page`: app.py:17010 · `api_share_auth`: app.py:17026 · `api_share_connections`: app.py:17041 ·
  `api_share_config`: app.py:17062 · `api_my_connection_config`: app.py:17108 ·
  `api_split_tunnel_get`: app.py:17158 · `api_split_tunnel_save`: app.py:17174 ·
  `api_split_tunnel_public`: app.py:17200 · `settings_page`: app.py:17282
- `api_subscription_status`: app.py:17757 · `api_subscription_settings_save`: app.py:17778 ·
  `api_subscription_push`: app.py:17846 · `api_subscription_reset`: app.py:17865 ·
  `api_get_settings`: app.py:17915 · `_save_settings`: app.py:18045 ·
  `api_duckdns_apply`: app.py:18232 · `_duckdns_monitor_loop`: app.py:18288 ·
  `api_telegram_toggle`: app.py:18317 · `api_sync_now`: app.py:18338 ·
  `api_sync_delete`: app.py:18347 · `api_get_server_clients`: app.py:18362 ·
  `api_list_tokens`: app.py:18396 · `api_create_token`: app.py:18443 ·
  `api_revoke_token`: app.py:18465 · `api_integration_inventory`: app.py:18520 ·
  `api_backup_restore`: app.py:18660 · `api_orphan_recovery_preview`: app.py:18809 ·
  `api_orphan_recovery`: app.py:18845, app.py:18863 · `_diag_server`: app.py:18927 ·
  `__main__` (SSL-конфиг при запуске): app.py:19336
- `_resolve_ssh_jump_manager`: app.py:1061 · `_resolve_ssh_trust_jump`: app.py:1070 ·
  `get_ssh`: app.py:1087 · `get_panel_local_url`: app.py:1125 ·
  `get_panel_tunnel_target_url`: app.py:1138

### A5. Сервисные модули (колбэки `load_data` из `app.py:3004,3149-3222`)

- `connection_service.py`: `get_self_service_options` connection_service.py:128 ·
  `create_user_connection` connection_service.py:166, connection_service.py:198 ·
  `delete_user_connection` connection_service.py:246, connection_service.py:263
- `exit_link_service.py`: `_update_record` exit_link_service.py:165 ·
  `_record_link` exit_link_service.py:177 · `set_dns_via_exit` exit_link_service.py:219 ·
  `disable_dns_via_exit_for_exit` exit_link_service.py:252 ·
  `_downgrade_exit` exit_link_service.py:280, exit_link_service.py:286, exit_link_service.py:290, exit_link_service.py:307 ·
  `set_transit_version` exit_link_service.py:327, exit_link_service.py:347, exit_link_service.py:349, exit_link_service.py:370 ·
  `link` exit_link_service.py:388 · `_go` (влож.) exit_link_service.py:394 ·
  `unlink` exit_link_service.py:656, exit_link_service.py:661 ·
  `relink_entry` exit_link_service.py:682 · `relink_entries_for_exit` exit_link_service.py:692 ·
  `reconcile_after_restore` exit_link_service.py:708 ·
  `detach_entries_for_exit` exit_link_service.py:758, exit_link_service.py:761 ·
  `forget_entry_peers` exit_link_service.py:792, exit_link_service.py:795 ·
  `check_egress` exit_link_service.py:824 · `status` exit_link_service.py:856 ·
  `configure_failover` exit_link_service.py:954, exit_link_service.py:1005 ·
  `_probe_candidate` exit_link_service.py:1049 · `tick_failover` exit_link_service.py:1086 ·
  `_tick_failover_locked` exit_link_service.py:1128, exit_link_service.py:1201 ·
  `run_failover_pass` exit_link_service.py:1279
- `mail_service.py`: `settings` mail_service.py:493 · `send_to_user` mail_service.py:576 ·
  `start_bulk` mail_service.py:641 · `send_test` mail_service.py:701
- `peer_accounting.py`: `guarded` peer_accounting.py:89
- `peer_create.py`: `create` peer_create.py:122 · `_context` peer_create.py:186
- `smartroute_service.py`: `_apply_dns_for_split` smartroute_service.py:267 ·
  `_update_link` smartroute_service.py:321 · `install` smartroute_service.py:352, smartroute_service.py:395 ·
  `uninstall` smartroute_service.py:403, smartroute_service.py:443 · `status` smartroute_service.py:467 ·
  `set_enabled` smartroute_service.py:497, smartroute_service.py:509, smartroute_service.py:579 ·
  `set_dns_servers` smartroute_service.py:601, smartroute_service.py:614 ·
  `run_update` smartroute_service.py:635 · `set_own_subnets` smartroute_service.py:641, smartroute_service.py:644, smartroute_service.py:655 ·
  `set_split` smartroute_service.py:675, smartroute_service.py:705 ·
  `set_dns_via_exit` smartroute_service.py:758, smartroute_service.py:762, smartroute_service.py:769 ·
  `migrate_timer` smartroute_service.py:811 · `_set_timer_migration` smartroute_service.py:864 ·
  `reconcile` smartroute_service.py:962 · `_set_lost` smartroute_service.py:1213 ·
  `counters` smartroute_service.py:1229
- `warp_runtime.py`: `_mutate_data` warp_runtime.py:173 · `probe_sources` warp_runtime.py:672 ·
  `_quota_gate` warp_runtime.py:706 · `install` warp_runtime.py:830 ·
  `import_profile` warp_runtime.py:1045 · `uninstall` warp_runtime.py:1181 ·
  `repair` warp_runtime.py:1322 · `link` warp_runtime.py:1472 · `_undo_link` warp_runtime.py:1623 ·
  `_clear_link` warp_runtime.py:1842 · `switch_egress` warp_runtime.py:1901 ·
  `set_dns` warp_runtime.py:1934 · `reissue` warp_runtime.py:1970 · `exit_egress` warp_runtime.py:2031

Не вызовы (исключены из подсчёта): упоминание в docstring `app.py:1783`,
`pwa.py:12`; тестовые двойники `test_warp_runtime.py:177,180`.

## Приложение B. Полный инвентарь писателей data.json

### B1. `save_data` / `self.save_data` (все — через единственный примитив `app.py:1012`)

- `app.py`: app.py:994 (`load_data`, запечатывание legacy) · app.py:3512 (`_propagate_user_state`) ·
  app.py:3545, app.py:3582, app.py:3614, app.py:3633 (`perform_mass_operations`/`run_server_ops`) ·
  app.py:3721, app.py:3745 (`sync_users_with_remnawave`) · app.py:4808 (`startup`) ·
  app.py:4960 (`run_auto_backups_if_due`) · app.py:5057 (`sync_user_traffic_and_state`) ·
  app.py:5699 (`server_detail`) · app.py:5820 (`api_initial_setup`) · app.py:5952 (`api_login`) ·
  app.py:6006 (`_check_admin`) · app.py:6258 (`api_worker_install`) · app.py:6305 (`api_worker_settings`) ·
  app.py:6665 (`api_add_server`) · app.py:6737 (`edit`) · app.py:6825 (`api_reorder_servers`) ·
  app.py:6996 (`delete`, plain) · app.py:7112 (`clear`) · app.py:7405 (`_rkn_store_record`) ·
  app.py:7416 (`_rkn_drop_record`) · app.py:8200 (`_warp_store_tos`) · app.py:8683 (`api_srv_warp_failover`) ·
  app.py:9024 (`api_cheburcheck_settings_set`) · app.py:9093 (`_rkn_note_boot_state`) ·
  app.py:9181 (`_rkn_migration_finish`) · app.py:9283 (`_icmp_echo_migration_finish`) ·
  app.py:9529 (`api_check_server`) · app.py:10091 (`api_ipv4_egress`) · app.py:10128 (`api_ipv4_ingress`) ·
  app.py:10964, app.py:11003 (`api_install_protocol`) · app.py:11104 (`api_socks5_update_credentials`) ·
  app.py:11276 (`api_proxy_status`) · app.py:11386 (`api_proxy_install`) · app.py:11456 (`api_proxy_settings`) ·
  app.py:11529 (`api_proxy_create_account`) · app.py:11577 (`api_proxy_update_account`) ·
  app.py:11610 (`api_proxy_delete_account`) · app.py:11649 (`api_proxy_toggle_account`) ·
  app.py:12647 (`api_awg_settings_save`) · app.py:12708 (`api_xray_fingerprint_save`) ·
  app.py:13148 (`api_server_ipv6_preference`) · app.py:13500, app.py:13511 (`api_uninstall_protocol`, D1) ·
  app.py:13989 (`_instance_copy_apply`) · app.py:14011 (`_instance_copy_rollback_panel`) ·
  app.py:14433 (`api_ssh_cooldown`) · app.py:14462 (`api_peer_poll_interval`) ·
  app.py:14552 (`api_rename_protocol`) · app.py:14594 (`api_set_protocol_public_endpoint`) ·
  app.py:14668 (`api_set_protocol_config_name`) · app.py:14756 (`_smartroute_timer_migration_finish`) ·
  app.py:15060 (`api_wgeasy_import`) · app.py:15228, app.py:15256 (`api_server_config_save`) ·
  app.py:15480 (`api_add_connection`) · app.py:15690 (`_torrent_plugin_persist`) ·
  app.py:15952 (`api_rename_connection`) · app.py:16309, app.py:16353 (`api_add_user`) ·
  app.py:16413 (`api_update_user`) · app.py:16444 (`api_delete_user`) · app.py:16463 (`api_toggle_user`) ·
  app.py:16489 (`api_reset_user_traffic`) · app.py:16597 (`api_add_user_connection`) ·
  app.py:16996 (`api_user_share_setup`) · app.py:17185 (`api_split_tunnel_save`) ·
  app.py:17206 (`api_split_tunnel_public`) · app.py:17665 (`auto_push_subscriptions`) ·
  app.py:17795, app.py:17805 (`api_subscription_settings_save`) · app.py:17851 (`api_subscription_push`) ·
  app.py:17877, app.py:17883 (`api_subscription_reset`) · app.py:18127 (`_save_settings`) ·
  app.py:18249, app.py:18255, app.py:18276 (`api_duckdns_apply`) · app.py:18324 (`api_telegram_toggle`) ·
  app.py:18445 (`api_create_token`) · app.py:18470 (`api_revoke_token`)
- `connection_service.py:213` (`create_user_connection`) · `exit_link_service.py:171` (`_update_record`),
  exit_link_service.py:184 (`_record_link`), exit_link_service.py:313 (`_downgrade_exit`),
  exit_link_service.py:376 (`set_transit_version`) · `peer_create.py:261` (`_execute`) ·
  `smartroute_service.py:328` (`_update_link`), smartroute_service.py:399 (`install`),
  smartroute_service.py:452 (`uninstall`), smartroute_service.py:581 (`set_enabled`),
  smartroute_service.py:618 (`set_dns_servers`), smartroute_service.py:659 (`set_own_subnets`),
  smartroute_service.py:771 (`set_dns_via_exit`), smartroute_service.py:874 (`_set_timer_migration`),
  smartroute_service.py:1220 (`_set_lost`) · `warp_runtime.py:175` (`_mutate_data`)
- Определение и шлюз: `save_data` app.py:998, примитив `atomic_json(DATA_FILE, …)` app.py:1012;
  `save_data_async` app.py:1015 — только определение (вызывающих в дереве нет).

### B2. Recovery-путь (`commit_finalize` → `RecoveryStore.commit`, примитив `peer_recovery.py:366`)

- `commit_finalize` вызовы: app.py:3116 (`_finalize_and_remove_peer`, через `to_thread`) ·
  app.py:6911 (`delete`, panel-only) · app.py:6985 (`delete`, archive) ·
  app.py:13488 (`api_uninstall_protocol`, archive) · app.py:16719 (`api_unlink_user_connection`)
- Прямые `store.commit`: app.py:18686 (`api_backup_restore`, ordinary_restore) ·
  app.py:18883 (`api_orphan_recovery`) · panel_backup.py:355 (`stage_restore` — staged-копия `state/data.json` внутри stage-каталога) ·
  scripts/panel_recovery.py:52 (`restore`), scripts/panel_recovery.py:78 (`complete_restore`)
- Обёртка: peer_finalization.py:201-204. Замена данных: peer_recovery.py:366
  (`atomic_bytes(self.data_file, output)`), аудит: peer_recovery.py:362,369.

### B3. Прочие `atomic_json`/`atomic_bytes` (не live data.json)

peer_recovery.py:127 (деф. `atomic_json`), peer_recovery.py:325,362,369,399 (recovery-записи),
peer_lifecycle_lock.py:302 (fence), panel_backup.py:349 (staged target), panel_backup.py:358 (`RESTORE.json`).

Итого примитивов записи live-документа два: `app.py:1012` и `peer_recovery.py:366` —
обе точки инвалидации §5 исчерпывают проблему.



