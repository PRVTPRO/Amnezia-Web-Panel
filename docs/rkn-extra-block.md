# RKN extra-block: руководство администратора

Документ для того, кто ставит плагин на сервер и отвечает за его работу.
Контракт совместимости и требования к разработке — в
`docs/rkn-extra-block-spec.md`; здесь только эксплуатация: что ставится, как
проверить, что делать при сбое, как откатиться и как удалить.

Все команды приведены в виде, готовом к копированию. Пометки:

* **[чтение]** — ничего не меняет;
* **[проверка]** — отправляет трафик, конфигурацию не меняет;
* **[изменение]** — меняет правила, наборы, файлы или состояние.

Скрипт установлен в `/usr/local/sbin/rkn-extra-block`; в примерах используется
полный путь, потому что `sbin` может отсутствовать в `PATH` у непривилегированного
пользователя.

## 1. Что делает плагин

Плагин держит два независимых контура фильтрации по спискам проекта
C24Be/AS_Network_List. Входящий контур (`RKN_EXTRA_IN`, наборы `rkn_extra_in4` /
`rkn_extra_in6`) отбрасывает новые входящие соединения из подсетей РКН и
гос-структур на `INPUT` и в трафике контейнеров. Исходящий контур
(`RKN_EXTRA_OUT`, наборы `rkn_extra_out4` / `rkn_extra_out6`) обрывает исходящие
соединения к сетям VK/Max/OK на `OUTPUT` и в трафике контейнеров: TCP получает
`tcp-reset`, остальное — `icmp-port-unreachable` (в v6 —
`icmp6-port-unreachable`). Направления включаются независимо флагами
`block_in` / `block_out`, журналирование — флагами `log_in` / `log_out`.
Списки обновляются раз в сутки таймером и подменяются атомарно; после
перезагрузки правила восстанавливаются из кэша, ещё до обращения к сети.

Плагин не управляет Docker и не настраивает его: он только вставляет свои
jump'ы в `DOCKER-USER` (если Docker её создал) или в `FORWARD` (если её нет) и
раз в минуту проверяет, что jump'ы на месте после перезапуска Docker. Чужие
цепочки (`DOCKER-USER`, `FORWARD`, `INPUT`, `ufw-*`, `AMNEZIA_BLOCK`,
`WDTT_MANAGED`) не удаляются, не пересоздаются и не очищаются, политики не
меняются, маршрутизация VPN-инстансов не затрагивается. Плагин также не
обходит капчу и защиту при скачивании списков: если `raw.githubusercontent.com`
недоступен, обновление честно завершается ошибкой, а прежние наборы остаются.

Docker-слой определяется через Docker Engine API (`GET /info` по unix-сокету)
с fallback на `docker info`; результат кэшируется в пределах одного запуска
(повторные `detect_backend` не запускают Docker CLI заново; сброс — на входе в
команду, а не в `load_config`). Успешный слой сохраняется в
`/run/rkn-extra-block-docker-layer` на 1 час для быстрого пути `ensure-jumps`:
если в штатном docker-режиме iptables наши jump'ы и цепочки уже на месте,
`ensure-jumps` не обращается к Docker; после истечения TTL слой перепроверяется
через API, чтобы смена backend'а Docker не давала ложный `ok`. При `state=off`
Docker-зонд не выполняется. При ошибке API/сокета слой считается `unknown`
(без повторного тяжёлого CLI); CLI-фолбэк при отказе шаблона `FirewallBackend`
разрешает `iptables` только для Docker < 28 по `ServerVersion`, иначе
fail-closed `unknown`.

## 2. Требования

### 2.1. Обязательное

| Компонент | Зачем | Что будет, если нет |
|---|---|---|
| Linux + root | правила, ipset, systemd | без root команды `repair` и `uninstall` завершаются ошибкой; остальные — ошибками iptables/ipset |
| systemd | юниты и таймеры (`repair` проверяет `systemctl`) | установка не завершится: фаза `services` вызывает `systemctl` |
| `iptables` (любой backend: `nft` или `legacy`) | правила | `ERROR: firewall backend: iptables_missing`, состояние не включается |
| `ipset` + модуль ядра `ip_set` | сами списки | установка идёт дальше, но `on` падает: `нет зависимости: ipset`; статус покажет `lists_health: missing` |
| `flock` (util-linux) | защита от параллельных запусков | `ERROR: нет зависимости: flock` |
| `curl` | скачивание списков с GitHub | `ERROR: нет зависимости: curl` |
| `tar`, `sha256sum`, `base64` (coreutils) | распаковка и проверка payload при установке из панели | установщик останавливается на фазе `preflight` |

`iptables-persistent` / `netfilter-persistent` не нужны и намеренно не
устанавливаются: правила восстанавливает собственный юнит
`rkn-extra-block.service` (команда `boot`).

### 2.2. Необязательное и деградация

| Компонент | Роль | Поведение без него |
|---|---|---|
| `ip6tables` и `/proc/net/if_inet6` | контур IPv6 | работает только v4; v6-наборы не создаются и не проверяются |
| `nft` | пересоздание **своих** цепочек, если они оказались в другом backend | при расхождении backend'ов пересборка не удастся, `verify` покажет расхождение |
| `iptables-restore` (любой вариант) | транзакционное применение правил | сборка цепочек не выполняется, остаётся диагностика в журнале |
| `python3` | только команда `scan` (разбор логов) | `ERROR: нужен python3`, остальное работает |

Отсутствие `nft`, `ip6tables` или restore-утилиты установку не валит: плагин
работает в доступном подмножестве и сообщает об этом в `status`.

### 2.3. Дистрибутивы

Установщик не разбирает `/etc/os-release`: он определяет пакетный менеджер по
наличию бинаря в фиксированном порядке `apt-get` → `dnf` → `yum` → `apk` и
ставит `iptables curl tar coreutils util-linux`, затем пытается поставить
`ipset`. Проверенные семейства:

* Debian 11/12/13, Ubuntu 20.04–24.04 — `apt-get`;
* AlmaLinux / Rocky / RHEL 8/9 — `dnf` (на RHEL 7 — `yum`); пакет
  `iptables-services` ставится по возможности и не является обязательным;
* Alpine — `apk` (в спеке не заявлен, но ветка в установщике есть).

Если пакетного менеджера нет, установщик печатает список пакетов для ручной
установки и завершается ошибкой — молчаливого «установлено» не бывает.
На хосте с `dpkg` фаза `preflight` дополнительно проверяет `dpkg --audit`:
незавершённая настройка пакетов даёт точную подсказку
`dpkg --configure -a`, а не поток ошибок apt.

### 2.4. Docker

Docker может быть любой версии или отсутствовать. Слой определяется через
`GET /info` по unix-сокету (`curl --unix-socket /var/run/docker.sock
http://localhost/info`, учитывается `DOCKER_HOST=unix://...`), с fallback на
`docker info --format '{{.FirewallBackend.Driver}}'` только если `curl`/`python3`
недоступны или `DOCKER_HOST`/`DOCKER_CONTEXT` указывают не на локальный unix-сокет.
Поле `FirewallBackend.Driver` классифицируется как `iptables*` → `iptables`,
`nftables*`/`*firewalld*` → `unsupported`, иначе `unknown`; пустое/отсутствующее
поле допустимо как `iptables` только для Docker < 28 (по `ServerVersion`), для
новых версий это fail-closed `unknown`. Таймаут/HTTP-ошибка/битый JSON от API
дают `unknown` без повторного запуска `docker info`.

| Значение `docker_layer` | Условие | Что делает плагин |
|---|---|---|
| `absent` | Docker не установлен | хост-режим: `INPUT`, `OUTPUT`, `FORWARD` |
| `iptables` | backend `iptables`, `iptables-legacy`, либо поле отсутствует (старый Docker) | полный контур, включая `DOCKER-USER` |
| `unsupported` | backend `nftables` или `iptables+firewalld` | только хост: `INPUT`/`OUTPUT`; трафик контейнеров не фильтруется |
| `unknown` | демон не отвечает или backend не распознан | правила ставятся по факту видимости `DOCKER-USER`, но `docker_enforcement: unknown` |

Если демон остановлен, `docker_layer` станет `unknown`, а `health` — `failed`
(см. раздел 6.3). На `unsupported` есть два варианта: либо оставить как есть
(`verify` будет падать с `docker_nft_backend_unsupported`), либо явно согласиться
на хост-режим, выставив в `/etc/rkn-extra-block/config`
`RKN_DOCKER_ENFORCEMENT="disabled"` — тогда `verify` даёт `WARN` и 0, а статус
показывает `docker_enforcement: disabled` и предупреждение, что трафик
контейнеров не блокируется.

## 3. Установка

### 3.1. Через панель

Кнопка установки вызывает `POST /api/servers/{id}/rknblock/install`. Панель
собирает архив из файлов своего дерева (`scripts/rknblock/`), а не скачивает их
с GitHub: изменяемая ветка не должна менять firewall на хосте. Архивируются
скрипты, юниты, установщик и `SHA256SUMS`; на хосте выполняется `sha256sum -c` и
`bash -n` для shell-файлов, и только потом файлы ставятся на место (сначала во
временное имя `<dest>.amnezia-tmp`, затем `mv`). Перед заменой существующие
файлы копируются в `/root/backups-rkn-repair-<UTC-метка>/` (плоский список
имён, без подкаталогов).

Фазы выполняются по одной в одной SSH-сессии, прогресс виден в интерфейсе:
`preflight` → `packages` → `download` → `files` → `services` → `blocking` →
`verify`. Успех возможен только после `verify`; при падении любой фазы
установка останавливается и показывает реальный вывод, включая подсказку про
`dpkg --configure -a`.

### 3.2. Вручную (`install-rkn-extra.sh`)

Установщик берёт файлы из каталога `$RKN_STAGE_DIR/repo` (по умолчанию
`/tmp/amnezia-rkn-stage`), сам выбирает пакетный менеджер и выполняет те же
фазы. Аргумент — имя фазы или `all` (по умолчанию).

```bash
# [изменение] 1. подготовить площадку из локальной копии репозитория
sudo mkdir -p /tmp/amnezia-rkn-stage
sudo cp -a scripts/rknblock /tmp/amnezia-rkn-stage/repo

# [изменение] 2. полный цикл: пакеты, файлы, юниты, правила, проверка
sudo RKN_STAGE_DIR=/tmp/amnezia-rkn-stage \
     bash /tmp/amnezia-rkn-stage/repo/install-rkn-extra.sh all

# [изменение] 3. только одна фаза, если нужно повторить шаг
sudo RKN_STAGE_DIR=/tmp/amnezia-rkn-stage \
     bash /tmp/amnezia-rkn-stage/repo/install-rkn-extra.sh files
sudo RKN_STAGE_DIR=/tmp/amnezia-rkn-stage \
     bash /tmp/amnezia-rkn-stage/repo/install-rkn-extra.sh blocking
```

Допустимые фазы: `preflight`, `packages`, `download`, `files`, `services`,
`blocking`, `verify`, `all`. Важно:

* установщик работает только с готовой площадкой: если в `$RKN_STAGE_DIR/repo`
  нет одного из восьми файлов, он откажется ставить что-либо и скажет
  `bundled payload is missing …` (скачивания с ветки нет);
* по завершении успешной фазы `verify` установщик удаляет `$RKN_STAGE_DIR`
  целиком — не указывайте в `RKN_STAGE_DIR` каталог с данными;
* ручной запуск **не** делает копию в `/root/backups-rkn-repair-*` (это делает
  только панель). Перед ручной переустановкой снимите копию сами:

```bash
# [изменение] резервная копия текущей установки перед ручной заменой файлов
TS=$(date -u +%Y%m%d-%H%M%S)
sudo mkdir -p /root/backups-rkn-manual-$TS
sudo cp -a /usr/local/sbin/rkn-extra-block /usr/local/sbin/rkn-agent-collect \
           /etc/systemd/system/rkn-extra-block*.service \
           /etc/systemd/system/rkn-extra-block*.timer \
           /etc/rkn-extra-block /root/backups-rkn-manual-$TS/
sudo tar czf /root/backups-rkn-manual-$TS.tgz -C /root backups-rkn-manual-$TS
sudo tar tzf /root/backups-rkn-manual-$TS.tgz >/dev/null && echo BACKUP-OK
```

### 3.3. Что появляется на хосте

| Источник (`scripts/rknblock/`) | Куда ставится | Права |
|---|---|---|
| `rkn-extra-block.sh` | `/usr/local/sbin/rkn-extra-block` | 0755 |
| `rkn-agent.sh` | `/usr/local/sbin/rkn-agent-collect` | 0755 |
| `rkn-extra-block.service` | `/etc/systemd/system/rkn-extra-block.service` | 0644 |
| `rkn-extra-block.timer` | `/etc/systemd/system/rkn-extra-block.timer` | 0644 |
| `rkn-extra-block-ensure.service` | `/etc/systemd/system/rkn-extra-block-ensure.service` | 0644 |
| `rkn-extra-block-ensure.timer` | `/etc/systemd/system/rkn-extra-block-ensure.timer` | 0644 |
| `rkn-agent.service` | `/etc/systemd/system/rkn-agent.service` | 0644 |
| `rkn-agent.timer` | `/etc/systemd/system/rkn-agent.timer` | 0644 |

Дополнительно создаются:

* `/etc/rkn-extra-block/` — `config` (только если его нет), `state`, флаги
  `block_in`, `block_out`, `log_in`, `log_out`, `last_update`, `last_error`,
  `baseline`, `nets.map`, `update_status`;
* `/var/lib/rkn-extra-block/cache/` — `sets.dump`, `nets.map`, `manifest.json`
  (кэш для восстановления после перезагрузки);
* `/var/log/rkn-extra-block.log` — журнал плагина;
* `/var/log/rkn-scans.json` — статистика срабатываний (создаётся при установке);
* `/etc/systemd/system/rkn-extra-block.service.d/10-rkn-after.conf` — условный
  drop-in `After=docker.service` / `After=netfilter-persistent.service`, если
  такие юниты есть (никаких `Wants` и правок `docker.service`);
* `/etc/logrotate.d/rkn-extra-block` — ежедневная ротация
  `/var/log/rkn-extra-block.log` (7 файлов, сжатие, `copytruncate`);
  создаётся идемпотентно в `write-units`/`repair`/`restore` (с бэкапом при
  изменении существующего файла), входит в архив `uninstall` и
  восстанавливается из него.

Включаются: `rkn-extra-block.timer` (ежедневный запуск `boot`),
`rkn-extra-block.service` (`boot` при загрузке), 
`rkn-extra-block-ensure.timer` (каждые 60 секунд проверяет jump'ы после
перезапуска Docker), `rkn-agent.timer` (ежечасный сбор статистики).
`rkn-extra-block-ensure.service` включается только по таймеру (не имеет
`[Install]` и не стартует напрямую из `multi-user.target`): это исключает
гонку с `rkn-extra-block.service` на загрузке.

## 4. Проверка после установки

### 4.1. Две команды

```bash
# [чтение] состояние и здоровье контура
sudo /usr/local/sbin/rkn-extra-block status

# [чтение] строгая сверка живых правил; код возврата 0 = норма
sudo /usr/local/sbin/rkn-extra-block verify; echo "rc=$?"
```

`verify` печатает `OK: RKN block active (in4=… out4=…)` или
`OK: state=off, RKN jumps are clean`, а при расхождении — строки `FAIL:` в
stderr (например, `FAIL: chain RKN_EXTRA_IN rules differ from expected`) и
возвращает 1. При несовпадении (в том числе когда цепочки в этот момент
пересобирает другой экземпляр) он повторяет сверку до трёх раз с паузой 1 с
(`RKN_VERIFY_DELAY=0` отключает паузу), поэтому одиночный `FAIL` во время
чужой пересборки — ещё не приговор.

`status` всегда возвращает 0: это отчёт, а не проверка. Норма после установки —
`health: ok`, `firewall_health: ok`, `lists_health: ok`, `docker_enforcement: ok`,
`boot_restore: enabled`, `unit: ok`, `verify` rc=0.

### 4.2. Поля `status`

| Поле | Значения | Норма | Что делать, если не так |
|---|---|---|---|
| `state` | `on`, `off` | `on` | `off` — контур выключен вручную или откатился после сбоя; включить: `on` (раздел 6) |
| `health` | `ok`, `idle`, `failed` | `ok` | `idle` — штатное «выключено»; `failed` — смотреть `firewall_health`, `lists_health`, `docker_enforcement`, `last_error` (6.3) |
| `firewall_health` | `ok`, `idle`, `failed` | `ok` | это результат `verify`; `failed` — см. 2.4, 6.1, 6.2 |
| `lists_health` | `ok`, `missing`, `degraded` | `ok` | `missing` — наборы v4 пусты, нужен `update`; `degraded` — v6 не заполнен при живом IPv6 (6.5) |
| `lists_reason` | текст | отсутствует | причина деградации, печатается только при `degraded` |
| `telemetry_health` | `ok`, `degraded`, `unknown` | `ok` | `unknown` — оба log-флага выключены; `degraded` — нет `nets.map`/`last_update` или данные старше 7 дней → `log on` и `update` |
| `docker_layer` | `absent`, `iptables`, `unsupported`, `unknown` | `absent` или `iptables` | `unsupported` — Docker на nftables/firewalld, трафик контейнеров не фильтруется (2.4); `unknown` — демон не отвечает (6.3) |
| `docker_enforcement` | `ok`, `unknown`, `unsupported`, `disabled` | `ok` (или `disabled` при осознанном хост-режиме) | `unknown` — не найден jump в `DOCKER-USER`/`FORWARD`; `unsupported`/`disabled` — см. 2.4 |
| `mode` | `docker`, `forward`, `mixed` | `docker` или `forward` | `mixed` — норма для v4-docker + v6-forward (6.4) |
| `cold_start` | `ok`, `partial (families: …)` | `ok` | `partial` — часть jump'ов применилась отдельным шагом; следующий `ensure-jumps` (≤60 с) дособерёт, затем повторить `verify` |
| `boot_restore` | `enabled`, `disabled`, `unknown` | `enabled` | `disabled`/`unknown` — автозапуск не сработает после перезагрузки: `repair` (панель: «Починить автозапуск») |
| `unit` | `ok`, `legacy` | `ok` | `legacy` — юнит без секции `[Install]`, `enable` был пустым: `repair` |
| `ensure` | `<дата> rc=0 <итог>` | `ok` | `topology_failed`, `verify_failed`, `chains_failed`, `lists_missing`, `dirty`, `clean_failed` — см. раздел 6; строки нет, пока таймер ни разу не отработал |
| `last_error` | текст | отсутствует | первая причина последнего сбоя; после успешного `on`/`set`/`repair` очищается |
| `update_status` | `ok`, `partial`, `failed` | `ok` | `failed` — обязательные v4-списки не обновились; `partial` — обновился v4, не обновился v6 или карта |
| `telemetry_epoch` | `v5` | `v5` | формат телеметрии для панели, менять не нужно |
| `входящие`/`исходящие` | числа сетей v4/v6 | `> 0` для v4 | нули — набор не загружен (6.5) |
| `flags` | `block_in/block_out/log_in/log_out` | по задаче | меняются командой `set` |
| `last_update` | ISO-время или `—` | свежая дата | `—` — списки ни разу не скачивались |
| `правила` | «вешаются» / «СНЯТЫ» | «вешаются» | «СНЯТЫ» при `state: on` — rules потеряны: `repair` |
| `правила v6` | «вешаются» | есть при живом IPv6 | отсутствует — v6-контур не поднят |

## 5. Как убедиться, что трафик реально блокируется

`verify` и `status` проверяют **текст правил**, но не отправляют пакеты. Ниже —
проверки, которые показывают фактическое поведение.

### 5.1. Что искать в `iptables -S`

Плагин ведёт три цепочки: `RKN_EXTRA_IN`, `RKN_EXTRA_OUT`, `RKN_EXTRA_DOCKER`
(диспетчер контейнерного трафика). Плюс ровно один jump на входе в каждую точку.

```bash
# [чтение] наши цепочки и jump'ы
sudo iptables -S | grep -E 'RKN_EXTRA'

# [чтение] счётчики пакетов по входящему контуру
sudo iptables -vnL RKN_EXTRA_IN

# [чтение] то же для IPv6 (если он есть)
sudo ip6tables -S | grep -E 'RKN_EXTRA'
```

Ожидаемая картина для режима `forward` (Docker выключен или `DOCKER-USER` нет):

```
-N RKN_EXTRA_IN
-N RKN_EXTRA_OUT
-N RKN_EXTRA_DOCKER
-A INPUT -j RKN_EXTRA_IN
-A OUTPUT -j RKN_EXTRA_OUT
-A FORWARD -j RKN_EXTRA_DOCKER
-A RKN_EXTRA_IN -m set --match-set rkn_extra_in4 src -m conntrack --ctstate NEW -m limit --limit 10/min -j LOG --log-prefix "RKN_EXTRA_IN "
-A RKN_EXTRA_IN -m set --match-set rkn_extra_in4 src -m conntrack --ctstate NEW -j DROP
-A RKN_EXTRA_OUT -m set --match-set rkn_extra_out4 dst -m limit --limit 10/min -j LOG --log-prefix "RKN_EXTRA_OUT "
-A RKN_EXTRA_OUT -p tcp -m set --match-set rkn_extra_out4 dst -j REJECT --reject-with tcp-reset
-A RKN_EXTRA_OUT -m set --match-set rkn_extra_out4 dst -j REJECT --reject-with icmp-port-unreachable
-A RKN_EXTRA_DOCKER -j RKN_EXTRA_IN
-A RKN_EXTRA_DOCKER -j RKN_EXTRA_OUT
```

Для режима `docker` вместо `FORWARD -j RKN_EXTRA_DOCKER` будет
`-A DOCKER-USER -j RKN_EXTRA_DOCKER` (и `-A FORWARD -j DOCKER-USER`
принадлежит Docker). Строки `LOG` отсутствуют, если `log_in` / `log_out`
выключены. Jump в `INPUT`/`OUTPUT` должен быть один и стоять первым —
`verify` проверяет и позицию, и единственность (`FAIL: duplicate … jumps`).
Если оба бинаря (`iptables` и `iptables-legacy`) — разные файлы и оба видят
`DOCKER-USER`, `verify` печатает `WARN: dual_backend_jump` — это сигнал, а не
провал.

### 5.2. Проверка с хоста

Адрес берётся из самого набора, поэтому в командах нет чужих IP.

```bash
# [чтение] адрес из списка VK/Max (исходящий контур)
out=$(sudo ipset list rkn_extra_out4 | \
      awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {print $1; exit}')
out=${out%%/*}          # из записи вида 1.2.3.0/24 берём адрес сети
echo "$out"

# [проверка] одна попытка исходящего соединения на заблокированный адрес:
# локальный REJECT обрывает её сразу, до похода в сеть (конфигурацию не меняет)
curl -m 5 -sS -o /dev/null "http://$out/"; echo "rc=$?"

# [чтение] в колонке pkts хотя бы у одного правила цепочки должно прибавиться
sudo iptables -vnL RKN_EXTRA_OUT
```

Признак работающего контура: `curl` завершается почти мгновенно с
`Connection reset by peer` (TCP) и `rc` ≠ 0, а счётчики `RKN_EXTRA_OUT`
растут. Таймаут в 5 секунд вместо сброса означает, что пакет ушёл наружу —
контур не сработал.

Входящий контур проверяется только снаружи: с другой машины
`nc -vz <адрес-сервера> <порт>` даёт таймаут (SYN отбрасывается `DROP`), тогда
как до включения тот же порт отвечал. Локально увидеть это можно по счётчику:

```bash
# [чтение] pkt-счётчики входящего контура
sudo iptables -vnL RKN_EXTRA_IN
```

### 5.3. Проверка из контейнера

```bash
# [чтение] список контейнеров
docker ps --format '{{.Names}}'

# [проверка] попытка соединения из контейнера на заблокированный адрес
# (переменная out определена в 5.2)
name=<имя-контейнера>
docker exec "$name" sh -c "curl -m 5 -sS -o /dev/null http://$out/; echo rc=\$?"
```

Если в образе нет `curl`, использовать `wget -T 5 -q -O /dev/null` или `nc`.
Ожидаемый результат тот же: быстрый сброс/недоступность и рост счётчиков
`RKN_EXTRA_OUT` (трафик контейнера идёт через `RKN_EXTRA_DOCKER`). Если из
контейнера соединение проходит, а с хоста — нет, смотреть
`docker_layer`/`docker_enforcement` и раздел 6.4.

### 5.4. Почему `verify` = 0 — не то же самое, что «трафик не ходит»

`verify` сравнивает ожидаемое содержимое цепочек с фактическим `-S` и позиции
jump'ов. Он не проверяет:

* проходит ли пакет именно через тот backend, куда записаны правила (при
  `docker_layer: unknown` и после смены backend'а Docker это не гарантировано);
* заполнены ли наборы v6: при пустых v6-наборах v6-контур вообще не сверяется,
  а v4 при этом полностью рабочий;
* разрешён ли хост-режим конфигом: при `RKN_DOCKER_ENFORCEMENT="disabled"`
  `verify` даёт `WARN` и 0, хотя трафик контейнеров не блокируется.

Поэтому приёмка — это `verify` rc=0 **и** живая проверка из 5.2/5.3.

## 6. Типовые проблемы

### 6.1. `backend_ambiguous`

**Симптом.** `verify` печатает `FAIL: backend_ambiguous` и возвращает 1;
`on`/`set` завершаются `ERROR: firewall backend: ambiguous`; в `last_error` —
`backend_ambiguous`.

**Причина.** Два **разных** backend'а одного семейства (`iptables` и
`iptables-legacy` — разные файлы после `readlink -f`) одновременно содержат
jump `FORWARD -> DOCKER-USER`. Плагин в этом случае не угадывает, куда писать.

**Что делать.** Определить, какой backend использует Docker, и убрать следы в
другом. Одинаковые файлы за разными именами (alternatives) — не расхождение и
такой ошибки не дают.

```bash
# [чтение] какой backend у Docker
sudo docker info --format '{{.FirewallBackend.Driver}}'

# [чтение] разные ли это файлы
readlink -f "$(command -v iptables)"; readlink -f "$(command -v iptables-legacy)"

# [чтение] где реально есть jump
sudo iptables -S FORWARD | grep DOCKER-USER
sudo iptables-legacy -S FORWARD | grep DOCKER-USER
```

Если след в неактивном backend — это остаток прежней конфигурации. Удалять
только после снимка правил:

```bash
# [изменение] снимок правил тем backend'ом, к которому относится правка
# (iptables-save, ip6tables-save; для legacy — iptables-legacy-save, если есть)
sudo iptables-save > /root/iptables-$(date -u +%Y%m%d-%H%M%S).rules

# [изменение] снять устаревший jump в неактивном backend
sudo iptables-legacy -D FORWARD -j DOCKER-USER
```

Затем `sudo /usr/local/sbin/rkn-extra-block verify`. Правку alternatives
(`update-alternatives --config iptables`) применять, только если уверены, что
Docker и остальные сервисы хоста используют тот же backend.

### 6.2. `topology_failed`

**Симптом.** В `status` строка `ensure: <дата> rc=0 topology_failed`
(или `chains_failed`, `verify_failed`); в журнале — `TOPOLOGY-FAIL`,
`CHAIN-APPLY-FAIL`, `CHAIN-RECREATE`.

**Причина.** `apply_topology` не смог привести jump'ы к нужной картине:
конфликт backend'ов, неудачный `iptables-restore`, занятость xtables, а также
остаточные jump'ы при переходе на `unsupported`. Плагин при этом не делает
пошаговую пересборку (это давало окно без правил) и оставляет цепочки как были.

**Что делать.** Посмотреть журнал и повторить сборку:

```bash
# [чтение] последние события и состояние
sudo tail -n 40 /var/log/rkn-extra-block.log
sudo cat /run/rkn-extra-block-ensure.status
sudo /usr/local/sbin/rkn-extra-block status
sudo /usr/local/sbin/rkn-extra-block verify; echo "rc=$?"

# [изменение] идемпотентная починка: юниты, автозапуск, живые правила
sudo /usr/local/sbin/rkn-extra-block repair
```

Таймер `rkn-extra-block-ensure.timer` повторяет попытку каждые 60 секунд,
поэтому ошибка, вызванная занятостью xtables, часто уходит сама. Если `verify`
или `status` показывают `docker_nft_backend_stale_jump` — см. 2.4 и 6.4.

### 6.3. `health: failed` при рабочем firewall

**Симптом.** `firewall_health: ok`, `verify` rc=0, но `health: failed`.

**Причина.** `health` — производное поле: `ok` выставляется только когда
одновременно `firewall_health: ok`, `lists_health: ok` и
`docker_enforcement` не `unknown`/`unsupported`. Типичные комбинации:

| Что видно | Причина | Действие |
|---|---|---|
| `lists_health: degraded` + `lists_reason` | v6 пуст при живом IPv6 | 6.5: `update` |
| `docker_layer: unknown`, `docker_enforcement: unknown` | демон Docker не отвечает или jump не найден | запустить Docker (см. ниже), затем `repair` |
| `docker_enforcement: unsupported` | Docker на nftables/firewalld | 2.4: решить, нужен ли трафик контейнеров |
| `docker_enforcement: disabled` + `warning: docker_enforcement_disabled` | хост-режим разрешён конфигом | не ошибка; помнить, что трафик контейнеров не блокируется |
| `state: off` + `last_error` | остался текст прошлого сбоя | `repair` или успешный `on` очистит `last_error` |
| `lists_health: missing` | наборы v4 пусты | `update` |

```bash
# [чтение] разложить причину по компонентам
sudo /usr/local/sbin/rkn-extra-block status | grep -E 'health|last_error|ensure'
sudo systemctl is-active docker; sudo systemctl is-active rkn-extra-block-ensure.timer

# [изменение] поднять Docker, если он нужен на этом хосте
sudo systemctl start docker
```

Если Docker на хосте не используется и `docker_layer: absent` — `health: ok`
достигается без него. `health: failed` сам по себе не означает, что пакеты
проходят: он означает, что контур неполный по одному из трёх компонентов.

### 6.4. `mode: mixed`

**Симптом.** `mode: mixed` при `firewall_health: ok`.

**Причина.** Режимы семейств различаются: v4 собран в режиме `docker`
(jump в `DOCKER-USER`), v6 — в режиме `forward` (Docker не создаёт
`DOCKER-USER` в `ip6tables`). Это предусмотренное поведение, а не сбой:
v6-трафик контейнеров идёт через `FORWARD -> RKN_EXTRA_DOCKER`.

```bash
# [чтение] подтвердить, что DOCKER-USER в v6 действительно нет
sudo ip6tables -S DOCKER-USER; echo "rc=$?"
sudo ip6tables -S | grep RKN_EXTRA
```

Действий не требуется. Если v4 тоже стал `forward` (пропала `DOCKER-USER`),
`verify` сообщит о потерянном jump'е, а `ensure-jumps` восстановит его в
пределах минуты.

### 6.5. Пустые v6-наборы

**Симптом.** `lists_health: degraded`,
`lists_reason: v6 sets empty (IPv6 present, v6 traffic is not filtered)`,
`in6=0`/`out6=0` при непустых `in4`/`out4`; в `last_error` —
`v6 sets empty, lists update required …`. При этом v4 блокируется, `verify`
может возвращать 0.

**Причина.** v6-контур нечем заполнить: не скачались v6-списки (обновление
частичное — `update_status: partial`), либо IPv6 появился после установки, либо
наборы не восстановились из кэша.

```bash
# [чтение] источники и текущее наполнение
sudo grep -E '^URL_' /etc/rkn-extra-block/config
sudo ipset list rkn_extra_in6 | head -5
sudo cat /etc/rkn-extra-block/update_status 2>/dev/null

# [изменение] перекачать списки (нужен доступ к raw.githubusercontent.com)
sudo /usr/local/sbin/rkn-extra-block update; echo "rc=$?"
sudo /usr/local/sbin/rkn-extra-block verify; echo "rc=$?"
```

Если `update` вернул `ERROR: C24Be lists were not updated (old sets kept)` —
проблема в доступе к GitHub; прежние наборы при этом сохраняются. Если на хосте
IPv6 не нужен, правильнее выключить его на уровне ОС, а не оставлять
деградацию бесконечно: поле `lists_reason` останется, пока v6 присутствует.

### 6.6. `flock`: другой экземпляр

**Симптом.** `ERROR: другой экземпляр rkn-extra-block уже работает`,
команда завершается с ненулевым кодом.

**Причина.** Все изменяющие команды берут блокировку
`/run/rkn-extra-block.lock` с ограниченным ожиданием (до 30 с):
конкурируют таймер `rkn-extra-block-ensure.timer` (раз в 60 секунд), панель
(установка, включение, обновление), ручной запуск. `ensure-jumps` использует
неблокирующую попытку (`lock_try`) и при занятой блокировке выходит с rc=0,
не создавая `Failed`. Блокировка снимается вместе с процессом; сам файл после этого остаётся и
безвреден.

```bash
# [чтение] кто держит контур и когда следующий запуск таймера
systemctl list-timers 'rkn-extra-block*'
ps -ef | grep -c '[r]kn-extra-block'
```

**Что делать.** Подождать 1–2 минуты и повторить ту же команду. Если процесс
висит дольше (например, SSH-сессия оборвалась посреди `update`), дождаться
таймаута `curl`/`iptables-restore`. Снимать блокировку вручную не нужно: она
привязана к файловому дескриптору процесса и освобождается при его завершении.

### 6.7. Старая версия скрипта на хосте

**Симптом.** Панель возвращает `RKN_SCRIPT_MISSING` либо текст
`Использование: rkn-extra-block {…}` / `unrecognized` / `unknown command` на
команду, которую текущая панель считает обычной (например, `set` или
`clearscans`).

**Причина.** На хосте лежит скрипт от предыдущей версии панели: файл не
обновился при раскатке, либо хост ставился вручную давно.

**Что делать.** Панель при такой ошибке сама пересылает актуальный payload и
повторяет команду (`_rkn_run_with_upgrade`), поэтому достаточно повторить
операцию в интерфейсе. Альтернативы: «Починить автозапуск» (`repair`) — тоже
пересылает файлы, с бэкапом в `/root/backups-rkn-repair-*`; либо ручная
переустановка по 3.2 с предварительной копией.

```bash
# [чтение] сверить содержимое с эталоном панели
sha256sum /usr/local/sbin/rkn-extra-block
sha256sum scripts/rknblock/rkn-extra-block.sh    # на машине с панелью
grep -c 'clearscans' /usr/local/sbin/rkn-extra-block

# [изменение] если скрипт старый — идемпотентная починка (пересылает payload и юниты)
sudo /usr/local/sbin/rkn-extra-block repair
```

Отдельной команды `version` у скрипта нет: версия определяется только по
sha256 файла.

## 7. Обновление и откат

### 7.1. Обновление списков

Списки (`rkn_extra_in4/out4`, при живом IPv6 — `rkn_extra_in6/out6`) и карта
`nets.map` обновляются из C24Be/AS_Network_List: ежедневно таймером
`rkn-extra-block.timer` (через `boot`) и вручную.

```bash
# [изменение] скачать списки и атомарно подменить наборы
# (нужен доступ к raw.githubusercontent.com)
sudo /usr/local/sbin/rkn-extra-block update; echo "rc=$?"
```

Что происходит: обязательные v4-списки скачиваются и подменяются swap'ом (пустой
набор не остаётся — при сбое сохраняется прежний); при `state: on` правила
пересобираются и проверяются `verify`. `last_update` сдвигается только при
успехе. Коды: 0 — всё обновлено; 1 — обязательный список или топология не
обновились (`update_status: failed`), либо обновился только v4
(`update_status: partial`).

Обновление списков **не** меняет скрипт и юниты.

### 7.2. Обновление самого плагина (скрипт и юниты)

Файлы всегда берутся из дерева панели; с GitHub скрипт не скачивается.

* **Через панель.** Установка на уже установленный сервер отклоняется
  (`App is already installed`), поэтому обновление делается кнопкой
  «Починить автозапуск» (`repair`): панель пересылает архив с `SHA256SUMS`,
  копирует текущие файлы в `/root/backups-rkn-repair-<UTC-метка>/`, ставит новые
  и выполняет `repair` (юниты, автозапуск, живые правила). Любая обычная
  операция панели на хосте со старым скриптом также приводит к пересылке
  payload (см. 6.7).
* **Вручную** — по 3.2, с копией по командам из того же раздела.

### 7.3. Откат файлов из бэкапа панели

Бэкап `/root/backups-rkn-repair-<метка>/` содержит плоский список ранее
существовавших файлов (без подкаталогов).

```bash
# [чтение] что есть в бэкапе
sudo ls -l /root/backups-rkn-repair-*/

# [изменение] вернуть конкретные файлы на их места
B=/root/backups-rkn-repair-<метка>
sudo install -m 0755 "$B/rkn-extra-block"       /usr/local/sbin/rkn-extra-block
sudo install -m 0755 "$B/rkn-agent-collect"     /usr/local/sbin/rkn-agent-collect
sudo install -m 0644 "$B/rkn-extra-block.service" \
     "$B/rkn-extra-block.timer" \
     "$B/rkn-extra-block-ensure.service" \
     "$B/rkn-extra-block-ensure.timer" \
     "$B/rkn-agent.service" "$B/rkn-agent.timer" /etc/systemd/system/

# [изменение] перечитать юниты, включить автозапуск, поднять правила
sudo systemctl daemon-reload
sudo /usr/local/sbin/rkn-extra-block repair
```

`repair` перезапишет юниты из heredoc'ов **восстановленной** версии скрипта —
это ожидаемо и сохраняет согласованность скрипта и юнитов. Если в
восстановленной версии команды `repair` нет, заменить её шагами:
`systemctl daemon-reload`, `systemctl enable --now rkn-extra-block.timer`,
`systemctl enable rkn-extra-block.service`,
`systemctl disable rkn-extra-block-ensure.service` (сервис запускается только
таймером), `systemctl enable --now rkn-extra-block-ensure.timer`.

### 7.4. Откат после удаления

`uninstall` оставляет архив
`/root/backups/rkn-uninstall-<метка>/source.tgz` (+ `source.tgz.sha256`,
`diagnostic.txt`). В архиве — `/etc/rkn-extra-block`,
`/var/lib/rkn-extra-block`, `/var/log/rkn-scans.json`, скрипты, юниты
`rkn-extra-block*` и drop-in.

```bash
# [чтение] состав и целостность
D=/root/backups/rkn-uninstall-<метка>
sudo tar tzf "$D/source.tgz"
sudo sha256sum -c "$D/source.tgz.sha256"

# [изменение] вернуть файлы на места (пути в архиве абсолютные, без ведущего /)
sudo tar xzf "$D/source.tgz" -C /

# [изменение] юниты и правила
sudo systemctl daemon-reload
sudo /usr/local/sbin/rkn-extra-block repair
```

`diagnostic.txt` содержит текстовые дампы `iptables-save`, `ip6tables-save` и
`ipset save` на момент удаления — это справка для разбора, а не файл для
восстановления: наборы после `uninstall` создаются заново (`update`/`boot`).

### 7.5. Что проверить после любого отката

```bash
# [чтение] файлы, состояние, строгая сверка
sha256sum /usr/local/sbin/rkn-extra-block
systemctl is-enabled rkn-extra-block.service
sudo /usr/local/sbin/rkn-extra-block status
sudo /usr/local/sbin/rkn-extra-block verify; echo "rc=$?"
```

Ожидается: `boot_restore: enabled`, `unit: ok`, `health: ok`,
`firewall_health: ok`, `lists_health: ok`, `verify` rc=0, а также живая проверка
из 5.2. Если `lists_health: missing` — выполнить `update`.

## 8. Удаление

```bash
# [изменение] полное удаление контура (нужен root)
sudo /usr/local/sbin/rkn-extra-block uninstall
```

Порядок действий команды:

1. создаёт `/root/backups/rkn-uninstall-<метка>/` и архивирует в `source.tgz`
   `/etc/rkn-extra-block`, `/var/lib/rkn-extra-block`,
   `/var/log/rkn-scans.json`, оба скрипта, юниты `rkn-extra-block*` и drop-in
   `10-rkn-after.conf`; проверяет архив (`tar tzf`) и пишет
   `source.tgz.sha256`. **Если архив не создан или не читается — ничего не
   удаляется**. Журнал плагина `/var/log/rkn-extra-block.log` и юниты
   `rkn-agent.*` в архив не входят;
2. сохраняет `diagnostic.txt` с `iptables-save`, `ip6tables-save`, `ipset save`;
3. снимает jump'ы, удаляет свои цепочки `RKN_EXTRA_IN`, `RKN_EXTRA_OUT`,
   `RKN_EXTRA_DOCKER` во всех найденных backend'ах;
4. отключает все шесть юнитов (`rkn-extra-block*` и `rkn-agent*`), удаляет
   файлы `/etc/systemd/system/rkn-extra-block.service`,
   `rkn-extra-block.timer`, `rkn-extra-block-ensure.{service,timer}` и drop-in
   `10-rkn-after.conf`, делает `daemon-reload`. Файлы
   `/etc/systemd/system/rkn-agent.service` и `rkn-agent.timer` **остаются на
   диске** — они только отключаются (см. примечание ниже);
5. уничтожает наборы `rkn_extra_in4/in6/out4/out6`;
6. проверяет, что jump'ов не осталось; если остались — **останавливается с
   ошибкой** и печатает путь бэкапа, дальше ничего не удаляя;
7. переносит рабочие каталоги и файлы в `<путь>.old-<метка>` (не `rm -rf`):
   `/etc/rkn-extra-block`, `/var/lib/rkn-extra-block`,
   `/usr/local/sbin/rkn-extra-block`, `/usr/local/sbin/rkn-agent-collect`,
   `/var/log/rkn-extra-block.log`, `/var/log/rkn-scans.json`.

> **Примечание про `rkn-agent`.** В этой версии скрипта юниты сборщика
> статистики не удаляются, а только отключаются. Панель после удаления
> проверяет остатки, в том числе `/etc/systemd/system/rkn-agent.service` и
> `rkn-agent.timer`, и при их наличии сообщает `uninstall residue`. Если
> удаление выполнялось вручную и юниты остались, их нужно снять самому
> (бэкап на этом шаге уже создан):
>
> ```bash
> # [изменение] снять оставшиеся файлы юнитов сборщика статистики
> sudo rm -f /etc/systemd/system/rkn-agent.service /etc/systemd/system/rkn-agent.timer
> sudo systemctl daemon-reload
> sudo systemctl reset-failed rkn-agent.service 2>/dev/null || true
> ```

Когда удаление вызывается из панели, после него выполняется проверка остатков
(jump'ы и цепочки во всех backend'ах, наборы `rkn_extra_*`, пути, активные
юниты). Запись о сервере удаляется только при чистом результате; каталоги
`*.old-*` и бэкап не считаются остатком.

Что остаётся после удаления: бэкап `/root/backups/rkn-uninstall-*`, каталоги
`*.old-<метка>` и (в текущей версии) файлы юнитов `rkn-agent.*`, которые
снимаются вручную по примечанию выше. Остальное удаляют, когда убедились, что
откат не нужен.

## 9. Ограничения

* **firewalld не интегрирован.** Правила вносятся напрямую в iptables; firewalld
  о них не знает. Docker с драйвером `iptables+firewalld` определяется как
  `unsupported` (хост-режим). После `firewall-cmd --reload` и подобных операций
  нужно повторить `verify`: jump'ы может переставить сам firewalld, тогда
  `repair`/`ensure-jumps` вернут картину, но порядок цепочек задаёт firewalld.
* **ARM не проверялся.** В установщике нет отдельной ветки под архитектуру:
  на ARM ожидается та же схема (`iptables` + `ipset`), но поведение пакетов и
  модуля `ip_set` на этих платформах не тестировалось.
* **Docker ≤ 19.03 не проверялся.** Такие версии не отдают
  `FirewallBackend`, и плагин трактует их как `iptables` (по факту ответа
  `docker info`); отдельного прогона на них не было.
* **Нет команды восстановления из архива.** `uninstall` создаёт проверенный
  архив, но откат выполняется вручную по 7.3/7.4; одной команды, как требует
  п. B3 спеки, в коде нет.
* **`ipset` обязателен.** Без него плагин устанавливается в состоянии
  `DEGRADED` (файлы и юниты на месте), но списки не загружаются и `on`
  завершается ошибкой.
* **Списки исключений не поддерживаются.** Отдельных allow-наборов нет; если на
  хосте остались наборы `rkn_allow*` от прежних версий, `verify` падает с
  `FAIL: stale rkn_allow* ipset sets` — их нужно убрать вручную.
* **Только Linux + systemd.** Иные init-системы и не-Linux хосты не
  поддерживаются; `repair` и `uninstall` требуют `systemctl`.
* **`scan` требует `python3`** и читает только указанные файлы (по умолчанию
  `/var/log/nginx/access.log` и `/var/log/auth.log`).

## Приложение А. Команды

`sudo /usr/local/sbin/rkn-extra-block <команда>`

| Команда | Тип | Что делает |
|---|---|---|
| `status` | чтение | отчёт: состояние, здоровье, наборы, режим, автозапуск, `last_error` |
| `verify` | чтение | строгая сверка цепочек, jump'ов и наборов; rc=0 — норма |
| `scan [файлы…]` | чтение | разбор логов на обращения из заблокированных сетей (нужен `python3`) |
| `log status` | чтение | показывает `log_in`/`log_out` |
| `on` | изменение | скачать списки при необходимости, собрать цепочки, включить, проверить |
| `off` | изменение | снять jump'ы (цепочки и наборы сохраняются, включение мгновенное) |
| `update` | изменение | скачать списки и атомарно подменить наборы, пересобрать правила |
| `set block_in=on\|off block_out=on\|off log_in=on\|off log_out=on\|off` | изменение | независимые флаги направлений и журналирования; применяются сразу |
| `log on` / `log off` | изменение | включить/выключить оба log-флага (пересобирает цепочки, лимит 10 сообщений/мин) |
| `repair` (он же `ensure-boot`) | изменение | перезаписать юниты, включить таймеры и автозапуск, поднять правила при `state: on` |
| `boot` | изменение | восстановление после загрузки: кэш → правила → проверка → обновление списков |
| `ensure-jumps` | изменение | сверка jump'ов (вызывает таймер раз в 60 с; штатный быстрый путь без Docker-зонда, при необходимости один /info через unix-сокет), всегда rc=0, итог в `/run/rkn-extra-block-ensure.status` |
| `clearscans` | изменение | обнулить `/var/log/rkn-scans.json` и сдвинуть горизонт сбора |
| `uninstall` | изменение | полное удаление с бэкапом (раздел 8) |
| `write-units` | изменение | служебная: перезаписать юниты из встроенных шаблонов |

Флаги по умолчанию включены: отсутствие файла `/etc/rkn-extra-block/<флаг>`
означает `on`.

## Приложение Б. Пути

| Путь | Назначение |
|---|---|
| `/etc/rkn-extra-block/config` | источники списков, `RKN_DOCKER_ENFORCEMENT` |
| `/etc/rkn-extra-block/state` | `on`/`off` — источник истины при загрузке |
| `/etc/rkn-extra-block/block_in`, `block_out`, `log_in`, `log_out` | флаги (`on`/`off`) |
| `/etc/rkn-extra-block/last_error` | первая причина последнего сбоя |
| `/etc/rkn-extra-block/baseline` | снимок прежней топологии для откатов |
| `/etc/rkn-extra-block/last_update`, `update_status` | время и итог обновления списков |
| `/etc/rkn-extra-block/nets.map` | карта «сеть → ведомство» для статистики |
| `/etc/rkn-extra-block/cold_start_partial` | семьи, чьи jump'ы применились не в одной транзакции |
| `/var/lib/rkn-extra-block/cache/` | `sets.dump`, `nets.map`, `manifest.json` — кэш для `boot` |
| `/var/log/rkn-extra-block.log` | журнал плагина |
| `/etc/logrotate.d/rkn-extra-block` | ротация журнала плагина |
| `/var/log/rkn-scans.json` | статистика срабатываний (до 5000 строк) |
| `/run/rkn-extra-block.lock` | блокировка от параллельных запусков |
| `/run/rkn-extra-block-ensure.status` | итог последнего `ensure-jumps` (поле `ensure`) |
| `/run/rkn-extra-block-docker-layer` | краткоживущий кэш слоя Docker (TTL 1 час) для быстрого пути |
| `/root/backups-rkn-repair-<метка>/` | копия файлов перед обновлением из панели |
| `/root/backups/rkn-uninstall-<метка>/` | архив удаления: `source.tgz`, `.sha256`, `diagnostic.txt` |

Переменные окружения, влияющие на поведение: `RKN_HAVE6=0|1` — явно указать
наличие IPv6 (иначе определяется по `ip6tables` и `/proc/net/if_inet6`);
`RKN_VERIFY_DELAY=0` — отключить паузу между повторными сверками `verify`;
`RKN_STAGE_DIR` — площадка payload для `install-rkn-extra.sh`;
`RKN_DOCKER_ENFORCEMENT=disabled` — разрешить хост-режим при `unsupported`
(в конфиге, не в окружении таймера).
