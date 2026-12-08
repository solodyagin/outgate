# Durable filtered credential source

`Config.CredentialRevocations` явно включает typed источник поверх controlstate
schema v6. `Initialize` создаёт источник только для новой установки; nil оставляет
его выключенным. HTTP endpoint включается отдельно через
[servicecall config](../servicecall/credential-revocations.md); SDK credential
store/synchronizer и actual runtime propagation этим API не включаются. Нормативный wire profile —
[credential revocations](../../docs/credential-revocations.md).

## Provisioned filter и полнота

Задайте `CredentialRevocationConfig{Recipients, Capacity, MaxBatch}`. Recipients —
exact service recipient → все owner service IDs, чьи credentials нужны incoming,
outgoing и tunnel/signing legs. Recipient должен существовать в Config.Services и
включать себя; дополнительные доверенные signing owners могут быть вне registry.
Не выводите filter из недоверенного запроса. Полнота внешних gateway/signing owners
остаётся обязанностью trusted provisioning, а не угадывается из credential cache.

Лимиты:256 recipients,1…64 уникальных owners на recipient, ASCII service IDs≤64
bytes, суммарный identifier budget≤1MiB; Capacity1…1000000 permanent tombstones,
MaxBatch1…4096 и ≤Capacity. Maps/slices копируются, owners сортируются; SHA256 всего
normalized config фиксируется в SQLite. Reordering допустим, изменение filter,
quota или попытка включить source через другую startup config отклоняется.

Access policy не может открыть peer, отсутствующий в configured filter: проверяются
обе стороны каждого policy/internal-only relation для настроенных recipients.
`ReplaceAccess` проверяет coverage до публикации и source state в owning mutation
transaction, включая retries. Snapshot заново читает current access snapshot в
той же transaction. Эти проверки не дают grants/permissions; дополнительные
current TLS/grant/revocation/signing/policy checks остаются у runtime/adapter.

## Atomic mutation и cursors

`Store.Revoke` продолжает требовать current security-admin scope/MFA у caller.
При включённом source добавляются canonical credential-target bounds, quota и
current source/hash/clock fence. Permanent tombstone, dedicated credential sequence,
feed row, global control revision, operation result и outbox event коммитятся одной
transaction WAL/FULL. Ошибка feed/clock/quota откатывает всю mutation; ack outbox
не удаляет tombstone. Committed retry возвращает старый receipt/CAS без нового feed
события, в том числе при полной capacity. Никакого eviction или expiry cleanup нет.

Credential cursor — отдельная монотонная uint64 sequence, не control revision и не
user cursor. Она задаёт boundary для filtered recipient projection; чужие credential
события могут продвинуть opaque boundary без entries/gap, а access/user/grant
mutations её не продвигают. Overflow запрещает новую mutation без wraparound.

`credential_recipient_floors` хранит continuity floor. Delta до floor получает gap;
Full остаётся полным. Этот шаг не предоставляет filter-update/import operation:
initial floor0, startup drift запрещён. Будущая authorized maintenance должна
атомарно менять config hash, sequence и floors до публикации новых прав. Защитные
SQL изменения в тестах — fault seams, не production maintenance API.

## Projection

`Store.CredentialRevocations(ctx, CredentialRevocationQuery)` принимает recipient
из **уже** authenticated/authorized state. Nil After запрашивает Full; для delta
передаются committed cursor/expected epoch. Caller не выбирает scope другого
service через query/header. Storage API не проверяет TLS и не заменяет RBAC.

Возвращаемый CredentialRevocationSnapshot — domain value, **не wire response**:
Epoch, Cursor, RequiresFull, ObservedAt, ValidUntil и owned Items из Target. Его
нельзя сериализовать как нормативный JSON: servicecall adapter использует
pinned SDK codec, enforce64KiB и проверяет lease перед send.

- Full содержит все permanent relevant tombstones. Никакой локальный TTL, omission
  или restart не снимает отзыв. Нет pagination/partial success.
- Delta выбирает все relevant events строго после After в той же snapshot transaction.
  Cursor может продвинуться без entries; равный cursor — пустой heartbeat.
- Epoch mismatch, future cursor или pre-floor delta возвращает RequiresFull,
  пустые Items и **zero ValidUntil**. Adapter должен сформировать negative gap;
  consumer не может автоматически заменить independently provisioned epoch.

MaxBatch+1 обнаруживает переполнение до публикации. Coverage feed↔tombstones,
counter/floors/hash/clock и canonical stored targets проверяются fail closed.
Скалярные SQL byte bounds используют CAST AS BLOB до copying в Go: SQLite
length(TEXT) не защищает от embedded NUL. Sequence labels проверяются до delta
predicate: повреждённая старая label не может скрыться за WHERE cursor>After.

ObservedAt — transaction acquisition time, усечённый до секунды; freshness≤5s от
этого observation, не от отправки/получения. Queue wait не считается clock rollback.
Snapshot persists monotonic nanosecond clock watermark до положительного возврата;
rollback clock, invalid files/durability, failed clock write, cancellation, absolute
deadline или истечение lease возвращают ErrUnavailable без partial snapshot.
Полный storage call получает context budget≤5s, tightened parent deadline; adapter
обязан применять более короткий request budget credential profile при необходимости.
Store owner lock сохраняется до actual checked-out connection cleanup.

## Явная миграция и rollback

| Параметр | Требование |
|---|---|
| Источник | Provisioned control schemas1/2/3/4/5 |
| Target / reader | Schema6; новый Open принимает только6, старые readers отказывают |
| Команда | Trusted offline composition вызывает Upgrade(ctx, expectedConfig) |
| Backup | Обязательный согласованный backup control DB/WAL и independent epoch/recovery evidence до migration |
| Ownership | Остановить listeners/handlers/workers и получить единственный OS owner lock |
| Credential source | CredentialRevocations=nil; migration создаёт только disabled sentinel |
| User source | Из v5 сохранить exact configured user source/hash/clock/entries; для1…4 user config=nil и disabled sentinel |
| Rollback binary | Старый reader не понимает6; нужен authorized restore согласованного backup/evidence, автоматического downgrade нет |

Upgrade сохраняет epoch, control revision, все credential/user revocations,
grants/access, registry/generation state, operations и pending outbox. Нет auto
migration в Open и нет восстановления неизвестной целостности через empty DB.
Повтор Upgrade валидной6 — no-op с matching config. Ошибка DDL откатывает metadata
и additions одной transaction. Legacy credential targets, включая неканонические
старые serial labels, сохраняются без нормализации; migration не даёт им новый
положительный wire source. Existing disabled6 нельзя включить startup-подменой hash:
для этого нужна будущая отдельно authorized bootstrap/import/recovery процедура.

Миграция не обнаруживает rollback всей установки вместе с external evidence;
expected epoch/revision/recovery authority provision-ятся независимо. Наличие
SQLite integrity/freshness само по себе не подтверждает production authority.

## Проверки и оставшиеся границы

Tests покрывают atomic Full/Delta/heartbeat/filter/floor, independent cursor,
committed retry/CAS/audit, canonical kinds, quotas/batch refusal, config drift,
policy coverage, clock/file/hash/cursor faults и concurrent reader/writer boundary.
Отдельно проверены actual abrupt subprocess commit/reopen, v5→v6 с enabled user
source/legacy credential history, старые1…4 upgrade tests и DDL rollback.

Endpoint/source-to-network mTLS binding реализован отдельно в servicecall.
Pinned SDK credential store/synchronizer проверяются против native GET отдельно
в servicecall. Actual5s native stream termination, runtime source health wiring, authorized
existing-installation source bootstrap/filter-update и deployment ACL/load/power-loss
acceptance остаются следующей работой. Wire/schema этим HTTP adapter не меняются.
