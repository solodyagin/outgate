# Durable metadata для публикации отзывов issuer

`controlstate.IssuerMetadataSource` принимает наблюдения от отдельного issuer через
файлы защищённого локального каталога. Источник рассчитан на deployment, в котором
доверенный процесс issuer публикует данные своей системы учёта сессий, assertions
и окончательно выведенных signing keys. Gateway читает эти данные и хранит свой
SQLite checkpoint отдельно от control state и replay.

## Установка и владение

1. Оператор задаёт точный issuer, независимо полученные source epoch и минимальную
   metadata revision, полномочия publishers, допустимый skew и максимальный
   размер полного набора retirement. Эти поля задаются
   `controlstate.IssuerPublicationProfile`.
2. Оператор задаёт пути файлов для этих issuer и отдельные путь и epoch для
   checkpoint DB в `controlstate.IssuerMetadataConfig`. Только доверенный
   publisher метаданных имеет право записи в каталог handoff. Gateway имеет
   право чтения handoff и единолично пишет checkpoint. Доступ оператора к
   родительским каталогам, pem-материалам и БД настраивается ACL/OS accounts.
3. `controlstate.InitializeIssuerMetadata` явно создаёт пустой checkpoint.
   Повторная инициализация существующей установки и создание из startup закрыты.
   Для запуска вызовите `deployment.OpenIssuerPublicationSources` и `Bind`
   перед `gateway.OpenSQLiteRuntime`. `Bind` устанавливает одного владельца
   проверки на POST и filtered user GET. Авторизация чтения, rate limits и
   собственность control store остаются входами обычного gateway runtime.
4. При остановке завершите gateway listener, transport и callbacks, затем
   вызовите `IssuerPublicationSources.Close`.

Изменение набора issuer или их epoch требует отдельного provisioning.
Минимальная доверенная revision может повышаться, сохраняя проверку истории
ключей. Восстановление checkpoint из резервной копии требует независимого
актуального revision floor и полной истории постоянных retirement от issuer.
Epoch из восстановленного файла сам по себе не подтверждает свежесть.

## Локальный документ наблюдения

Publisher записывает полный документ UTF-8 JSON размером до 64 KiB и публикует
его атомарной заменой файла. Пример формы с условными значениями:

```json
{
  "issuer": "https://issuer.example",
  "epoch": "0100000000000000000000000000000000000000000000000000000000000000",
  "revision": "42",
  "observed_at": "2026-12-21T12:00:00Z",
  "valid_until": "2026-12-21T12:00:04Z",
  "sessions_not_after": "2026-12-21T12:10:00Z",
  "assertions_not_after": "2026-12-21T12:05:00Z",
  "retired_keys": [{"key_id": "previous-key", "retired_at": "2026-12-21T11:58:00Z"}]
}
```

Хронология задаётся UTC RFC 3339. Lease истекает не позднее пяти секунд от
подтверждённого `observed_at`. При доступной и актуальной issuer authority
producer регулярно публикует новые наблюдения. При потере источника heartbeat
прекращается. Для неизменившейся политики и набора retirement допустимо
сохранить revision при новом наблюдении. Изменение срока пригодности не может
продлить lease прежнего наблюдения.

Границы `sessions_not_after` и `assertions_not_after` учитывают также issuance,
которая уже началась. `retired_keys` содержит полную историю постоянного вывода
ключей и запрета их повторного использования. Удаление ключа из JWKS не является
retirement. При совпавшей revision семантика наблюдения неизменна. Новая
revision сохраняет все подтверждённые retirement и не сокращает ещё действующие
границы. Чтение повторно проверяет issuer, epoch, актуальность, карту ключей и
монотонность на основании SQLite checkpoint. Gateway возвращает evidence
только после durable commit. Checkpoint хранит историю и не выдаёт новый lease
при пропавшем, просроченном или повреждённом файле.

Локальная файловая граница опирается на владение каталогами. Код проверяет
regular-file identity и ограничивает размер чтения. Файловые операции на уровне
ОС могут занять больше контекстного deadline, пока активный вызов удерживает
свой slot. Производительность fsync и recovery конкретной установки требуют
отдельной проверки. Для сетевого issuer остаётся отдельный доверенный transport
adapter. HTTP-контракты publication, filtered GET и SDK wire types сохраняются.
