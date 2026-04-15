# Driver Packaging

Эта папка содержит упаковочные метаданные для `todaywfp`.

Содержимое:

- `todaywfp.package.json` — manifest и source-of-truth для service/binary naming и GUID
- `certs/` — локальная папка для dev/test certificate, создаётся и используется локально
- `out/` — staging output, появляется только после локальной сборки/стейджинга

В репозиторном виде эта папка должна содержать только исходные упаковочные файлы, без локальных output и без приватных/dev сертификатов.
