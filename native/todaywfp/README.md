# todaywfp

`todaywfp` — исходники kernel-mode WFP callout driver, вынесенные из проекта `TodayClient`.

Это именно прототип/наработка, а не законченный production driver package.

## Что лежит в этой папке

- `src/` — исходный C-код драйвера
- `include/` — заголовки и GUID
- `assets/` — INF и связанные packaging assets
- `msbuild/` — repo-local MSBuild shim для WDK toolset
- `todaywfp.vcxproj` — проект Visual Studio

## Что важно понимать

- Имена и GUID оставлены в исходном виде из `TodayClient`.
- Локальные build output сюда не входят.
- Локальный распакованный WDK NuGet payload сюда тоже не входит.
- Подробное описание, ограничения и сценарий использования см. в корневом `README.md`.

## Минимальная идея проекта

Драйвер создавался как низкоуровневая часть policy-mode стека `TodayClient` и должен был:

- регистрировать WFP callout'ы
- работать с BFE/WFP lifecycle
- держать control device
- быть базой для дальнейшей маршрутизации/перехвата в user-mode стеке
