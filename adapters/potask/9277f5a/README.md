# POTaskUHA и PSina · локальный пилот

Поддержанная пара для проверки библиотеки — сервер PSina `ccb3e6372ab0e0a936139588649ee8385984e5bf` и POTaskUHA `9277f5ac20c5f1cf2b86e5ea696c63677f9cec57`. Адаптер из этой ветки применяется один раз. Файл [store.patch](store.patch) имеет Git blob `e6f06a737ec45548e5bca02102f7b5a8cd7bdbc2`, итоговое дерево трекера — `922a6ff274effe02497aa5cc04941606ab1070f4`. [Исходный патч M11](../store.patch) остаётся для `1722ef2`.

## Проверка на изолированном стенде

Команды выполняются в Bash из корня ветки адаптера. Укажите в `POTASK_SRC` путь к локальному репозиторию трекера с указанным коммитом. Нужны две новые рабочие копии. Корень `target` используется только для локальных сборок и протоколов.

```bash
set -euo pipefail
: "${POTASK_SRC:?local repository required}"
base=9277f5ac20c5f1cf2b86e5ea696c63677f9cec57
pilot=adapters/potask/9277f5a
git diff --exit-code ccb3e6372ab0e0a936139588649ee8385984e5bf -- src migrations Cargo.toml Cargo.lock build.rs
test "$(git hash-object "$pilot/store.patch")" = e6f06a737ec45548e5bca02102f7b5a8cd7bdbc2
export POTASK_OLD="$PWD/target/legacy" POTASK_NEW="$PWD/target/product"
for dir in "$POTASK_OLD" "$POTASK_NEW"; do
  test ! -e "$dir"
  git clone --no-hardlinks --no-checkout "$POTASK_SRC" "$dir"
  git -C "$dir" checkout --detach "$base"
done
git -C "$POTASK_NEW" apply --index "$PWD/$pilot/store.patch"
git -C "$POTASK_NEW" diff --cached --check
test "$(git -C "$POTASK_NEW" write-tree)" = 922a6ff274effe02497aa5cc04941606ab1070f4
mkdir -p "$POTASK_OLD/crates/potask-store/examples"
cp adapters/potask/legacy.rs "$pilot/knowledge_seed.rs" "$POTASK_OLD/crates/potask-store/examples/"
cp "$pilot/knowledge_upgrade.rs" "$POTASK_NEW/crates/potask-store/tests/"
cargo build --manifest-path "$POTASK_OLD/Cargo.toml" --locked -p potask-store --example legacy --example knowledge_seed
cargo build --manifest-path "$POTASK_NEW/Cargo.toml" --locked -p potask-store --example psina
cargo test --manifest-path "$POTASK_NEW/Cargo.toml" --locked -p potask-store
npm ci --ignore-scripts --no-audit --no-fund
cargo build --locked --example lab-cert --bin psina
export RUNNER_TEMP="$(mktemp -d "$PWD/target/a11-XXXXXXXX")"
PSINA_MAINTENANCE=1 node scripts/test-potask.mjs | tee "$RUNNER_TEMP/result.ndjson"
```

В Windows для переменных путей, передаваемых в Node и Rust из Git Bash, используйте абсолютные пути в формате Windows или пути относительно корня PSina. Для `POTASK_OLD` в тесте Rust нужен абсолютный путь.

## Серверный контракт

Трекер хранит на сервере отдельный веб-клиент, явные привязки и пользовательские сеансы. Для теста [withProduct](../../../scripts/product-lab.mjs) создаёт одноразовый издатель и регистрацию. Выберите разные имена узлов трекера и издателя. Передавайте точные HTTPS-адреса `/callback` и `/backchannel` одного клиента. Проверьте OIDC через [createClient](../../../examples/oidc/client.mjs). Закрытый канал к `Store::psina` остаётся у доверенного сервера. Не выставляйте его в сеть. В браузере остаётся только непрозрачный идентификатор сеанса трекера.

[Мост](../bridge.mjs) принимает проверенный результат `site.rp.finish` и разрешает чтение через `session.run`. Запрос `team.tasks` относится к точной установке, проекту и локальной команде. Действуют локальные проверки участника, роли и команды. Ключ назначения состоит из `request_id` и версии. После перевыдачи права и активный, и простаивавший старые сеансы остаются закрытыми. Чтение требует двух онлайн-проверок в пределах одного срока в пять секунд. При ошибке ответ с данными отбрасывается. Операции записи автоматически не повторяются.

При локальном выходе удалите сеанс, вызовите `session.logout()` и отзовите выдачу через `site.rp.revoke`. Для общего выхода валидируйте подписанный `logout_token` через `site.rp.verifyLogout`, сверяйте `sid` и `sub`, подтверждайте также дубликаты. Повтор старого события не затрагивает новый сеанс.

## Восстановление

[Проверка обновления](knowledge_upgrade.rs) использует хранилище с включённым локальным доверием SHARillA на схеме 6. Переход на 7 сохраняет локальную эпоху. Переносимая копия исключает `knowledge_*`, сессии, активные поручения и привязки PSina. Возврат в автономный режим выполняется на схеме 7 с новым локальным входом. Старый сервер схемы 6 должен отказать в открытии базы 7. Штатный веб-маршрут, локальный ACL и выход проверяются отдельно в POTaskUHA-etj.
