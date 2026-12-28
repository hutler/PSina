# Серверный SDK PSina Extensions

Пакет `@psina/extensions` предназначен для доверенного серверного процесса на Node.js 24+. Используйте проверенную офлайн-поставку с `vendor/` и библиотекой `jose` 6.3.1. Выполняйте команды из распакованного корня пакета. Для JavaScript не нужен компилятор. Для статической проверки в проекте TypeScript нужны декларации Node.js 24 из `@types/node`. Публичные типы и точные сигнатуры находятся в [src/index.d.ts](src/index.d.ts).

```sh
node contract/verify.mjs
node cli.mjs vendor/schemas/extensions/wiki.json
node --test test/*.test.mjs
```

Для сервиса только со входом выберите `login`. Ему достаточно OIDC и одноразовой проверки владения HTTPS-адресом. База квитанций, сертификат адаптера и канал событий этому профилю не требуются.

Для каждого продукта отдельно согласуйте версию [контракта](contract/README.md) и профили. Передавайте в `negotiate` версию, подтверждённую другой стороной. При отсутствии согласия остановите подключение.

```js
import {negotiate} from '@psina/extensions/contract';
const agreement=negotiate('1.1.0',operatorVersion,['login','managed','events','widget']);
if(!agreement.wikiEvents)throw Error('wiki_protocol_required');
```

## Описание, издатель и регистрация

`validateManifest(bytes)` принимает исходный UTF-8 в Buffer или Uint8Array размером до 65 536 байт. Возвращает неизменяемое описание. Проверяет версию, доступные возможности, зависимости, повторы имён и целые значения. Передавайте оригинальные байты, поскольку повторная сериализация JSON скрывает дубли ключей и меняет подпись.

Издатель вызывает `signManifest(bytes,{publisherId,privateKey})` на отдельной машине с закрытым Ed25519 KeyObject. Полученный объект подходит для команды `extension-stage`. Перед включением оператор закрепляет ID издателя и открытый ключ через `extension-publisher`. `verifyManifest(envelope,{publisherId,publicKey})` сверяет подпись с **заранее доверенным** ключом из 64 строчных шестнадцатеричных цифр и возвращает проверенное описание. Брать доверенный ключ из полученного пакета нельзя.

На стороне продукта после привязки HTTPS-порта и до регистрации клиента создайте одноразовый обработчик. Переменные в примерах поступают из приватной конфигурации сервера.

```js
import {createProbe,validateManifest} from '@psina/extensions';
const manifest=validateManifest(descriptionBytes);
const probe=createProbe({manifest,studio,installation,origin,ip,cert,secret:probeSecret,
  adapterCert:manifest.capabilities.permissions ? adapterCertificate : undefined});
// В HTTPS-обработчике до обычной маршрутизации
if(req.url==='/.well-known/psina/probe')await probe.handle(req,res);
```

* `origin` — канонический HTTPS origin без пути. `ip` — выбранный оператором IPv4. `cert` — сертификат HTTPS в PEM, совпадающий с именем хоста. В управляемом профиле передайте отдельный сертификат клиента mTLS в `adapterCert`.
* `probeSecret` — 32 случайных байта, переданные оператору защищённым способом. Снимите временный обработчик после подготовки. Он прекращает принимать запросы через пять минут, после первого успешного ответа или при `probe.close()`. Очистите собственную копию секрета.
* Передайте оператору `probe.target`. Оператор добавляет абсолютные пути `ca_file` и `probe_secret_file` на стороне PSina и выполняет `extension-prepare`. Оба адреса OIDC фиксируются на том же origin с путями `/callback` и `/backchannel`. Результат с `client_secret` сохраняется только на сервере. При ошибке регистрации подготовьте новый секрет и обработчик.
* После создания черновика для управляемого профиля подтвердите канал через `await access.probe()`. Оператор переводит установку в verified, затем в active с независимым согласованием проекта. Вторая установка получает собственные ID, ключи, клиент, локальные файлы и очередь.

## Вход и завершение сеанса

```js
import {createClient} from '@psina/extensions';
const rp=await createClient({issuer,clientId,clientSecret,redirectUri:origin+'/callback',ca});
const attempt=await rp.start();
// Сохраните сам объект attempt на сервере и перенаправьте браузер на attempt.url.
// После возврата достаньте и удалите attempt конкретного браузера.
const session=await rp.finish(attempt,callbackUrl);
const {sub}=await rp.userinfo(session.accessToken);
if(sub!==session.claims.sub)throw Error('identity_mismatch');
```

Используйте доверенный issuer и точный URL возврата. CA задаётся в PEM, при отсутствии используется штатная проверка Node. Храните попытку до пяти минут в том же процессе, сверяйте браузер по независимому случайному cookie с Secure, HttpOnly, SameSite=Lax и Path=/. SDK использует Authorization Code, PKCE S256 и Basic, проверяет state, nonce, iss, EdDSA, aud, azp, acr, amr и сроки. `verifyId(token,nonce)` проверяет ID token отдельно. Ключи перечитываются при каждой проверке. Для учётной записи используйте пару iss и sub. Для авторизации API подходит только access token.

Локальный сеанс контролирует сам сервис. В примере он ограничен меньшим из exp и пяти минут. Проверяйте `userinfo` и локальный сеанс перед каждой выдачей, прерывайте работу при отказе. После истечения нужен новый вход. Нельзя отдавать браузеру токены, verifier, client secret, заголовок mTLS или сериализованную попытку.

При POST выхода проверяйте Origin и защиту от CSRF. Сначала удалите локальный сеанс, затем вызовите `await rp.revoke(accessToken)`. При отсутствии связи локальный выход остаётся в силе. На POST `/backchannel` примите единственный `logout_token` из формы, вызовите `await rp.verifyLogout(jwt)`, закройте сеансы соответствующих iss, sub, sid и закрепите запрет для запоздалого callback. Возвращайте 200 после фиксации отзыва, в том числе при duplicate. Защита по jti внутри SDK хранится в памяти процесса. Для нескольких процессов или сохраняемых сеансов общей базой отзывов управляет продукт. При невалидном уведомлении не меняйте сеансы.

## Управляемые права

```js
import {createAccess} from '@psina/extensions';
const access=createAccess({
  origin:adapterOrigin,installation,project,cert:adapterCertificate,key:adapterKey,ca,
  file:absoluteReceiptDatabase,
  accepts:r=>r.local_project===localProject && r.local_role==='reader' &&
    r.operation==='article.read' && articles.has(r.object_id),
  authorize:r=>localAccount(r.principal_id)===r.local_id && canRead(r.local_id,r.object_id)
});
await access.sync();
const allowed=await access.check({
  access_token:session.accessToken, principal_id:session.claims.sub, local_id:localAccount(session.claims.sub),
  project_id:project, object_type:'article', object_id:articleId, operation:'article.read'
});
if(!allowed)throw Error('denied');
```

Укажите отдельный HTTPS origin слушателя адаптеров, клиентский сертификат, закрытый ключ и CA в PEM. Для каждой установки используйте пустой приватный каталог, абсолютный путь нового SQLite-файла и один процесс. В Windows ограничьте ACL сервисной учётной записью и операторами. В Unix нужны права 0600 на файл. Повторно открывайте тот же файл при перезапуске.

1. Свяжите человека с локальной записью после свежей интерактивной аутентификации с обеих сторон. Пользователь начинает `begin-link` в PSina. Вызовите `access.prove({id,challenge,local_id})` с серверным local_id. После явного согласия пользователя в PSina вызовите `access.activate({id,local_id,receipt_id})`. Подготовьте UUID квитанции до отправки и используйте его же при повторе. Сохраните подтверждённый link_id. Не связывайте людей по совпадению имени или почты.
2. При запуске, затем регулярно вызывайте `await access.sync()`. Полный снимок проверяется и записывается одновременно с квитанцией, которую SDK повторяет при потере ответа. До завершения сверки доступ закрыт. `state()` даёт копию назначений, sequence, generation, pendingAck и reconcile для диагностики. Не публикуйте назначения.
3. `accepts` синхронно подтверждает поддержку объекта, локального проекта и роли. Неподдерживаемый запрос получает результат unsupported. `authorize` синхронно проверяет действующее локальное право. Для `check` обязательны точное совпадение всех полей, действующее назначение, положительное решение PSina с тем же поколением и локальная проверка до и после RPC. При ошибке или отсутствии связи результат false. Положительные решения не кешируются. Перед передачей данных ещё раз сверьте локальный сеанс и версию объекта. Для сложных правил получателя файла требуется также проверка самого файлового сервиса.
4. При паузе продолжайте `sync()` до подтверждения снятия выдач. Для замены удостоверения остановите обработку обращений, дождитесь выполняемых операций, вызовите `close()`, откройте тот же файл с новым сертификатом, выполните `probe()` в paused и заново сверьте снимок. Клиент M17 начинает в managed, в автономный режим при ошибке не переключается.

## События и карточки

Профиль wiki доступен в протоколе 1.1.0. Событие содержит только ссылку и версию. `article.updated` публикует новую версию, `article.deleted` скрывает её при удалении. Сверяйте `validateBinding` с локальной конфигурацией конкретной установки.

```js
import {createOutbox,validateEvent,validateBinding,createCards} from '@psina/extensions';
const binding=validateBinding({studio,installation,project,source:'wiki'});
const outbox=createOutbox(db);
const event=validateEvent(input,binding);
outbox.commit(binding,[event],(transaction,fresh)=>{
  for(const entry of fresh)writeArticle(transaction,entry);
});
const cards=createCards({template:'recent-items',check:checkLiveArticle});
const visible=await cards.list(person,articlesFromProduct);
const selected=await cards.open(person,currentArticle);
if(!selected)throw Error('denied');
```

* `db` — экземпляр `node:sqlite` DatabaseSync продукта. Формируйте последовательность от 1 внутри одного потока. Пишите изменения объекта в переданной транзакции без async. Обработчик commit получает только новые события. Для заблокированной очереди требуется полный снимок. Периодически вызывайте `clean()`, проверяйте `issues(binding)` и `status(binding)`.
* Для локальной проверки откройте второй DatabaseSync, создайте `journal=createJournal(receiver)`, вызывайте `outbox.flush(binding,journal)` и `journal.list(binding)`. Пробел закрывает показ до `outbox.sync(binding,journal)`. Для новой последовательности нужен явный `rotate(binding,newStream)` и полная сверка. Не считайте ссылку в журнале разрешением на доступ.
* Для разделённых узлов используйте `listenSource({feed,product,outbox,host,port,cert,key,ca,clientFingerprint})` и `remoteSource({origin,binding,cert,key,ca,serverFingerprint})` поверх отдельного mTLS. Fingerprint — SHA-256 DER сертификата другой стороны в нижнем hex. Вызывайте `await remote.pull(journal)`, при необходимости полного снимка передайте true вторым аргументом. При остановке вызовите `remote.close()` и `await listener.close()`. `feed.binding` фиксирован. `feed.relay(outbox)` асинхронно передаёт новые изменения, при прямом commit может завершаться сразу.
* `product.resolve` проверяет текущую видимость каждой ссылки и возвращает только разрешённые event_id. Проверяйте актуальную версию, точное членство, действующий сеанс и локальную политику повторно на open. `product.generation(person)` меняется при отзыве. Проверяйте AbortSignal. Для недоступной ссылки верните пустой список и запретите представление. Передавайте владельцу портала только утверждённые поля представления.
* `createCards` принимает один шаблон и обязательную функцию `check(person,item,operation)`. Передавайте идентификатор из доверенного контекста и загруженные в текущей установке объекты. До 100 элементов на запрос. Разрешены только id и непустой title до 160 кодовых единиц UTF-16 без разметки и управляющих символов. Выводите текст через textContent. При переходе загрузите объект заново и проверьте `open`. Исключение из check скрывает карточку. Проверенная выдача на этапе read не сохраняет право для перехода.

См. [учебный сервер](example/server.mjs) и [реализацию базы знаний](example/wiki.mjs). SDK не выводит диагностические тела. У приложения должны быть выключены журналы URL возврата, cookie, заголовков Authorization, полных ответов и секретных полей. В отчёте оставляйте только код этапа, результат и агрегаты.
