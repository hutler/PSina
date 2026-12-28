# PSina Extensions 1.0.0

Серверный пакет для Node.js 24 x64. Пакет содержит закреплённый jose, типы, локальные схемы, два примера профилей и проверяющую программу. Исходная установка PSina остаётся самостоятельной. Сервис публикуется отдельно от ядра.

## Установка и проверка

Получите проверенный архив и отпечаток подписанта по независимому каналу. Сверьте подпись поставки и SHA-256 архива. Создайте пустой проект со своим package.json. Установка не требует доступа к реестру.

```sh
npm install --offline --ignore-scripts --no-audit --no-fund ./psina-extensions-1.0.0.tgz
cd node_modules/@psina/extensions
node contract/verify.mjs
node cli.mjs vendor/schemas/extensions/wiki.json
node --test test/*.test.mjs conformance/*.test.mjs
node conformance/cli.mjs --profiles login,managed,events,widget -- node example/probe.mjs
```

[API](API.md) · [Версии](contract/README.md) · [Протокол испытаний](conformance/README.md)

## Два режима

Пример — сервер JSON для доверенного веб-интерфейса. Запустите собственный модуль .mjs из корня проекта. Пример начальной регистрации ниже читает конфигурацию из каталога, доступного только службе. Не помещайте его в статические ресурсы или в Git. Один домен, один файл состояния и отдельный набор ключей на каждую установку.

```js
import {readFileSync,writeFileSync} from 'node:fs';
import {serve} from '@psina/extensions/server';
const read=name=>readFileSync(name);
const config=JSON.parse(read('site.json'));
const locals=new Map(config.accounts.map(a=>[a.subject,a]));
const allowed=row=>row.local_project===config.localProject &&
  row.operation==='article.read' && row.object_type==='article' && row.object_id==='readme' &&
  row.local_role==='reader';
const adapter=config.managed?{
  origin:config.adapterOrigin,cert:read('adapter.pem'),key:read('adapter-key.pem'),
  ca:read('issuer-ca.pem'),file:config.adapterFile,accepts:allowed,
  authorize:row=>allowed(row) && locals.get(row.principal_id)?.id===row.local_id &&
    locals.get(row.principal_id)?.reader===true
}:undefined;
const host=await serve({host:config.ip,hostname:config.hostname,port:config.port,
  installation:config.installation,studio:config.studio,project:config.project,
  cert:read('web.pem'),key:read('web-key.pem'),description:read('manifest.json'),
  database:config.database,adapter,localId:sub=>locals.get(sub)?.id,
  secret:config.prepare?read('probe.bin'):undefined});
if(config.prepare){
  writeFileSync('target.json',JSON.stringify(host.target),{mode:0o600,flag:'wx'});
}else{
  const pair=JSON.parse(read('client.json'));
  await host.connect({issuer:config.issuer,ca:read('issuer-ca.pem'),
    clientId:pair.client_id,clientSecret:pair.client_secret});
  if(adapter && config.provePeer){
    await host.access.probe();
    await host.close();
  }else if(adapter){
    await host.access.sync();
    setInterval(()=>host.access.sync().catch(()=>console.error('sync_failed')),15000);
  }
}
```

В site.json задайте поля из примера. Для первого запуска используйте `{"ip":"127.0.0.2","hostname":"127.0.0.2","port":9443,"studio":"tide","project":"tide","installation":"intro","issuer":"https://127.0.0.4:9444","managed":false,"accounts":[],"prepare":true}`. Порты и SAN замените на выданные оператором. Для режима входа скопируйте vendor/schemas/extensions/login.json в manifest.json. Для своего сервиса измените service_type до подписания. Вход не требует сертификата адаптера. Запросите GET / в браузере, пройдите MFA, ожидайте signedIn. Сеанс находится в памяти до истечения ID-токена, максимум пять минут. Каждый запрос сверяет UserInfo. POST /logout с Origin текущего сайта завершает локальный сеанс и отзывает токен. Обратный выход закрывает сеанс по sid.

Для второй конфигурации используйте wiki.json, managed=true, localProject=p0, отдельный adapterOrigin mTLS и абсолютные пути adapterFile и database. В accounts используйте записи вида `{"subject":"выданный-sub","id":"42","reader":true}` только после доказанной привязки. Откройте вторую копию на другом узле с иным installation. Хранилище статей, издатель событий и локальные права принадлежат конкретной установке. Доверенный редактор вызывает `host.wiki.put({id:'readme',title:'Начало работы'})`. Удаление выполняет `host.wiki.remove('readme')`. Публичной записи нет. GET / возвращает разрешённые карточки, GET /activity/readme повторно проверяет назначение. При отображении используйте textContent.

## Оператор

1. Сверьте [контракты](contract/README.md). Выпустите собственный ключ издателя Ed25519. Закрепите публичный ключ командой extension-publisher, передайте конверт signManifest через extension-stage, опубликуйте digest через POST /api/v1/extensions/types. Закрытый ключ издателя на сервере приложения не нужен.
2. Создайте случайный одноразовый probe.bin длиной 32 байта и отдельно доставьте его оператору. Запустите пример в режиме prepare. Дополните target.json абсолютными путями ca_file и probe_secret_file на стороне PSina. Выполните psina extension-prepare с файлом подключения и этой конфигурацией. Ответ сохраните в client.json с правами только для службы. Удалите обе копии одноразового секрета. Остановите режим подготовки.
3. Оформите установку с audience=team и фактическими владельцем и проектом. Для входа используйте пустые targets и permissions. Для управляемого режима укажите цель article/readme, operation=article.read, local_role=reader. Запустите с prepare=false и provePeer=true для однократной пробы адаптера. Через plan и apply переведите установку из draft в verified и active. Для расширения доступа требуется независимое решение владельца проекта. Каждый новый запрос изменения получает свой idempotency_key. Только после активации запустите службу с prepare=false и provePeer=false.
4. В режиме чтения свяжите локальную запись после свежей проверки обеих сторон. После begin-link передайте id, challenge и подтверждённый local_id в host.access.prove. Получите consent человека, затем вызовите host.access.activate с id, local_id и новым receipt_id. Оформите отдельное назначение на статью через publish, draft, submit, lead, owner. Выполните sync. До положительного решения или при потере связи статья закрыта. Покажите карточку через recent-items.
5. Для рабочего стола вызовите host.wiki.listen с protocol='1.1.0', host, port, cert, key, ca центра клиентов и clientFingerprint закреплённого сертификата портала. Зарегистрируйте в потребителе те же studio, project, installation и source=wiki, клиентские ключи и отпечаток сервера. Для видимости нужен живой сеанс того же пользователя в базе знаний. Заголовок остаётся у сервиса.
6. Для обновления остановите выдачи, сохраните файлы и SQLite согласованно после закрытия процессов, проверьте новую версию на копии. Для смены ключа подписи входа опубликуйте новый JWKS, выдержите интервал обновления, активируйте новый ключ и повторите вход. Для смены сертификата адаптера приостановите установку, зарегистрируйте новый отпечаток через оператора PSina и повторите probe и sync. Старый сертификат должен получить отказ. При замене версии манифеста или адреса создайте новую установку.
7. Для отключения выберите paused, проверьте отказ новых входов и дождитесь подтверждения отзывов и выхода. Только при waiting=false переходите к disabled. Закройте источник и host.close(), сохраните записи и журнал. При возврате на предыдущую версию сохраните блокировку до сверки отозванных сеансов и прав. Не переносите согласования из старой копии.

Не меняйте таблицы PSina напрямую. Доступ к управлению оставляйте оператору и владельцу проекта. В пакете есть схемы HTTP и границы обмена, примеры в vendor/schemas. Для самостоятельного продукта используйте отдельное имя вместо studio.wiki.
