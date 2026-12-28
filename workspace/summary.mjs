// The BFF calls this only after the product reauthorizes a one-use jump.
// All words are local literals. The only interpolated product data are integers.
const severity=new Map([
  ['info','Сведения'],['warning','Предупреждения'],['error','Ошибки'],['fatal','Критические ошибки']
]);
const formats=new Map([
  ['task',['POTaskUHA','Назначенная задача','revision','Версия задачи']],
  ['revision',['Lode','Ревизия','revision','Номер ревизии']],
  ['build',['Smelter','Сборка для QA','size','Размер пакета в байтах']],
  ['summary',['Shnir','Сводка','items']]
]);
const number=new Intl.NumberFormat('ru-RU');
function check(condition){
  if(!condition)throw Error('invalid_activity');
}
function shape(row,...keys){
  check(row && Object.getPrototypeOf(row)===Object.prototype &&
    Reflect.ownKeys(row).length===keys.length &&
    keys.every(k=>Object.hasOwn(Object.getOwnPropertyDescriptor(row,k)??{},'value')));
}
function pair(label,value){
  check(Number.isSafeInteger(value) && value>0);
  return '<dt>'+label+'</dt><dd>'+number.format(value)+'</dd>';
}

export function summary(view){
  const type=Object.getOwnPropertyDescriptor(view??{},'type')?.value;
  check(formats.has(type));
  const [product,title,field,label]=formats.get(type);
  shape(view,'type',field);
  const rows=[];
  if(type==='summary'){
    const {items}=view;
    check(Array.isArray(items) && items.length>=1 && items.length<=4 &&
      Reflect.ownKeys(items).length===items.length+1);
    const used=new Set();
    for(let i=0;i<items.length;i++){
      const item=Object.getOwnPropertyDescriptor(items,i)?.value;
      shape(item,'severity','count');
      check(severity.has(item.severity) && !used.has(item.severity));
      used.add(item.severity);
      rows.push(pair(severity.get(item.severity),item.count));
    }
  }else rows.push(pair(label,view[field]));
  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>${title} · ${product} · PSina</title>
  <link rel="stylesheet" href="/workspace.css">
</head>
<body>
  <main class="activity-summary stack">
    <p class="eyebrow">PSina · ${product}</p>
    <h1>${title}</h1>
    <dl class="panel">${rows.join('')}</dl>
    <p>Данные на момент открытия. Для повторной проверки откройте событие из ленты.</p>
    <div><a class="button primary" href="/">Вернуться на рабочий стол</a></div>
  </main>
</body>
</html>`;
}
