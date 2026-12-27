import assert from 'node:assert/strict';
import {summary} from '../../workspace/summary.mjs';

const item={severity:'error',count:17};
const sample={type:'summary',items:[item]};
const injection='<script>alert(1)</script>';
const accepted=[
  [{type:'task',revision:73},'POTaskUHA','Версия задачи',73],
  [{type:'revision',revision:42},'Lode','Номер ревизии',42],
  [{type:'build',size:500},'Smelter','Размер пакета в байтах',500],
  [sample,'Shnir','Ошибки',17],
];
for(const [view,name,label,value] of accepted){
  const html=summary(view);
  assert.match(html,/<html lang="ru">/);
  assert.match(html,/<h1>[^<]+<\/h1>/);
  assert.ok(html.includes(name) && html.includes('<dt>'+label+'</dt><dd>'+value+'</dd>'));
  assert.ok(html.includes('href="/">Вернуться на рабочий стол</a>'));
  assert.doesNotMatch(html,/<(?:script|iframe|form|style|object|embed)\b|\son\w+=|https?:|javascript:/i);
  assert.throws(()=>summary({...view,extra:injection}),/invalid_activity/);
}
const all=['info','warning','error','fatal'].map((severity,i)=>({severity,count:i+1}));
assert.equal(summary({type:'summary',items:all}).match(/<dd>/g).length,4);
const invalid=[
  null,undefined,{},[],{type:'share'},{type:injection},{type:'constructor'},
  {type:'build',size:injection},{type:'revision',size:1},{type:'task',revision:0},
  {type:'task',revision:1,body:'hidden'},Object.create(sample),
  {type:'task',get revision(){throw Error('unexpected getter');}},
  ...[-1,0,0.5,Infinity,NaN,Number.MAX_SAFE_INTEGER+1,'1'].map(size=>({type:'build',size})),
  ...[undefined,{},[],new Array(1),[null],[item,item],[...all,item],[{...item,count:0}],
    [{...item,severity:injection}],[{...item,raw:injection}],[{...item,count:injection}]]
    .map(items=>({type:'summary',items}))
];
for(const input of invalid)assert.throws(()=>summary(input),/invalid_activity/);
console.log(JSON.stringify({test:'T208-summary',types:accepted.length,rejected:invalid.length+accepted.length}));
