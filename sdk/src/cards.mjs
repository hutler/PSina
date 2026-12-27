import {identifier} from '../vendor/activity/contract.mjs';

// No links, HTML, handlers or product payloads in the template. The host
// resolves an ID again under its configured installation before opening it.
export function createCards({check,template}={}){
  if(template!=='recent-items'||typeof check!=='function')throw Error('invalid_widget');
  async function allowed(person,input,operation){
    try{
      if(typeof person!=='string' || !/^[a-zA-Z0-9_-]{1,96}$/.test(person) ||
        !input || Object.getPrototypeOf(input)!==Object.prototype || Reflect.ownKeys(input).length!==2 ||
        !['id','title'].every(k=>Object.hasOwn(Object.getOwnPropertyDescriptor(input,k)??{},'value')))return null;
      const {id,title}=input;
      if(!identifier(id) || typeof title!=='string' || title.length>160 || !title.trim() ||
        !title.isWellFormed() || /[<>\p{Cc}\p{Cf}\u2028\u2029]/u.test(title))return null;
      const item=Object.freeze({id,title});
      return await check(person,item,operation)===true?item:null;
    }catch{return null;}
  }
  async function list(person,items){
    if(!Array.isArray(items) || items.length>100)throw Error('invalid_widget');
    const result=await Promise.all(items.map(item=>allowed(person,item,'read')));
    const visible=result.filter(Boolean);
    if(new Set(visible.map(item=>item.id)).size!==visible.length)throw Error('invalid_widget');
    return Object.freeze(visible);
  }
  return Object.freeze({list,open:(person,item)=>allowed(person,item,'open')});
}
