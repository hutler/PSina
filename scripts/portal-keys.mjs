import assert from 'node:assert/strict';

export function keyboard(page) {
  const item=selector=>page.locator(selector);
  async function tab(selector) {
    const target=item(selector);
    await target.waitFor();
    for(let i=0;i<160;i++) {
      if(await target.evaluate(node=>document.activeElement===node)){
        const visible=await target.evaluate(node=>{
          const style=getComputedStyle(node),rect=node.getBoundingClientRect();
          return node.matches(':focus-visible') && parseFloat(style.outlineWidth)>=2 &&
            style.outlineStyle!=='none' && rect.bottom>0 && rect.top<innerHeight;
        });
        assert.ok(visible,'visible keyboard focus '+selector);
        return target;
      }
      await page.keyboard.press('Tab');
    }
    assert.fail('unreachable '+selector);
  }
  async function press(selector) {
    await tab(selector);
    await page.keyboard.press('Enter');
    await page.waitForFunction(()=>!document.querySelector('[aria-busy=true]'));
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'overflow '+selector);
  }
  async function choose(field,id) {
    const control=await tab('#request-form [name='+field+']');
    const index=await control.evaluate((node,value)=>[...node.options].findIndex(x=>x.value===value),id);
    assert.ok(index>=0,field);
    await page.keyboard.press('Home');
    for(let i=0;i<index;i++)await page.keyboard.press('ArrowDown');
    assert.equal(await control.inputValue(),id);
  }
  async function action(selector,path,expected=200) {
    const [response]=await Promise.all([
      page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/'+path),
      press(selector)
    ]);
    const result=await response.json();
    assert.equal(response.status(),expected,path+' '+result.reason);
    if(expected>=400){
      assert.deepEqual(result.data,{});
      await tab('#status.error');
    }
    return result;
  }
  const go=key=>press('#menu [data-page="'+key+'"]');
  async function invite(input) {
    await press('#new-request');
    for(const field of ['project','subject','profile'])await choose(field,input[field]);
    const date=await tab('#request-form [name=expires]');
    await date.fill(input.expires.slice(0,16));
    const plan=await action('#request-preview','requests/preview');
    assert.equal(plan.data.requests.length,2);
    const batch=await action('#request-apply','requests/apply',202);
    assert.ok(batch.data.requests.some(x=>x.status==='unsupported'));
    assert.match(await item('#batch').innerText(),/Проверьте результаты/);
    return batch;
  }
  return {press,tab,go,invite,item,action};
}
