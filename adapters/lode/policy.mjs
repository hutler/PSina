// Deliver a mode transition to the product before acknowledging it in PSina.
// The event, inventory and generation have already been checked by Adapter.
// After a crash, an unacknowledged transition is safe to apply again.
import {Adapter} from '../../examples/adapter/client.mjs';
import {requireValid} from './bridge.mjs';

export function policy({adapter,send,...options}) {
  let applied;
  async function apply() {
    const {mode,pilot,inventory_id,reconcile}=client.state();
    requireValid(!reconcile);
    if(!inventory_id) return;
    if(applied!==inventory_id) {
      await adapter.mode(mode,pilot);
      applied=inventory_id;
    }
  }
  const client=new Adapter({...options,async post(body) {
    if(body.action==='ack') await apply();
    return send(body);
  }});
  return client;
}

// The mTLS response must correspond to this exact confirmation. The operator
// supplies the subject from the authenticated sign-in, never from an email.
export async function activate({adapter,send,id,local_id,subject,receipt_id}) {
  const result=await send({action:'activate',id,local_id,receipt_id});
  requireValid(result?.ok && result.id===id && result.link_id &&
    result.local_id===local_id && result.receipt_id===receipt_id);
  await adapter.link(local_id,subject);
  return result;
}
