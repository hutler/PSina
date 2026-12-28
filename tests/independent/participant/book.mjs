import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {
  createAccess, createCards, createJournal, createOutbox, validateBinding, validateEvent
} from '@psina/extensions';
import {requireTrue} from './login.mjs';

const article = 'readme';

// Each site gets its own publisher database, receipt store and policy.
// The two publishers share only the recipient of reference-only events.
export function book(site, journal, cleanup) {
  const {studio, project, id: installation, localId, localProject, subject} = site;
  const binding = validateBinding({studio, project, installation, source: 'wiki'});
  const db = new DatabaseSync(site.database);
  cleanup.push(() => db.close());
  db.exec('CREATE TABLE articles(id TEXT PRIMARY KEY, title TEXT NOT NULL, event TEXT UNIQUE) STRICT');
  const outbox = createOutbox(db);
  const accepts = row => row.project_id === project && row.local_project === localProject &&
    row.local_role === 'reader' && row.operation === 'article.read' &&
    row.object_type === 'article' && row.object_id === article;
  let link, reader = true;
  const access = createAccess({
    installation, project, origin: site.adapterOrigin, file: site.adapterFile,
    cert: site.adapterCert, key: site.adapterKey, ca: site.ca, accepts,
    authorize: row => reader && Boolean(link) && accepts(row) &&
      row.principal_id === subject && row.local_id === localId
  });
  cleanup.push(() => access.close());
  async function bind(operator) {
    const {id, challenge} = await operator.begin(installation);
    await access.prove({id, challenge, local_id: localId});
    await operator.consent(installation, id);
    link = await access.activate({id, local_id: localId, receipt_id: randomUUID()});
  }
  async function sync(expected) {
    const state = await access.sync();
    requireTrue(!state.pendingAck && !state.reconcile && state.assignments.length === expected &&
      state.assignments.every(accepts), 'assignment_count');
  }
  function publish(title) {
    const event = validateEvent({
      schema_major: 1, event_id: randomUUID(), installation_id: installation, project_id: project,
      stream_id: 'articles', sequence: 1, object_id: article, object_type: 'article',
      object_version: 1, kind: 'article.updated', occurred_at: new Date().toISOString()
    }, binding);
    outbox.commit(binding, [event], tx => {
      tx.prepare('INSERT INTO articles VALUES(?,?,?)').run(article, title, event.event_id);
    });
    outbox.flush(binding, journal);
    const seen = journal.list(binding);
    requireTrue(outbox.status(binding).pending === 0 && seen.length === 1 &&
      seen[0].event_id === event.event_id && !Object.hasOwn(seen[0], 'title'), 'event_delivery');
    return event;
  }
  function excludes(event) {
    try { validateEvent(event, binding); }
    catch { return true; }
    return false;
  }
  async function read(session, open) {
    const cards = createCards({template: 'recent-items', check: async (person, item) => {
      if (person !== subject || !reader || !link || item.id !== article) return false;
      return access.check({access_token: session.accessToken, principal_id: person,
        local_id: localId, project_id: project, operation: 'article.read',
        object_type: 'article', object_id: item.id});
    }});
    const entries = journal.list(binding);
    const lookup = db.prepare('SELECT id,title FROM articles WHERE id=? AND event=?');
    const resolve = () => entries.map(e => lookup.get(e.object_id, e.event_id))
      .filter(Boolean).map(({id, title}) => ({id, title}));
    const items = resolve();
    const person = session.claims.sub;
    const result = open ? await cards.open(person, items.find(i => i.id === article)) :
      await cards.list(person, items);
    requireTrue(result && resolve().length === items.length);
    return result;
  }
  return {probe: () => access.probe(), publish, bind, sync, read, excludes,
    setReader(value) { reader = value; }};
}

export function recipient(cleanup) {
  const database = new DatabaseSync(':memory:');
  cleanup.push(() => database.close());
  return createJournal(database);
}
