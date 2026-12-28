'use strict';

// Values from the studio, including IDs and display names, are always text.
const portal = (() => {
  const pages = {
    profile: ['Профиль', 'M20 21v-2a6 6 0 0 0-6-6h-4a6 6 0 0 0-6 6v2 M16 6a4 4 0 1 1-8 0 4 4 0 0 1 8 0'],
    projects: ['Проекты', 'M2 6a2 2 0 0 1 2-2h6l2 3h8a2 2 0 0 1 2 2v10H2z M2 11h20'],
    requests: ['Заявки', 'M8 5H4v16h16V5h-4 M8 3h8v4H8z M8 14l3 3 5-6'],
    rights: ['Матрица прав', 'M3 3h18v18H3z M9 3v18M15 3v18M3 9h18M3 15h18'],
    grants: ['Поручения', 'M4 5h16a2 2 0 0 1 2 2v12H2V7a2 2 0 0 1 2-2 M6 10l3 2-3 2M12 15h5'],
    links: ['Привязки', 'M10 14l4-4 M9 7l3-3a5.6 5.6 0 1 1 8 8l-3 3 M15 17l-3 3a5.6 5.6 0 1 1-8-8l3-3'],
    people: ['Сотрудники', 'M15 20v-1a6 6 0 0 0-6-6H8a6 6 0 0 0-6 6v1 M12 6.5a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0 M16 4a3 3 0 0 1 0 6 M17 13q5 1 5 7'],
    installations: ['Установки', 'M3 3h18v7H3z M3 14h18v7H3z M6 6.5h2 M6 17.5h2'],
    audit: ['Журнал', 'M3 12a9 9 0 1 0 2-6L3 8M3 3v5h5 M12 7v5l4 2'],
  };
  const labels = {
    active:'Действует', linked:'Аккаунт привязан', link_inactive:'Привязка неактивна',
    installation_disabled:'Установка отключена', link_required:'Требуется привязка аккаунта',
    synchronized:'Сверено', certificate_revoked:'Сертификат отозван',
    ack_timeout:'Просрочено подтверждение доставки', outcome_unknown:'Итог пока неизвестен',
    awaiting_poll:'Ожидается запрос адаптера', never_connected:'Связи ещё не было',
    offline:'Нет связи', not_registered:'Адаптер не зарегистрирован', disabled:'Отключено',
    scope_unsupported:'Ограничения не поддерживаются', pending_review:'Ожидает согласования',
    awaiting_confirmation:'Ожидает подтверждения', applied:'Применено', draft:'Черновик',
    review:'На согласовании', applying:'Применяется', confirmed:'Подтверждено', denied:'Отказ',
    cancelled:'Отменено', unsupported:'Не поддерживается', unknown:'Итог неизвестен',
    expired:'Срок истёк', revoking:'Отзывается', revoked:'Отозвано', exhausted:'Лимит исчерпан',
    pending:'В работе', agent:'Агент', service:'Служба', builder:'Сборочная машина',
    installer:'Установщик', lead:'Руководитель', owner:'Владелец установки',
    allowed:'Разрешено', direct:'Напрямую', team:'Команда', blocked:'Заблокировано',ready:'Готово к отправке',
    issued:'Выдано', unavailable:'Недоступно', reserved:'Зарезервировано', completed:'Выполнено',
  };
  const errors = {
    denied:'Операция недоступна. Проверьте права и подтвердите вход в разделе «Профиль».',
    conflict:'Данные изменились. Обновите список и пересчитайте план перед подтверждением.',
    unauthenticated:'Сеанс завершён. Войдите снова.',
    invalid:'Проверьте значения полей и срок действия.',
    limited:'Слишком много запросов. Повторите позже.',
    unavailable:'Сервис временно недоступен. Проверьте результат перед повтором.',
  };
  const label = key => Object.hasOwn(labels, key) ? labels[key] : key;
  const time = stamp => stamp ? localTime(stamp) : 'Нет данных';
  const join = (...parts) => parts.filter(x => x !== undefined && x !== null && x !== '').join(' · ');
  const title = x => join(x.display_name || x.name, x.id);
  const scope = x => join(x.installation || x.installation_id, x.project_id, x.object_type, x.object_id, x.operation);
  const el = (tag, text, cls, id) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (id) node.id = id;
    if (cls) node.className = cls;
    return node;
  };
  function group(cls, ...nodes) {
    const box = el('div', undefined, cls);
    box.append(...nodes);
    return box;
  }
  function section(text, id) {
    const box = el('section', undefined, '', id);
    if (text) box.append(el('h2', text));
    return box;
  }
  function focus(node) {
    node.tabIndex = -1;
    node.focus({preventScroll:true});
    node.scrollIntoView({block:'nearest'});
  }
  function facts(items) {
    const list = el('dl', undefined, 'facts');
    for (const [name,value] of Object.entries(items)) {
      if (value !== undefined && value !== null) list.append(el('dt',name), el('dd',value));
    }
    return list;
  }
  function badge(key) {
    const tone = ['active','linked','synchronized','confirmed','applied','allowed'].includes(key) ? 'good'
      : ['ack_timeout','certificate_revoked','offline','denied','revoked','blocked','unsupported','expired'].includes(key) ? 'bad'
      : ['pending','applying','review','link_required','revoking','unknown','link_inactive','awaiting_poll'].includes(key) ? 'warn' : '';
    return el('span', label(key), 'badge ' + tone);
  }
  function record(type, id, heading, ...lines) {
    const item = el('li', undefined, 'record');
    if (type) item.dataset[type] = id;
    item.append(group('', el('strong',heading), ...lines.filter(Boolean).map(line => el('small',line))));
    return item;
  }
  function list(items, render, empty = 'Нет записей. Измените фильтры или обновите список.') {
    if (!items.length) return el('p', empty, 'empty');
    const ul = el('ul');
    ul.append(...items.map(render));
    return ul;
  }
  function input(name, type='text', value='', required=true) {
    const node = el('input');
    Object.assign(node,{name, type, value, required});
    return node;
  }
  function select(name, options=[]) {
    const node = el('select');
    Object.assign(node,{name, required:true});
    fill(node, options);
    return node;
  }
  function fill(node, options) {
    node.replaceChildren(...options.map(([value,text]) => new Option(text,value)));
    if (!options.length) node.add(new Option('Нет доступных вариантов',''));
  }
  function field(text, node) {
    const wrap = el('label',text);
    wrap.append(node);
    return wrap;
  }
  function button(text, fn, cls='secondary', id, op) {
    const node = el('button',text,cls,id);
    node.type = fn ? 'button' : 'submit';
    if (op) node.dataset.op = op;
    if (fn) node.addEventListener('click', () => perform(fn));
    return node;
  }
  function form(id, fn) {
    const node = el('form',undefined,'',id);
    node.autocomplete = 'off';
    node.method = 'post';
    node.addEventListener('submit', event => {
      event.preventDefault();
      const data = new FormData(node);
      perform(() => fn(Object.fromEntries(data),data));
    });
    return node;
  }
  function perform(fn) {
    return run(async () => {
      try { await fn(); }
      catch (error) {
        if (!(error instanceof ApiFailure)) throw error;
        if (error.state === 'unauthenticated') guest('login');
        message(join(errors[error.state] || errors.unavailable, error.id),true);
      }
    });
  }

  class ApiFailure extends Error {
    constructor(state,id) { super(); this.state = state; this.id = id; }
  }
  // An unacknowledged mutation keeps its exact key until the same action is
  // resolved or the session changes. No payloads are persisted in the browser.
  const retries = new Map();
  let me;
  const root = () => byId('portal');
  async function api(path, body) {
    const headers = {'X-PSina':'1','X-CSRF':sessionStorage.getItem(storageKey)};
    const options = {headers, credentials:'same-origin',mode:'same-origin',redirect:'error',
      cache:'no-store',signal:AbortSignal.timeout(20000)};
    const mutation = body && path !== 'requests/preview';
    const key = mutation && path + JSON.stringify(body);
    if (body) {
      options.method = 'POST';
      headers['Content-Type'] = 'application/json';
      if (mutation && !retries.has(key)) retries.set(key,crypto.randomUUID());
      options.body = JSON.stringify(mutation ? {...body,idempotency_key:retries.get(key)} : body);
    }
    const response = await fetch('/api/v1/' + path,options);
    const result = await response.json();
    if (result.schema_version !== 1) throw new ApiFailure('unavailable');
    const {state,request_id:id} = result;
    if (mutation && !['limited','unavailable'].includes(state)) retries.delete(key);
    if (!response.ok || !['ok','pending'].includes(state)) throw new ApiFailure(state,id);
    return result;
  }
  async function get(path) { return (await api(path)).data; }
  function query(path, params, offset=0) {
    return get(path + '?' + new URLSearchParams({...params,offset,limit:100}));
  }
  async function all(path, params={}) {
    const items = [];
    let offset = 0;
    do {
      const data = await query(path,params,offset);
      items.push(...data.items);
      offset = data.next_offset;
    } while (offset != null);
    return items;
  }
  function receipt({state,request_id:id},text) {
    message(join(state === 'pending' ? 'Принято в обработку. Обновите список для проверки результата.' : text,id));
  }

  let generation = 0;
  function reset() {
    generation++;
    me = null;
    retries.clear();
    root().hidden = byId('menu').hidden = true;
    byId('profile').hidden = false;
    for (const id of ['menu','portal','role','avatar']) byId(id).replaceChildren();
  }
  async function mount(state) {
    reset();
    byId('avatar').textContent = Array.from(state.login)[0].toLocaleUpperCase();
    const current = generation;
    try {
      const identity = await get('whoami');
      if (current !== generation) return;
      me = identity;
    }
    catch {
      if (current !== generation) return;
      message('Разделы кабинета недоступны. Обновите сеансы для повторной загрузки.',true);
      return;
    }
    byId('role').textContent = join(me.display_name !== me.login ? me.display_name : '',
      me.owner ? 'Владелец студии' : me.admin ? 'Администратор' : me.lead ? 'Руководитель' :
        me.product_owner ? 'Владелец установки' : 'Сотрудник', me.studio_id);
    const menu = byId('menu');
    for (const [key,[text,d]] of Object.entries(pages)) {
      const item = button(text,() => navigate(key),'');
      item.dataset.page = key;
      if (key === 'profile') item.setAttribute('aria-current','page');
      const ns = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(ns,'svg'), path = document.createElementNS(ns,'path');
      svg.setAttribute('aria-hidden','true');
      svg.setAttribute('viewBox','0 0 24 24');
      path.setAttribute('d',d);
      svg.append(path);
      item.prepend(svg);
      menu.append(item);
    }
    menu.hidden = false;
    await accountLink();
  }
  async function accountLink() {
    if (!me) return;
    const key = location.hash.slice(1);
    if (key === 'security') {
      await navigate('profile');
      byId('security').focus();
    } else if (key === 'profile' || key === 'requests') await navigate(key);
  }
  window.addEventListener('hashchange', accountLink);
  async function navigate(key) {
    for (const item of byId('menu').children) {
      if (item.dataset.page === key) {
        item.setAttribute('aria-current','page');
        item.scrollIntoView({block:'nearest',inline:'nearest'});
      } else item.removeAttribute('aria-current');
    }
    byId('profile').hidden = key !== 'profile';
    root().replaceChildren();
    root().hidden = key === 'profile';
    if (key === 'profile') return byId('identity').focus();
    const h1 = el('h1',pages[key][0]);
    const heading = group('page-heading',h1);
    const editor = el('div',undefined,'','editor');
    const card = el('div',undefined,'','detail');
    const results = el('div',undefined,'','results');
    const search = form('filters',() => refresh(true));
    search.className = 'row toolbar';
    const find = input('search','search','',false);
    find.maxLength = 128;
    search.append(field('Поиск',find),button('Найти',null,''),button('Обновить',() => {
      search.reset(); return refresh(true);
    },'secondary','reload'));
    root().append(heading,editor,card,search,results);
    focus(h1);
    const refresh = async (clear=false) => {
      card.replaceChildren();
      results.replaceChildren();
      if (clear) editor.replaceChildren();
      if (new TextEncoder().encode(find.value.trim()).length > 128) {
        return message('Сократите запрос до 128 байт (около 64 кириллических букв).',true);
      }
      const params = find.value.trim() ? {search:find.value.trim()} : {};
      await populate(results,key,params,item => renderers[key](item,refresh));
    };
    if (key === 'requests') heading.append(button('Создать заявку',requestEditor,'','new-request'));
    if (key === 'grants') heading.append(button('Выдать поручение',grantEditor,'','new-grant'));
    if (key === 'installations' && me.owner) heading.append(button('Зарегистрировать',register,'','new-installation'));
    if (key === 'projects' && (me.lead || me.owner)) heading.append(button('Управление проектами',projectEditor,'secondary','project-tools'));
    if (key === 'people' && me.owner) heading.append(button('Пригласить сотрудника',async () => {
      await navigate('profile'); byId('manage').elements.login.focus();
    },'','invite'));
    await refresh();
  }
  async function populate(container,path,params,render,empty) {
    const box = section();
    async function load(offset=0) {
      const {items,next_offset:next} = await query(path,params,offset);
      box.querySelector('button.more')?.remove();
      const rows = list(items,render,empty);
      box.append(rows);
      if (next != null) box.append(button('Показать ещё',() => load(next),'secondary more'));
      if (offset > 0) focus(rows);
    }
    await load();
    container.append(box);
  }
  function showCard(id,name,...content) {
    const card = section(name,id);
    card.className = 'card';
    card.append(...content);
    byId('detail').replaceChildren(card);
    focus(card);
    return card;
  }
  function edit(name,...content) {
    const panel = section(name);
    panel.append(...content);
    byId('detail').replaceChildren();
    byId('editor').replaceChildren(panel);
    focus(panel);
    return panel;
  }


  function ruleText(x) {
    return join(scope(x), x.local_role, x.days && 'до ' + x.days + ' дн.',
      x.supported === false ? 'Ограничение не поддерживается' : '');
  }
  function changes(x) {
    const rules = arr => arr?.map(ruleText).join('\n') || 'Нет';
    return facts({'Добавится':rules(x.added),'Снимется':rules(x.removed),'Сохранится':rules(x.unchanged)});
  }
  function requestFacts(x) {
    return facts({'ID заявки':x.id,'Пакет':x.batch_id,'Версия':x.version,
      'Сотрудник':join(x.display_name,x.principal_id),'Проект':join(x.project_name,x.project_id),
      'Установка':x.installation_id,'Профиль':join(x.profile_id,'версия ' + x.profile_version),
      'Команды':x.team_ids?.join(', ') || 'Прямая выдача','Автор':x.requested_by,
      'Руководитель':x.lead_id || 'Нет согласования','Владелец установки':x.owner_id || 'Нет согласования',
      'Создана':time(x.created_at),'Срок':time(x.expires_at),'Последняя сверка':time(x.checked_at)});
  }
  function actions(x,refresh) {
    const buttons = [];
    const commands = {lead:'Согласовать как руководитель',owner:'Согласовать как владелец',deny:'Отказать',revoke:'Отозвать'};
    for (const op of x.actions ?? []) {
      if (!Object.hasOwn(commands,op)) continue;
      const approve = ['lead','owner'].includes(op);
      buttons.push(button(commands[op],async () => {
        if (!confirm(commands[op] + '?\n' + join(x.project_id,x.principal_id,x.installation_id) +
          '\n' + join(x.profile_id,'версия ' + x.profile_version,time(x.expires_at)) + '\nЗаявка ' + x.id)) return;
        const data = {id:x.id,expected_version:x.version};
        if (approve) data.stage = op;
        const result = await api('requests/' + (approve ? 'approve' : op),data);
        await refresh();
        receipt(result,join('Решение принято',label(result.data.status),result.data.id));
      },approve ? '' : 'danger',undefined,op));
    }
    return buttons;
  }
  async function requestCard(id,refresh) {
    const x = await get('requests/' + encodeURIComponent(id));
    showCard('request-card','Заявка на доступ',group('row',badge(x.status),label(x.reason) || ''),
      requestFacts(x),changes(x),el('h3','Решения'),
      list(x.decisions ?? [],d => record(null,null,join(label(d.outcome),d.actor_id),
        join(time(d.occurred_at),'версия ' + d.version,d.decision_id)),'Пока нет решений.'),
      group('row',...actions(x,refresh)));
  }
  function requestRow(x,refresh) {
    const item = record('request',x.id,join(x.display_name || x.principal_id,x.project_name || x.project_id,x.installation_id),
      join(x.profile_id,'версия ' + x.profile_version,'до ' + time(x.expires_at)),label(x.reason),
      join('Пакет',x.batch_id), join('Заявка',x.id));
    item.append(badge(x.status),group('row',button('Карточка',() => requestCard(x.id,refresh),'secondary',undefined,'open'),
      ...actions(x,refresh)));
    return item;
  }
  async function requestEditor() {
    const [projects,people,profiles,teams] = await Promise.all(['projects','people','profiles','teams'].map(key => all(key)));
    const project = select('project',projects.map(x => [x.id,title(x)]));
    const subject = select('subject');
    const manual = input('new_subject','text','',false);
    manual.pattern = '[A-Za-z0-9][A-Za-z0-9_\\-]{0,95}';
    const manualField = field('ID нового сотрудника',manual);
    function chooseSubject() {
      manualField.hidden = manual.disabled = subject.value !== '@manual';
      manual.required = !manual.disabled;
      if (manual.disabled) manual.value = '';
    }
    subject.addEventListener('change',chooseSubject);
    const profile = select('profile'), version = select('version');
    const expires = input('expires','datetime-local');
    const teamBox = el('fieldset'), result = el('div',undefined,'','preview');
    const clear = () => result.replaceChildren();
    function versions() {
      const values = profiles.filter(x => x.project_id === project.value && x.profile_id === profile.value)
        .map(x => x.version).sort((a,b) => b-a);
      fill(version,values.map(v => [v,v]));
      for (const option of Array.from(version.options).slice(1)) {
        option.disabled = true;
        option.textContent += ' (архив)';
      }
      clear();
    }
    function options() {
      const lead = projects.find(x => x.id === project.value)?.lead;
      const choices = people.filter(x => x.status === 'active' && (lead || x.id === me.id)).map(x => [x.id,title(x)]);
      if (lead) choices.push(['@manual','Ввести ID нового сотрудника…']);
      fill(subject,choices);
      chooseSubject();
      const ids = new Set(profiles.filter(x => x.project_id === project.value).map(x => x.profile_id));
      fill(profile,Array.from(ids, id => [id,id]));
      versions();
      teamBox.replaceChildren(el('legend','Команды'),el('small','Оставьте пустым для прямой выдачи.'));
      for (const x of teams.filter(x => x.project_id === project.value)) {
        const check = el('label',undefined,'check');
        check.append(input('teams','checkbox',x.id,false),title(x));
        teamBox.append(check);
      }
    }
    project.addEventListener('change',options);
    profile.addEventListener('change',versions);
    options();
    const editor = form('request-form',async (values,data) => {
      clear();
      const plan = {project:values.project,profile:values.profile,subject:values.new_subject || values.subject,
        version:Number(values.version),teams:data.getAll('teams'),
        expires:new Date(values.expires).toISOString()};
      const snapshot = new URLSearchParams(data).toString();
      const {data:preview} = await api('requests/preview',plan);
      if (snapshot !== new URLSearchParams(new FormData(editor)).toString()) {
        return message('Форма изменилась. Пересчитайте план.',true);
      }
      result.append(el('h3','План по установкам'), list(preview.requests,x => {
        const row = record('preview',x.installation_id,x.installation_id);
        row.firstChild.append(changes(x));
        row.append(badge(x.reason || (x.supported ? 'ready' : 'unsupported')));
        return row;
      }));
      result.append(button('Отправить на согласование',async () => {
        if (snapshot !== new URLSearchParams(new FormData(editor)).toString()) {
          clear(); return message('Форма изменилась. Пересчитайте план.',true);
        }
        if (!confirm('Отправить заявки на согласование?\n' + join(plan.project,plan.subject,plan.profile,'версия ' + plan.version) +
          '\n' + (plan.teams.join(', ') || 'Прямая выдача') + '\nДо ' + time(plan.expires) +
          '\n' + preview.requests.map(x => x.installation_id).join(', '))) return;
        let response;
        try { response = await api('requests/apply',{...plan,plan_hash:preview.plan_hash}); }
        catch (error) {
          if (error.state === 'conflict') clear();
          throw error;
        }
        const {batch_id:id,requests} = response.data;
        const partial = requests.some(x => ['unsupported','denied','unknown','draft'].includes(x.status));
        const batch = section(partial ? 'Проверьте результаты по установкам' : 'Заявки отправлены','batch');
        if (partial) batch.append(el('p','Продолжите по доступным установкам. Для остальных проверьте привязки и поддержку ограничений, затем создайте новый план.','note'));
        batch.append(el('p',join('Пакет',id)),list(requests,x => {
          const row = record(null,null,x.installation_id,x.id,label(x.reason));
          row.append(badge(x.status));
          return row;
        }));
        byId('editor').replaceChildren(batch);
        byId('filters').reset();
        byId('results').replaceChildren();
        const reload = async () => {
          byId('detail').replaceChildren();
          byId('results').replaceChildren();
          await populate(byId('results'),'requests',{},x => requestRow(x,reload));
        };
        await reload();
        receipt(response,'Пакет создан.');
      },'','request-apply'));
      focus(result);
    });
    editor.addEventListener('input',clear);
    editor.append(group('fields',field('Проект',project),field('Сотрудник',subject),manualField,field('Профиль',profile),
      field('Версия профиля',version),field('Доступ до (местное время)',expires)),teamBox,
      group('row',button('Рассчитать план',null,'','request-preview'),
        button('Отмена',() => { byId('editor').replaceChildren(); byId('new-request').focus(); })));
    edit('Заявка на доступ',editor,result);
  }
  function rightRow(x) {
    const item = record('right',x.id,join(x.display_name || x.principal_id,x.project_name || x.project_id),
      scope(x),join('До ' + time(x.ends_at),x.team_name || label(x.basis)));
    const detail = el('details');
    detail.append(el('summary','Основание выдачи'),facts({'Роль в продукте':x.local_role,'Команда':x.team_id,
      'Основание':label(x.basis),'Назначение':x.membership_id,'Заявка':x.request_id,
      'Версия заявки':x.request_version,'Профиль':x.profile_id,'Версия профиля':x.profile_version,
      'Кто запросил':x.requested_by,'Руководитель':x.lead_id,'Владелец установки':x.owner_id,
      'Начало':time(x.starts_at),'Последняя сверка':time(x.checked_at)}));
    item.firstChild.append(detail);
    return item;
  }
  function personRow(x) {
    const item = record('person',x.id,x.display_name,x.id);
    item.append(badge(x.status),button('Карточка',async () => {
      const card = showCard('person-card',x.display_name,facts({'ID':x.id,'Статус':label(x.status),'Версия':x.version}),el('h3','Действующие права'));
      await populate(card,'rights',{subject:x.id},rightRow,'Нет видимых действующих прав.');
    },'secondary',undefined,'open'));
    return item;
  }


  function revokeGrant(x,refresh) {
    if (x.revoked || x.status === 'revoked') return [];
    return [button('Отозвать',async () => {
      if (!confirm('Отозвать только эту выдачу?\n' + scope(x) + '\n' + join(x.executor_id,x.id,'версия ' + x.generation))) return;
      const response = await api('grants/revoke',{id:x.id,expected_version:x.generation});
      await refresh();
      receipt(response,join('Поручение отозвано',x.id));
    },'danger',undefined,'revoke')];
  }
  async function grantCard(id,refresh) {
    const x = await get('grants/' + encodeURIComponent(id));
    showCard('grant-card','Поручение',badge(x.status),
      facts({'Выдача':x.id,'Задание':x.job_id,'Исполнитель':join(label(x.kind),x.executor_id),
        'Ответственный':x.owner_id,'Версия ключа':x.key_version,'Версия выдачи':x.generation,
        'Проект':x.project_id,'Установка':x.installation_id,'Тип объекта':x.object_type,
        'Объект':x.object_id,'Операция':x.operation,'Параметры':x.params ? JSON.stringify(x.params) : 'Недоступны',
        'Срок':time(x.expires_at),'Использовано':x.uses + ' из ' + x.max_uses}),
      group('row',...revokeGrant(x,refresh)),el('h3','Результаты операций'),
      list(x.decisions ?? [],d => record('decision',d.decision_id,join(label(d.outcome),d.late && 'С опозданием' || ''),
        join('Начало',time(d.started_at),'Отчёт',time(d.reported_at)),join(d.decision_id,d.request_id,d.receipt_id)),'Операций ещё не было.'),
      el('h3','Журнал поручения'),
      list(x.history ?? [],h => record(null,null,join(label(h.outcome),time(h.happened_at)),
        join(h.actor_id,'версия ' + h.generation),join(h.event_id,h.decision_id,h.request_id)),'Событий пока нет.'));
  }
  function grantRow(x,refresh) {
    const item = record('grant',x.id,join(label(x.kind),x.executor_id),scope(x),
      join('До ' + time(x.expires_at),'использовано ' + x.uses + ' из ' + x.max_uses),x.id);
    item.append(badge(x.status),group('row',button('Карточка',() => grantCard(x.id,refresh),'secondary',undefined,'open'),
      ...revokeGrant(x,refresh)));
    return item;
  }
  function number(name,min,max,value,required=true) {
    return Object.assign(input(name,'number',value,required),{min,max,step:1});
  }
  // The target list is read as fieldsets, not flattened into a dictionary.
  function repeatable(title,max,fields) {
    const wrapper = el('div');
    const add = button('Добавить ещё',append);
    function append() {
      const row = el('fieldset');
      const remove = button('Удалить',() => {
        if (wrapper.children.length > 1) row.remove();
        add.disabled = false;
      },'link');
      row.append(el('legend',title),group('fields',...fields()),remove);
      wrapper.append(row);
      add.disabled = wrapper.children.length === max;
      if (wrapper.children.length > 1) focus(row);
    }
    append();
    return {wrapper,add,values:() => Array.from(wrapper.children,row =>
      Object.fromEntries([...row.elements].filter(e => e.name).map(e => [e.name,e.value])))};
  }
  async function grantEditor() {
    const executors = (await all('executors')).filter(x => x.active && !x.review_required &&
      (x.kind === 'agent' ? x.owner_id === me.id : me.owner && ['service','builder'].includes(x.kind)));
    if (!executors.length) {
      edit('Поручение',el('p','Нет доступных исполнителей с подтверждённым ключом. Проверьте владельца и срок пересмотра исполнителя.','empty'));
      return;
    }
    const executor = select('executor_id',executors.map(x => [x.id,join(label(x.kind),x.id,'версия ' + x.version)]));
    const targets = repeatable('Разрешённое действие',16,() => [
      field('ID установки',input('installation')),field('ID проекта',input('project_id')),
      field('Тип объекта',input('object_type')),field('ID объекта',input('object_id')),
      field('Операция',input('operation')),field('Ревизия (необязательно)',number('revision',0,Number.MAX_SAFE_INTEGER,'',false)),
      field('Срок в секундах',number('seconds',1,2592000,900)),field('Число применений',number('max_uses',1,999999999,1))]);
    const editor = form('grant-form',async () => {
      const machine = executors.find(x => x.id === executor.value);
      const operations = targets.values().map(({revision,seconds,max_uses,...target}) => ({...target,
        params:revision === '' ? {} : {revision:Number(revision)},seconds:Number(seconds),max_uses:Number(max_uses)}));
      if (machine.kind === 'agent' && operations.some(x => x.seconds > 28800)) {
        return message('Агенту можно поручить действие максимум на 8 часов (28 800 секунд).',true);
      }
      const summary = operations.map(t => join(scope(t),JSON.stringify(t.params),t.seconds + ' с','лимит ' + t.max_uses));
      if (!confirm('Выдать поручение?\n' + join(label(machine.kind),machine.id,'версия ключа ' + machine.version,
        'ответственный ' + machine.owner_id) + '\n\n' + summary.join('\n\n'))) return;
      const response = await api('grants/issue',{executor_id:machine.id,version:machine.version,targets:operations,confirm:true});
      await navigate('grants');
      const {grants,job_id:id} = response.data;
      showCard('issued','Поручение выдано',el('p',id),list(grants,x => record(null,null,scope(x),x.id)));
      receipt(response,'Выдача зарегистрирована.');
    });
    editor.append(field('Исполнитель',executor),el('small','Укажите точные объекты и операции. Агент получает доступ максимум на 8 часов в пределах ваших действующих прав.'),
      targets.wrapper,group('row',targets.add,button('Проверить и выдать',null,'','grant-issue')));
    edit('Выдача поручения',editor);
  }

  async function projectEditor() {
    const projects = (await all('projects')).filter(x => x.lead);
    const choices = projects.map(x => [x.id,title(x)]);
    const panel = edit('Управление проектами');
    for (const [type,text] of [['projects','Создать проект'],['teams','Создать команду']]) {
      if (type === 'projects' ? !me.owner : !projects.length) continue;
      const editor = form(type + '-form',async values => {
        if (!confirm(text + '?\n' + join(values.project,values.name,values.id))) return;
        const response = await api(type + '/create',values);
        await navigate('projects');
        receipt(response,'Изменения сохранены.');
      });
      const fields = group('fields',field('ID',input('id')),field('Название',input('name')));
      if (type === 'teams') fields.prepend(field('Проект',select('project',choices)));
      editor.append(fields,button(text,null,'secondary'));
      panel.append(editor);
    }
    if (!projects.length) return;
    const versions = await all('profiles');
    const rules = repeatable('Правило профиля',64,() => [
      field('Продукт',products()),field('ID установки',input('installation_id')),
      field('Тип объекта',input('object_type')),field('ID объекта',input('object_id')),
      field('Операция',input('operation')),field('Срок в днях',number('days',1,3650,30))]);
    const editor = form('profile-form',async ({project,profile}) => {
      const revision = Math.max(0,...versions.filter(x => x.project_id === project && x.profile_id === profile).map(x => x.version));
      const items = rules.values().map(x => ({...x,days:Number(x.days)}));
      if (!confirm('Опубликовать полный состав профиля?\n' + join(project,profile,'версия ' + (revision+1)) +
        '\n' + items.map(x => join(x.product,ruleText(x))).join('\n'))) return;
      const response = await api('profiles/publish',{project,profile,expected_version:revision,rules:items});
      await navigate('projects');
      receipt(response,'Профиль опубликован.');
    });
    editor.append(el('h3','Публикация версии профиля'),group('fields',field('Проект',select('project',choices)),
      field('ID профиля',input('profile'))),rules.wrapper,group('row',rules.add,button('Опубликовать',null,'')));
    panel.append(editor);
  }
  function projectRow(x) {
    const item = record('project',x.id,x.name,join(x.id,x.lead ? 'Руководитель проекта' : 'Участник'));
    item.append(button('Команды и профили',async () => {
      const card = showCard('project-card',x.name,el('h3','Команды'));
      await populate(card,'teams',{project:x.id},team => record('team',team.id,team.name,team.id),'Нет видимых команд.');
      card.append(el('h3','Профили доступа'));
      await populate(card,'profiles',{project:x.id},profile => record(null,null,join(profile.profile_id,'версия ' + profile.version),
        ...profile.rules.map(ruleText)),'Профили ещё не опубликованы.');
    },'secondary',undefined,'open'));
    return item;
  }


  function products() {
    return select('product',['Lode','Smelter','POTasKUHA','Shnir'].map(s => [s.toLowerCase(),s]));
  }
  async function register() {
    const people = await all('people');
    const fp = input('fingerprint');
    fp.pattern = '[a-f0-9]{64}';
    fp.title = '64 строчные шестнадцатеричные цифры без разделителей';
    const editor = form('adapter-form',async values => {
      if (!confirm('Зарегистрировать установку?\n' + join(values.product,values.installation,values.adapter_version) +
        '\nОтветственный ' + values.owner + '\nSHA-256 ' + values.fingerprint)) return;
      await post('adapter',{action:'register',...values,contract_version:1,capability_version:1});
      await navigate('installations');
      message('Установка зарегистрирована.');
    });
    editor.append(group('fields',field('Продукт',products()),field('ID установки',input('installation')),
      field('Версия адаптера',input('adapter_version','text','1.0')),
      field('Ответственный',select('owner',people.filter(x => x.status === 'active').map(x => [x.id,title(x)])))),
      field('Отпечаток SHA-256 сертификата клиента (DER)',fp),button('Зарегистрировать',null,''));
    edit('Регистрация установки',el('small','Контракт и возможности версии 1. Не вводите закрытый ключ.'),editor);
  }
  function installationRow(x,refresh) {
    const row = record('installation',x.id,join(x.product,x.id),join(x.adapter_version && 'Адаптер ' + x.adapter_version,x.mode,label(x.status)));
    if ('last_contact' in x) row.firstChild.append(facts({'Последняя связь':time(x.last_contact),
      'Последняя сверка':time(x.last_sync),'Доставка':x.overdue ? 'Просрочена' : x.waiting ? 'Ожидает подтверждения' : 'Нет ожидающих'}));
    row.append(badge(x.reason || x.status));
    if (me.owner && x.status === 'active' && x.reason !== 'not_registered') {
      row.append(button('Отозвать сертификат',async () => {
        if (!confirm('Отозвать сертификат и отключить установку ' + x.id + '?')) return;
        await post('adapter',{action:'revoke-cert',installation:x.id});
        await refresh();
        message('Сертификат отозван.');
      },'danger',undefined,'revoke-cert'));
    }
    return row;
  }
  function linkRow(x,refresh) {
    const installation = x.installation_id;
    const row = record('link',installation,x.product,installation);
    row.append(badge(x.reason));
    if (x.home) {
      const url = new URL(x.home);
      if (url.protocol === 'https:' && url.origin + '/' === x.home) {
        const link = el('a','Открыть ' + installation);
        link.href = url.href;
        link.rel = 'noopener noreferrer';
        row.append(link);
      }
    }
    if (x.reason === 'link_required') row.append(button('Привязать',async () => {
      if (!confirm('Начать привязку к ' + installation + '? Предыдущая незавершённая попытка будет отменена.')) return;
      const {id,challenge,expires_at} = await post('adapter',{action:'begin-link',installation});
      const report = async () => {
        const {status,local_id} = await post('adapter',{action:'report',installation,id});
        if (status === 'active') {
          await refresh();
          return message('Аккаунт привязан.');
        }
        if (status !== 'proven') return message(status === 'consented' ?
          'Ожидается подтверждение от установки.' : 'Сначала подтвердите вход в продукте.');
        const confirmLink = button('Подтвердить привязку',async () => {
          if (!confirm('Привязать аккаунт ' + me.login + ' к ' + local_id + ' на ' + installation + '?')) return;
          await post('adapter',{action:'consent',installation,id,local_id,accept:true});
          showCard('link-card','Согласие получено',el('p','Ожидается подтверждение от установки.'),check);
        },'');
        showCard('link-card','Сверьте аккаунты',facts({'Аккаунт PSina':me.login,'Установка':installation,
          'ID в продукте':local_id}),confirmLink);
      };
      const check = button('Проверить привязку',report);
      showCard('link-card','Подтвердите вход в продукте',el('p','Передайте ID попытки и код только выбранной установке по защищённому каналу.'),
        facts({'Установка':installation,'ID попытки':id,'Код действует до':time(expires_at)}),el('code',challenge),check);
    },'secondary',undefined,'link'));
    return row;
  }
  const renderers = {
    requests:requestRow, rights:rightRow, projects:projectRow, people:personRow,
    grants:grantRow, installations:installationRow, links:linkRow,
    audit:x => record('event',x.id,join(x.action,label(x.outcome)),join(time(x.occurred_at),x.actor_id,x.project_id),
      join(x.id,x.request_id,x.grant_id)),
  };
  return {mount,reset};
})();
