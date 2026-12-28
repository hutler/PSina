'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const api = '/api/v1/workspace';
  const registry = '/api/v1/extensions/installations';
  const iconPaths = {
    overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    services: 'm2 7 10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5',
    profile: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2',
    security: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5z M9 12l2 2 5-5',
    requests: 'M5 3h10l4 4v14H5z M14 3v5h5 M9 12h6 M9 16h4',
    settings: 'M3 6h4m4 0h10 M3 18h10m4 0h4 M7 4h4v4H7z M13 16h4v4h-4z',
    logout: 'M10 3H4v18h6 M9 12h12 M16 7l5 5-5 5',
    plus: 'M12 4v16 M4 12h16', close: 'M5 5l14 14 M19 5 5 19',
    down: 'M12 4v16 M6 14l6 6 6-6', up: 'M12 20V4 M6 10l6-6 6 6',
    arrow: 'M4 12h16 M14 6l6 6-6 6', external: 'M14 4h6v6 M20 4 10 14 M10 5H4v15h15v-6',
    refresh: 'M20 5v6h-6 M4 19v-6h6 M5 9a8 8 0 0 1 15 2 M4 13a8 8 0 0 0 15 2',
    book: 'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14',
    tasks: 'M9 5H5v16h14V5h-4 M9 3h6v4H9z M8 13l3 3 5-5',
    chat: 'M3 4h18v13H9l-6 4z M7 9h10 M7 13h6',
    box: 'M12 2 3 7v10l9 5 9-5V7z M3 7l9 5 9-5 M12 12v10 M8 5l8 5',
    pulse: 'M2 12h5l3-9 5 18 2-9h5', files: 'M3 5h7l2 3h9v12H3z M3 11h18',
    branch: 'M6 4v12 M9 19a3 3 0 1 1-6 0 3 3 0 0 1 6 0 M21 5a3 3 0 1 1-6 0 3 3 0 0 1 6 0 M18 8q0 5-6 5-6 0-6 3',
  };
  const labels = { prepared:'Подготовлен', draft:'Черновик', verified:'Проверен', active:'Подключён',
    paused:'Приостановлен', disabled:'Отключён', leads:'Только руководители', team:'Вся команда' };
  const kinds = { 'studio.wiki':'book', 'studio.chat':'chat', 'studio.files':'files',
    potaskuha:'tasks', lode:'branch', shnir:'pulse', smelter:'box' };
  const el = (tag, text, cls, id) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (id) node.id = id;
    if (cls) node.className = cls;
    return node;
  };
  const box = (cls, ...children) => {
    const node = el('div', null, cls);
    node.append(...children);
    return node;
  };
  const icon = name => {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const path = document.createElementNS(svg.namespaceURI, 'path');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('viewBox', '0 0 24 24');
    path.setAttribute('d', iconPaths[name]);
    svg.append(path);
    return svg;
  };
  const glyph = product => {
    const type = Object.hasOwn(kinds, product) ? kinds[product] : 'services';
    return box('glyph ' + type, icon(type));
  };
  function button(title, run, id, type = '', image) {
    const node = el('button', title, type, id);
    node.type = 'button';
    if (image) node.prepend(icon(image));
    node.onclick = () => run(node);
    return node;
  }
  function link(text, href, cls, id) {
    const node = el('a', text, cls, id);
    node.href = href;
    return node;
  }
  const options = entries => entries.map(([value, name]) => new Option(name, value));
  const field = (title, input) => {
    const node = el('label', title);
    node.append(input);
    return node;
  };
  const focus = node => {
    if (!node) return;
    if (!node.matches('button,select,input,a')) node.tabIndex = -1;
    node.focus({ preventScroll: true });
    node.scrollIntoView({ block: 'nearest' });
  };
  const kindLabel = key => Object.hasOwn(labels, key) ? labels[key] : key;
  const dialog = $('dialog');
  const view = $('view');
  const project = $('project');
  const message = (line = '', failed = false) => {
    const note = $(dialog.open ? 'dialog-notice' : 'notice');
    note.textContent = line;
    note.classList.toggle('error', failed);
    return note;
  };
  for (const id of ['overview','services','requests','profile','security','logout','close']) $(id).prepend(icon(id));
  $('menu-toggle').onclick = () => {
    const expanded = $('menu-toggle').getAttribute('aria-expanded') === 'true';
    $('menu-toggle').setAttribute('aria-expanded', String(!expanded));
    if (!expanded) focus($('requests'));
  };
  let context, csrf, account, page = 'overview', epoch = 0, pending, opener;
  let polling = false;
  let stopActivity;
  const valid = id => /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(id);
  const channels = new BroadcastChannel('psina-workspace');
  const linkIds = ['requests','profile','security'];
  const ready = () => context && context.projects.find(p => p.id === context.project);
  const showEmpty = (title, text, image = 'overview') => {
    const block = el('section', null, 'empty', 'empty');
    block.append(box('glyph', icon(image)), el('h1', title), el('p', text));
    view.replaceChildren(block);
    return block;
  };

  function dismiss(restore = true) {
    if (dialog.open) dialog.close();
    $('dialog-body').replaceChildren();
    $('dialog-title').textContent = $('dialog-notice').textContent = '';
    if (restore) focus(opener?.isConnected ? opener : $('main'));
    opener = null;
  }
  function modal(origin, title) {
    opener = origin;
    $('dialog-title').textContent = title;
    $('dialog-body').className = 'stack';
    dialog.showModal();
  }
  $('close').onclick = () => dismiss();
  dialog.oncancel = event => {
    event.preventDefault();
    if (!pending) dismiss();
  };
  function invalidate() {
    epoch++;
    pending?.abort();
    pending = null;
    $('dialog-body').inert = false;
    $('close').disabled = false;
    view.removeAttribute('aria-busy');
  }
  function clear(keepSession = false) {
    stopActivity?.();
    invalidate();
    dismiss(false);
    context = null;
    if (!keepSession) csrf = null;
    view.replaceChildren();
    message();
    for (const id of ['project','identity','avatar','role','studio']) $(id).replaceChildren();
    for (const id of linkIds) $(id).removeAttribute('href');
    for (const id of ['bar','nav','services','menu-toggle']) $(id).hidden = true;
    $('menu-toggle').setAttribute('aria-expanded', 'false');
  }
  function signIn(text = 'Откройте свои проекты и сервисы студии.') {
    clear();
    page = 'overview';
    const panel = showEmpty('Рабочее пространство', text, 'security');
    const login = link('Войти через PSina', '/login', 'button primary', 'login');
    login.append(icon('arrow'));
    const row = box('row', login);
    if (account) row.append(link('Открыть кабинет', account));
    panel.append(row);
  }
  function failure(error, retry = () => load()) {
    if (error.status === 401) return signIn(csrf ? 'Сеанс завершён. Войдите в PSina, чтобы продолжить.' : undefined);
    clear();
    const text = error.reason === 'mfa_required' ? 'Подтвердите вход в кабинете и заново войдите в рабочее пространство.' :
      error.status === 403 ? 'Доступ изменился. Обновите рабочий стол, чтобы проверить свои права.' :
        'Не удалось получить данные. Проверьте соединение и повторите попытку.';
    const block = showEmpty('Рабочий стол недоступен', text, 'pulse');
    const actions = box('row', button('Повторить', retry, 'retry', 'primary', 'refresh'));
    if (account) actions.append(link('Открыть кабинет', account));
    block.append(actions);
    focus(block.querySelector('h1'));
  }

  // A single request owns the visible context. Late replies cannot restore the old DOM.
  async function request(url, method = 'GET', body, signal) {
    const response = await fetch(url, { method, signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(18000)]) :
      AbortSignal.timeout(18000), mode:'same-origin', credentials:'same-origin', cache:'no-store', redirect:'error',
      headers: { 'X-PSina':'1', ...(csrf && { 'X-CSRF':csrf }), ...(body && { 'Content-Type':'application/json' }) },
      body: body && JSON.stringify(body) });
    const data = await response.json();
    if (typeof data.account === 'string') {
      const accountUrl = new URL(data.account);
      if (accountUrl.protocol === 'https:' && accountUrl.origin + '/account' === data.account) account = data.account;
    }
    if (!response.ok || !['ok','pending'].includes(data.state)) {
      throw Object.assign(new Error(), { status:response.status, reason:data.reason });
    }
    return data;
  }
  async function run(task, success, onError, control) {
    invalidate();
    const index = epoch;
    const controller = pending = new AbortController();
    if (control) control.disabled = true;
    $('close').disabled = dialog.open;
    $('dialog-body').inert = dialog.open;
    view.setAttribute('aria-busy', 'true');
    try {
      const result = await task(controller.signal);
      if (index === epoch) {
        $('dialog-body').inert = false;
        success(result);
      }
    } catch (error) {
      if (index !== epoch) return;
      $('dialog-body').inert = false;
      if ([401,403].includes(error.status) || !onError) failure(error);
      else onError(error);
    } finally {
      if (control) control.disabled = false;
      if (index === epoch) {
        pending = null;
        $('close').disabled = false;
        view.removeAttribute('aria-busy');
      }
    }
  }
  function accept(result) {
    if (result.csrf) csrf = result.csrf;
    const data = result.data;
    if (!csrf || !account || !data?.person || !Array.isArray(data.projects) || !Array.isArray(data.cards)) throw Error();
    context = data;
    $('bar').hidden = $('nav').hidden = $('menu-toggle').hidden = false;
    $('identity').textContent = data.person.name;
    $('avatar').textContent = data.person.name.split(/\s+/).slice(0, 2).map(p => p[0]).join('').toUpperCase();
    $('role').textContent = data.admin ? 'Администратор интеграций' : 'Участник студии';
    $('studio').textContent = 'Рабочий стол';
    $('services').hidden = !data.admin;
    if (!data.admin) page = 'overview';
    for (const id of linkIds) $(id).href = account + '#' + id;
    $('project-label').hidden = !data.projects.length;
    project.replaceChildren(...options(data.projects.map(p => [p.id, p.name])));
    if (!ready()) project.prepend(new Option('Выберите проект', ''));
    project.value = ready()?.id ?? '';
  }
  function load(selected) {
    stopActivity?.();
    dismiss(false);
    message('Загружаем рабочий стол…');
    view.replaceChildren();
    context = null;
    run(async signal => {
      try {
        return selected ? await request(api + '/select', 'POST', { project:selected }, signal) :
          await request(api, 'GET', undefined, signal);
      } catch (error) {
        if (error.status !== 403 || signal.aborted) throw error;
        return request(api, 'GET', undefined, signal);
      }
    }, result => {
      accept(result);
      navigate(page);
    });
  }
  project.onchange = () => load(project.value);
  $('logout').onclick = () => {
    clear(true);
    message('Завершаем сеанс…');
    run(signal => request('/logout', 'POST', {}, signal), () => {
      channels.postMessage('logout');
      signIn('Вы вышли из рабочего пространства. Сеанс PSina можно завершить в кабинете.');
    });
  };
  function navigate(next) {
    if (!context) return;
    stopActivity?.();
    invalidate();
    message();
    page = next;
    for (const id of ['overview','services']) {
      if (page === id) $(id).setAttribute('aria-current', 'page');
      else $(id).removeAttribute('aria-current');
    }
    if (!ready()) {
      if (context.projects.length) {
        const panel = showEmpty('Выберите проект', 'Для каждого проекта доступен свой набор сервисов.');
        const choices = box('row');
        for (const p of context.projects) choices.append(button(p.name, () => { project.value = p.id; load(p.id); }));
        panel.append(choices);
      } else {
        const panel = showEmpty('У вас пока нет проектов', 'Когда руководитель добавит вас в команду, здесь появятся сервисы проекта.');
        panel.append(link('Открыть профиль', account + '#profile', 'button'));
      }
    } else if (page === 'services' && context.admin) management();
    else overview();
  }
  $('overview').onclick = () => navigate('overview');
  $('services').onclick = () => navigate('services');

  const brandName = product => ({
    'studio.wiki':'База знаний', 'studio.files':'Файлы', 'studio.chat':'Чат',
  })[product] || product;
  function heading(title, description, action) {
    const row = box('heading', box('', el('h1', title), el('p', description)));
    if (action) row.append(action);
    return row;
  }
  function ordered() {
    const cards = new Map(context.cards.map(card => [card.id, card]));
    return context.preferences.order.map(id => cards.get(id)).filter(c => c &&
      valid(c.id) && ['status','list','action'].includes(c.template));
  }
  function openCard(card, trigger) {
    const body = { project:context.project, installation:card.id };
    run(signal => request(api + '/open', 'POST', body, signal), ({ data }) => {
      if (typeof data.url !== 'string' || !/^\/go\/[A-Za-z0-9_-]{43}$/.test(data.url)) throw Error();
      clear(true);
      location.assign(data.url);
    }, () => {
      message('Не удалось проверить адрес сервиса. Обновите рабочий стол и попробуйте снова.', true);
      focus(trigger);
    }, trigger);
  }
  function tile(card) {
    const node = el('article', null, 'card');
    const files = card.product === 'studio.files';
    node.dataset.installation = card.id;
    node.dataset.template = card.template;
    const label = card.name.endsWith(' · ' + card.id) ? card.name.slice(0, -card.id.length - 3) : card.name;
    node.append(box('row', glyph(card.product), box('', el('h3', label), el('small', card.id))),
      el('p', files ? 'Загрузка файлов и временный доступ для коллег по проекту.' : card.description));
    // The files origin alone may determine the inbox, counts and names.
    if (!files && card.template === 'list') {
      const list = el('ul');
      list.append(el('li', 'Нет записей для показа'));
      node.append(list);
    }
    const footer = el('footer');
    const active = card.state === 'active';
    footer.append(el('span', active ? 'Доступен' : 'Нет связи', 'badge' + (active ? '' : ' pending')));
    if (active && card.can_open === true) {
      const open = button(files ? 'К файлам' : 'Открыть', trigger => openCard(card, trigger), null, 'tertiary');
      open.dataset.action = 'open';
      open.setAttribute('aria-label', 'Открыть ' + label + ' · ' + card.id);
      open.append(icon(card.template === 'action' ? 'external' : 'arrow'));
      footer.append(open);
    } else if (!active) {
      const retry = button('Повторить', () => load(), null, 'tertiary', 'refresh');
      retry.dataset.action = 'retry';
      footer.append(retry);
    } else footer.append(el('small', 'Вход через приложение'));
    node.append(footer);
    return node;
  }
  function overview() {
    stopActivity?.();
    const cards = ordered();
    const visible = cards.filter(c => !context.preferences.hidden.includes(c.id));
    const action = button('Настроить', customize, 'customize', '', 'settings');
    const title = heading('Обзор', 'Проект ' + ready().name,
      button('Обновить', () => load(), 'refresh', 'tertiary', 'refresh'));
    view.replaceChildren(title);
    if (!cards.length) {
      const empty = box('empty', box('glyph', icon('services')), el('h2', 'Здесь пока нет сервисов'),
        el('p', 'После предоставления доступа здесь появятся сервисы проекта.'));
      empty.id = 'empty';
      if (context.admin) empty.append(button('Управление сервисами', () => navigate('services')));
      view.append(empty);
      return;
    }
    const grid = box('');
    grid.id = 'cards';
    grid.append(...visible.map(tile));
    view.append(box('caption', el('h2', 'Мои сервисы'), action), grid);
    if (!visible.length) {
      const empty = box('empty', el('h2', 'Все карточки скрыты'),
        el('p', 'Чтобы вернуть их на обзор, выберите «Настроить». Доступ к сервисам сохранён.'));
      empty.id = 'empty';
      view.append(empty);
    }
    if (context.activity === true) activity();
  }

  // Separate lifetime from the catalog. Invalidation removes every protected
  // row before another project, page or browser session can replace it.
  function activity() {
    const endpoint = api + '/activity';
    const owner = context;
    const project = owner.project;
    const sources = new Map([
      ['files',['Файлы','studio.files','С вами поделились файлом']],
      ['potask',['POTaskUHA','potaskuha','Вам назначена задача']],
      ['lode',['Lode','lode','Появилась ревизия']],
      ['smelter',['Smelter','smelter','Сборка доступна для QA']],
      ['shnir',['Shnir','shnir','Обновлена сводка']],
      ['wiki',['База знаний','studio.wiki','Обновлена статья']],
    ]);
    const date = new Intl.DateTimeFormat('ru-RU',{day:'numeric', month:'short',hour:'2-digit',minute:'2-digit'});
    const root = el('section',null,'','activity');
    root.setAttribute('aria-labelledby','activity-title');
    const title = el('h2','Моя лента','','activity-title');
    const total = el('span',null,'','activity-count');
    total.setAttribute('aria-live','polite');
    total.setAttribute('aria-atomic','true');
    const filter = el('select',null,'','activity-source');
    const widgets = el('div',null,'','activity-widgets');
    const restore = button('Вернуть виджеты', () => {
      hidden.clear();
      updateWidgets();
      focus(filter);
    },'activity-restore','tertiary','refresh');
    const note = el('p',null,'','activity-note');
    note.setAttribute('role','status');
    const list = el('ol',null,'','activity-list');
    const start = button('В начало',() => read(source,null,true),'activity-first','tertiary','up');
    const next = button('Далее',() => read(source,after,true),'activity-next');
    next.append(icon('arrow'));
    filter.onchange = () => read(filter.value,null,true);
    root.append(box('caption',box('row',title,total),box('row',restore,field('Источник',filter))),
      widgets,note,list,box('actions',start,next));
    view.append(root);

    const hidden = new Set();
    let source = '', cursor, after, data, controller, deadline, timer;
    function owns(c) {
      return controller === c && context === owner && root.isConnected && !document.hidden;
    }
    function reset(text) {
      clearTimeout(deadline);
      data = after = null;
      list.replaceChildren();
      widgets.replaceChildren();
      filter.replaceChildren(new Option('Все источники',''));
      filter.disabled = true;
      start.hidden = next.hidden = restore.hidden = true;
      total.textContent = '';
      note.textContent = text;
    }
    stopActivity = () => {
      stopActivity = null;
      controller?.abort();
      controller = null;
      clearInterval(timer);
      reset('');
      root.remove();
    };
    function updateWidgets() {
      widgets.replaceChildren();
      restore.hidden = true;
      if (!data) return;
      for (const [key,[name,product]] of sources) {
        const count = data.counts[key];
        if (!count) continue;
        if (hidden.has(key)) {
          restore.hidden = false;
          continue;
        }
        const select = button(null,() => read(key === source ? '' : key,null,true));
        select.append(glyph(product),el('span',name),el('strong',count));
        select.setAttribute('aria-pressed',String(key === source));
        const hide = button(null,() => {
          hidden.add(key);
          updateWidgets();
          focus(restore);
        },null,'square tertiary','close');
        hide.setAttribute('aria-label','Скрыть виджет «' + name + '»');
        const row = box('widget',select,hide);
        row.dataset.source = key;
        widgets.append(row);
      }
    }
    function render(result, move) {
      const entries = [...sources].filter(([key]) => result.counts[key]);
      const old = document.activeElement;
      const refocus = root.contains(old);
      const changed = !data || JSON.stringify(data.counts) !== JSON.stringify(result.counts);
      const rowsChanged = !data || JSON.stringify(data.items) !== JSON.stringify(result.items);
      data = result;
      after = data.next;
      if (changed) {
        filter.replaceChildren(new Option('Все источники',''), ...options(entries.map(([key,[name]])=>[key,name])));
        filter.value = source;
        filter.disabled = !entries.length;
        updateWidgets();
      }
      if (rowsChanged) {
        list.replaceChildren();
        for (const item of data.items) {
          const [name,product,subject] = sources.get(item.source);
          const time = el('time',date.format(new Date(item.occurred_at)));
          time.dateTime = item.occurred_at;
          const row = el('li');
          row.dataset.source = item.source;
          const open = button(null,() => openEvent(item.id));
          open.append(glyph(product),box('event-text',el('strong',subject),el('small',name)),time,icon('arrow'));
          row.append(open);
          list.append(row);
        }
      }
      if (total.textContent !== String(result.total)) total.textContent = String(result.total);
      const state = result.items.length ? '' : 'Пока нет доступных событий.';
      if (note.textContent !== state) note.textContent = state;
      start.hidden = !cursor;
      next.hidden = !after;
      if (!dialog.open && (move || (refocus && (!old.isConnected || old.hidden)))) focus(title);
    }
    function validate(value) {
      if (!value || !Number.isSafeInteger(value.total) || value.total < 0 ||
          !Array.isArray(value.items) || value.items.length > 50 || value.items.length > value.total ||
          !(value.next === null || (typeof value.next === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.next))) ||
          !value.counts || Object.entries(value.counts).some(([key,n]) =>
            !sources.has(key) || !Number.isSafeInteger(n) || n < 0) ||
          new Set(value.items.map(x => x.id)).size !== value.items.length ||
          value.items.some(x => !sources.has(x.source) || (source && source !== x.source) ||
            !value.counts[x.source] || typeof x.id !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(x.id) ||
            typeof x.occurred_at !== 'string' || !Number.isFinite(Date.parse(x.occurred_at)))) throw Error();
    }
    async function read(key = source, position = cursor, move = false, hint = '') {
      if (!root.isConnected || document.hidden || context !== owner) return;
      controller?.abort();
      const c = controller = new AbortController();
      source = key;
      cursor = position;
      if (move || !data) reset('Проверяем события…');
      const body = { project, ...(source && { source }), ...(cursor && { cursor }) };
      const began = performance.now();
      try {
        const result = await request(endpoint,'POST',body,AbortSignal.any([c.signal, AbortSignal.timeout(3800)]));
        if (!owns(c)) return;
        if (performance.now()-began>3800) throw Error();
        validate(result.data);
        if ((source && !result.data.counts[source]) || (cursor && !result.data.items.length)) {
          return read('',null,true);
        }
        render(result.data,move);
        if (hint) note.textContent = hint;
        clearTimeout(deadline);
        deadline = setTimeout(() => reset('Проверяем события…'), Math.max(0,9000-(performance.now()-began)));
      } catch (error) {
        if (!owns(c)) return;
        if (error.status === 403 && cursor) return read(source,null,true,'Список изменился. Открыта первая страница.');
        if ([401,403].includes(error.status)) return failure(error);
        reset('Не удалось проверить события. ');
        note.append(button('Повторить',() => read('',null,true),'activity-retry','tertiary','refresh'));
      } finally { if (controller === c) controller = null; }
    }
    async function openEvent(id) {
      if (!root.isConnected || context !== owner || document.hidden) return;
      controller?.abort();
      const c = controller = new AbortController();
      reset('Проверяем доступ…');
      try {
        const result = await request(endpoint + '/open','POST',{project,id},
          AbortSignal.any([c.signal,AbortSignal.timeout(3800)]));
        if (!owns(c)) return;
        const path = result.data.url;
        if (typeof path !== 'string' || !/^\/go\/[A-Za-z0-9_-]{43}$/.test(path)) throw Error();
        clear(true);
        location.assign(path);
      } catch (error) {
        if (!owns(c)) return;
        if (error.status === 401) return signIn('Войдите заново.');
        read('',null,true,'Событие недоступно. Список обновлён.');
      } finally { if (controller === c) controller = null; }
    }
    timer = setInterval(() => { if (!controller) read(); },4200);
    read();
  }

  function retryDialog(error, retry) {
    if (error.status === 409) {
      $('dialog-body').replaceChildren(el('p', 'Обновите список и проверьте настройки ещё раз.'),
        button('Обновить список', () => { dismiss(false); load(); }, 'reload', 'primary'));
      message('Данные изменились. Прежний расчёт больше не действует.', true);
      focus($('reload'));
      return;
    }
    const note = message(error.status === 400 ? 'Проверьте значения полей и доступные права.' :
      'Не удалось получить подтверждение. Повторите запрос.', true);
    if (error.status !== 400) {
      const action = button('Повторить', retry, 'retry', '', 'refresh');
      note.append(' ', action);
    }
    focus(note);
  }
  function customize(origin) {
    modal(origin, 'Настроить обзор');
    function list(restore, actionName) {
      const area = $('dialog-body');
      const items = box('');
      const { order, hidden, version } = context.preferences;
      function save(nextOrder, nextHidden, id, action) {
        if (pending) return;
        const body = { project:context.project, expected_version:version, order:nextOrder, hidden:nextHidden,
          idempotency_key:crypto.randomUUID() };
        const commit = () => {
          message('Сохраняем…');
          run(signal => request(api + '/preferences', 'PUT', body, signal), result => {
            context.preferences = result.data;
            overview();
            opener = $('customize');
            list(id, action);
            message('Раскладка сохранена.');
          }, e => retryDialog(e, commit));
        };
        commit();
      }
      let target;
      const cards = ordered();
      for (const [index, card] of cards.entries()) {
        const { id } = card;
        const concealed = hidden.includes(id);
        const row = box('pref', box('row', glyph(card.product), el('strong', card.name)));
        row.dataset.installation = id;
        const controls = box('actions');
        for (const [action, direction, title] of [['up',-1,'Выше'],['down',1,'Ниже']]) {
          const neighbor = cards[index + direction]?.id;
          const move = button('', () => save(order.map(value => value === neighbor ? id :
            value === id ? neighbor : value), hidden, id, action), null, 'square', action);
          move.dataset.action = action;
          move.setAttribute('aria-label', title + ' · ' + card.name);
          move.disabled = !neighbor;
          if (!move.disabled && restore === id && action === actionName) target = move;
          controls.append(move);
        }
        const toggle = button(concealed ? 'Показать' : 'Скрыть', () => save(order,
          concealed ? hidden.filter(x => x !== id) : [...hidden, id], id), null, concealed ? 'primary' : '');
        toggle.dataset.action = concealed ? 'show' : 'hide';
        toggle.setAttribute('aria-label', toggle.textContent + ' · ' + card.name);
        if (!target && restore === id) target = toggle;
        controls.append(toggle);
        row.append(controls);
        items.append(row);
      }
      area.replaceChildren(el('p', 'Перемещайте и скрывайте карточки только на своём обзоре. Права доступа сохраняются.'),
        items, box('actions', button('Сбросить', () => save([], []), 'reset'),
          button('Готово', () => dismiss(), null, 'primary')));
      if (restore !== undefined) focus(target || $('reset'));
    }
    list();
    focus($('close'));
  }

  function management(note) {
    const path = api + '/management?project=' + encodeURIComponent(context.project);
    view.replaceChildren(heading('Сервисы', ready().name), el('p', 'Получаем список подключений…'));
    run(signal => request(path, 'GET', undefined, signal), ({ data }) => {
      const services = data.services.filter(s => valid(s.id));
      const available = services.filter(s => s.state !== 'disabled');
      const connect = button('Подключить', trigger => wizard(trigger, available), 'connect', 'primary', 'plus');
      connect.disabled = available.length === 0;
      const panel = box('panel');
      panel.id = 'catalog';
      view.replaceChildren(heading('Сервисы', 'Управление подключениями · ' + ready().name, connect), panel);
      if (!services.length) {
        panel.append(el('h2', 'Нет подготовленных установок'),
          el('p', 'Попросите оператора подтвердить адрес сервиса через консоль PSina.'));
      }
      for (const service of services) {
        const row = box('service', box('row', glyph(service.product),
          box('', el('h3', brandName(service.product) + ' · ' + service.id), el('small', service.origin))));
        row.dataset.installation = service.id;
        row.dataset.state = service.state;
        row.dataset.pending = String(service.pending);
        row.dataset.waiting = String(service.waiting);
        const actions = box('actions', el('span', kindLabel(service.state),
          'badge' + (service.state === 'active' ? '' : ' muted')));
        if (service.pending) actions.append(el('span', 'Ожидает согласования', 'badge pending'));
        if (service.waiting) actions.append(el('span', service.state === 'paused' ?
          'Ожидаем подтверждения отзыва' : 'Ожидает подтверждения', 'badge pending'));
        else if (service.state === 'paused') actions.append(el('span', 'Отзыв подтверждён', 'badge'));
        if (service.state !== 'disabled') {
          const action = button('Настроить', trigger => wizard(trigger, available, service.id));
          action.dataset.action = 'manage';
          action.setAttribute('aria-label', 'Настроить ' + service.id);
          actions.append(action);
        }
        row.append(actions);
        panel.append(row);
      }
      view.append(box('actions', button('Обновить', () => management(), 'refresh', 'tertiary', 'refresh')));
      if (note) {
        message(note);
        focus($('connect').disabled ? $('refresh') : $('connect'));
      }
    });
  }

  const rights = new Map([
    ['article.read',['article','Чтение статьи']], ['file.upload',['project','Загрузка в проект']],
    ['file.read',['file','Чтение файла']], ['share.create',['file','Выдача доступа к файлу']],
    ['share.revoke',['share','Отзыв передачи']],
  ]);
  const permissionName = op => rights.get(op)?.[1] || op;
  const transitions = new Map([
    ['draft',['verified']], ['verified',['active','paused']],
    ['active',['active','paused']], ['paused',['verified','disabled']],
  ]);
  const verb = { verified:'Проверить подключение', active:'Включить', paused:'Приостановить', disabled:'Отключить' };
  function facts(values) {
    const list = el('dl');
    for (const [title, value] of values) list.append(el('dt', title), el('dd', value));
    return list;
  }
  function select(id, entries, value) {
    const control = el('select', null, '', id);
    control.append(...options(entries));
    if (value) control.value = value;
    return control;
  }
  function input(id, value = '') {
    const control = el('input', null, '', id);
    control.required = true;
    control.autocomplete = 'off';
    control.value = value;
    control.maxLength = 96;
    control.pattern = '[A-Za-z0-9][A-Za-z0-9_\\-]{0,95}';
    return control;
  }
  function registration(section, service) {
    const owner = input('owner', context.person.id);
    const localProject = input('local-project', context.project);
    localProject.removeAttribute('pattern');
    localProject.maxLength = 128;
    const targets = box('stack');
    section.append(field('ID владельца установки', owner), field('ID проекта в сервисе', localProject), targets);
    const allowed = service.available.filter(op => rights.has(op));
    if (allowed.length) {
      const add = button('Добавить объект', () => {
        const operation = select(null, allowed.map(op => [op, permissionName(op)]));
        operation.name = 'operation';
        const objectId = input();
        objectId.name = 'object_id';
        const role = el('input');
        role.name = 'local_role';
        role.maxLength = 256;
        const row = el('fieldset', null, 'stack');
        row.append(el('legend', 'Объект сервиса'), field('Действие', operation), field('ID объекта', objectId),
          field('Местная роль', role), el('small', 'Если роль не указана, действие для объекта недоступно.'),
          button('Убрать объект', () => { row.remove(); focus(add); }));
        targets.append(row);
        focus(operation);
      }, 'add-target', '', 'plus');
      section.append(add, el('p', 'Без сопоставленных объектов доступен только вход.'));
    }
    return () => ({
      installation:service.id, project:context.project, owner:owner.value,
      local_project:localProject.value.trim(), audience:$('audience').value,
      targets:Array.from(targets.children, row => {
        const operation = row.querySelector('select').value;
        return { operation, object_type:rights.get(operation)[0], object_id:row.querySelector('[name=object_id]').value,
          local_role:row.querySelector('[name=local_role]').value.trim() || null };
      }),
    });
  }

  function wizard(trigger, services, selected) {
    modal(trigger, 'Подключить сервис');
    const area = $('dialog-body');
    const installation = select('installation', services.map(s => [s.id, brandName(s.product) + ' · ' + s.id]), selected);
    const setup = box('stack');
    area.replaceChildren(field('Установка', installation), setup);
    function edit() {
      message();
      const service = services.find(s => s.id === installation.value);
      const prepared = service.state === 'prepared';
      const endpoint = registry + '/' + encodeURIComponent(service.id);
      const trust = facts([
        ['Тип', service.product + ' · версия ' + service.revision], ['Издатель', service.publisher],
        ['Адрес', service.origin], ['Состояние', kindLabel(service.state)],
        ['Проверка', service.proven ? 'Подтверждена' : 'Нужен ответ адаптера'],
        ['Проект', ready().name],
      ]);
      setup.replaceChildren(trust);
      if (service.pending) setup.append(el('p', 'Владелец проекта ещё не согласовал изменение.', 'hint warning'));
      if (service.state === 'draft' && !service.proven) setup.append(el('p',
        'Попросите оператора выполнить проверку связи с адаптером. Затем обновите список сервисов.', 'hint warning'));
      if (service.waiting) {
        setup.append(el('p', 'Ожидаем подтверждение от сервиса. Изменения ещё не доставлены полностью.', 'hint warning'));
        if (service.state === 'paused') return;
      }
      const fields = el('form', null, 'stack');
      fields.autocomplete = 'off';
      const audience = select('audience', [['leads', labels.leads], ['team', labels.team]], service.audience || 'leads');
      const target = box('stack');
      let body;
      if (prepared) body = registration(target, service);
      else {
        const allowed = transitions.get(service.state);
        if (!allowed) return;
        const actions = allowed.map(value => [value, service.state === 'active' && value === 'active' ?
          'Изменить доступ' : verb[value]]);
        const state = select('state', actions);
        fields.append(field('Действие', state));
        const checks = [];
        if (service.available.length) {
          const permissions = el('fieldset');
          permissions.append(el('legend', 'Разрешённые действия'));
          for (const op of service.available) {
            const check = el('input');
            check.type = 'checkbox';
            check.name = 'permission';
            check.value = op;
            check.checked = service.permissions.includes(op);
            const label = el('label', null, 'choice');
            label.append(check, el('span', permissionName(op) + ' · ' + op));
            permissions.append(label);
            checks.push(check);
          }
          target.append(permissions);
        } else target.append(el('p', 'Только вход через PSina.', 'hint'));
        const update = () => {
          const locked = ['paused','disabled'].includes(state.value) || service.state === 'verified';
          audience.disabled = locked;
          if (locked) audience.value = service.audience;
          for (const item of checks) {
            item.disabled = locked;
            if (locked) item.checked = service.permissions.includes(item.value);
          }
          $('plan').disabled = !service.proven && ['active','verified'].includes(state.value);
        };
        state.onchange = update;
        body = () => ({ expected_version:service.version, state:state.value, audience:audience.value,
          permissions:checks.filter(c => c.checked).map(c => c.value) });
      }
      const plan = button('Проверить настройки', () => fields.requestSubmit(), 'plan', 'primary');
      fields.append(field('Кому доступен сервис', audience), target, box('actions',
        button('Отмена', () => dismiss()), plan));
      setup.append(fields);
      if (!prepared) $('state').onchange();
      const submit = () => {
        if (pending) return;
        const proposed = body();
        if (prepared) return review(proposed);
        message('Проверяем последствия…');
        run(signal => request(endpoint + '/plan', 'POST', proposed, signal), result => review(proposed, result.data),
          error => retryDialog(error, submit), plan);
      };
      fields.onsubmit = event => { event.preventDefault(); submit(); };
      function review(proposed, planData) {
        message();
        const off = ['paused','disabled'].includes(proposed.state);
        const title = prepared ? 'Создать черновик' : off ? verb[proposed.state] :
          planData.approval_required ? 'Отправить на согласование' : 'Применить';
        const summary = [
          ['Установка', service.id], ['Проект', ready().name], ['Аудитория', labels[proposed.audience]],
        ];
        if (prepared) summary.push(['Владелец', proposed.owner], ['Проект в сервисе', proposed.local_project],
          ['Объекты', proposed.targets.map(t => [permissionName(t.operation), t.object_id, t.local_role || 'роль отсутствует'].join(' · ')).join(', ') || 'Только вход']);
        else summary.push(['Действия', proposed.permissions.map(permissionName).join(', ') || 'Только вход'],
          ['Версия установки', service.version], ['Активные сеансы', service.sessions],
          ['Действующие права', service.grants]);
        const reviewBox = box('stack', el('h3', title), facts(summary));
        if (planData?.withdraw_existing || off) reviewBox.append(el('p',
          'Текущие сеансы и права будут отозваны. Дождитесь подтверждения от сервиса.', 'hint warning'));
        if (planData?.approval_required) reviewBox.append(el('p',
          'Изменение вступит в силу после отдельного согласования владельцем проекта через CLI или API PSina.', 'hint'));
        if (proposed.state === 'disabled') reviewBox.append(el('p',
          'Эту установку нельзя будет включить заново.', 'hint warning'));
        const payload = { ...proposed, idempotency_key:crypto.randomUUID() };
        if (!prepared) payload.plan_digest = planData.plan_digest;
        const commit = () => {
          if (pending) return;
          message('Отправляем запрос…');
          run(signal => request(prepared ? registry : endpoint + '/apply', 'POST', payload, signal),
            result => {
              dismiss(false);
              management(result.state === 'pending' || result.data.pending ?
                'Запрос отправлен владельцу проекта на согласование.' : result.data.waiting ?
                  'Изменение принято. Ожидается подтверждение от сервиса.' : 'Настройки сохранены.');
            }, error => retryDialog(error, commit), $('apply'));
        };
        reviewBox.append(box('actions', button('Назад', () => {
          if (pending) return;
          installation.disabled = false;
          reviewBox.remove();
          fields.hidden = false;
          message();
          focus(plan);
        }, 'back'), button('Отмена', () => dismiss(), 'cancel'), button(title, commit, 'apply', off ? 'danger' : 'primary')));
        installation.disabled = true;
        fields.hidden = true;
        setup.append(reviewBox);
        focus(reviewBox.querySelector('h3'));
      }
    }
    installation.onchange = edit;
    edit();
    focus(installation);
  }

  // Never rely on restored HTML or on an earlier viewer's login.
  channels.onmessage = event => { if (event.data === 'logout') signIn('Сеанс завершён в другой вкладке.'); };
  window.addEventListener('pagehide', () => clear(true));
  window.addEventListener('pageshow', event => { if (event.persisted && !document.hidden) load(); });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clear(true);
    else load();
  });
  async function checkSession() {
    if (document.hidden || !context || pending || polling) return;
    polling = true;
    const index = epoch;
    try {
      const result = await request(api);
      if (index !== epoch) return;
      if (result.csrf !== csrf || result.data?.person?.id !== context.person.id) return signIn('Войдите заново.');
      if (JSON.stringify(context) !== JSON.stringify(result.data)) {
        dismiss(false);
        accept(result);
        navigate(page);
      }
    } catch (error) {
      if (index === epoch) failure(error);
    } finally { polling = false; }
  }
  setInterval(checkSession, 8000);
  load();
})();
