'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, text, cls, id) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    if (id) node.id = id;
    return node;
  };
  const box = (cls, ...children) => {
    const node = el('div', null, cls);
    node.append(...children);
    return node;
  };
  const icons = {
    upload:'M4 15v5h16v-5 M12 16V3 M6 9l6-6 6 6',
    refresh:'M20 5v6h-6 M4 19v-6h6 M5 9a8 8 0 0 1 15 2 M4 15a8 8 0 0 0 15 0',
    logout:'M10 3H4v18h6 M9 12h12 M16 7l5 5-5 5', close:'M5 5l14 14 M19 5 5 19',
    delete:'M4 6h16M9 6V3h6v3m3 0-1 15H7L6 6m4 5v6m4-6v6',
    share:'M3 4l18 8-18 8 3-8z M6 12h15', download:'M4 16v4h16v-4 M12 3v12 M6 9l6 6 6-6',
    copy:'M9 8h11v13H9z M5 16H3V3h11v2',
  };
  function icon(key) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const path = document.createElementNS(svg.namespaceURI, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'icon');
    path.setAttribute('d', icons[key]);
    svg.append(path);
    return svg;
  }
  for (const id of ['refresh','logout','close','upload']) $(id).prepend(icon(id));
  function button(text, action, cls, id) {
    const node = el('button', text, cls, id);
    node.type = 'button';
    node.addEventListener('click', () => action(node));
    return node;
  }
  function link(text, path, id) {
    const node = el('a', text, 'button primary', id);
    node.href = path;
    return node;
  }
  function field(text, control) {
    const node = el('label', text);
    node.append(control);
    return node;
  }
  const uuid = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;
  const path = location.pathname;
  let direct = /^\/shares\/([^/]+)$/.exec(path)?.[1];
  const states = {
    active:['Доступна',''], ready:['Проверен',''], rejected:['Отклонён','bad'],
    revoked:['Доступ отозван','neutral'], expired:['Срок истёк','neutral'], quarantine:['На проверке','wait'],
  };
  const dates = new Intl.DateTimeFormat('ru-RU', { dateStyle:'medium', timeStyle:'short' });
  const decimal = new Intl.NumberFormat('ru-RU', { maximumFractionDigits:1 });
  const tabs = ['files','received','sent'];
  let session, selected = 'files', generation = 0, pending, opener, provedId;
  const dialog = $('dialog');
  const message = (text = '', error = false) => {
    const target = $(dialog.open ? 'result' : 'message');
    target.classList.toggle('error', error);
    target.textContent = text;
  };
  function dismiss(restore = true) {
    if (dialog.open) dialog.close();
    $('content').replaceChildren();
    $('result').textContent = $('title').textContent = '';
    if (restore) (opener?.isConnected ? opener : $(selected)).focus();
    opener = null;
  }
  dialog.addEventListener('cancel', event => {
    event.preventDefault();
    if (!pending?.write) dismiss();
  });
  $('close').onclick = () => dismiss();
  function modal(trigger, title) {
    dismiss(false);
    opener = trigger;
    $('title').textContent = title;
    dialog.showModal();
  }
  function invalidate() {
    generation++;
    pending?.controller.abort();
    pending = null;
    $('content').inert = $('close').disabled = false;
  }
  function clear() {
    invalidate();
    dismiss(false);
    session = null;
    provedId = null;
    $('account').hidden = $('desk').hidden = true;
    $('intro').hidden = false;
    for (const id of ['welcome','items','count','message','project','person']) $(id).replaceChildren();
  }
  function login() {
    clear();
    const href = direct && uuid.test(direct) ? '/login?share=' + direct : '/login';
    $('welcome').append(el('h1', 'Файлы проекта'), el('p', direct ?
      'Войдите под своей учётной записью, чтобы проверить доступ к передаче.' :
      'Передавайте коллегам проверенные документы и изображения на ограниченный срок.'),
      link('Войти через PSina', href, 'login'));
  }
  function unavailable(error) {
    clear();
    if (error?.status === 401) return login();
    if (error?.status === 403 || error?.status === 404) {
      $('welcome').append(el('h1', 'Доступ закрыт', '', 'denied'),
        el('p', 'Проверьте учётную запись или обратитесь к отправителю.'), link('К файлам', '/'));
    } else {
      $('welcome').append(el('h1', 'Нет связи'), el('p', 'Не удалось проверить доступ. Попробуйте ещё раз.'),
        button('Повторить', () => refresh(), 'primary', 'retry'));
    }
  }

  async function request(url, signal, mutation) {
    const headers = { 'X-PSina':'1', Accept:'application/json' };
    let body;
    if (mutation) {
      headers['X-CSRF'] = session.csrf;
      headers['Idempotency-Key'] = mutation.key;
      if (mutation.file) {
        body = mutation.file;
        headers['Content-Type'] = body.type;
        headers['X-Filename'] = encodeURIComponent(body.name);
      } else if (mutation.method !== 'DELETE') {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(mutation.data || {});
      }
    }
    const response = await fetch(url, {
      method:mutation ? (mutation.method ?? 'POST') : 'GET', headers, body, mode:'same-origin', credentials:'same-origin',
      cache:'no-store', redirect:'error', signal:AbortSignal.any([signal, AbortSignal.timeout(mutation ? 90000 : 10000)]),
    });
    if (!response.ok) throw Object.assign(new Error(), { status:response.status });
    return response.status === 204 ? {} : response.json();
  }
  async function refresh(note = '', force = false) {
    if (pending && !force) return;
    invalidate();
    const controller = new AbortController();
    const id = generation;
    pending = { controller };
    try {
      const current = await request('/session', controller.signal);
      if (id !== generation) return;
      if (!current.person?.id || !current.csrf || !Array.isArray(current.received)) throw Error();
      if (session && (session.csrf !== current.csrf || session.person.id !== current.person.id ||
        session.project !== current.project)) return login();
      if (direct || (location.pathname !== '/')) {
        if (!direct || !uuid.test(direct)) return unavailable({status:404});
        const item = await request('/shares/' + direct, controller.signal);
        if (id !== generation) return;
        if (item.id !== direct || item.state !== 'active') return unavailable({status:404});
        current.focused = item;
        selected = 'received';
      }
      // The user switches tabs to consent in PSina. An unchanged session
      // must not recreate the form, even if the directory order changes.
      if (dialog.open && current.linked === false && session?.linked === false) return;
      if (!force && JSON.stringify(current) === JSON.stringify(session)) return;
      if (dialog.open) dismiss(false);
      session = current;
      if (current.linked !== false) provedId = null;
      $('welcome').replaceChildren();
      $('person').textContent = current.person.name;
      $('project').textContent = current.project;
      $('account').hidden = $('desk').hidden = false;
      $('intro').hidden = true;
      const count = String(current.received.filter(x => x.state === 'active').length);
      if ($('count').textContent !== count) $('count').textContent = count;
      render(note);
    } catch (error) {
      if (id === generation) unavailable(error);
    } finally { if (id === generation) pending = null; }
  }

  // Never create a second grant for a repeated submit or an ambiguous retry.
  async function mutate(url, payload, success) {
    if (!session || pending?.write) return;
    invalidate();
    const controller = new AbortController();
    const id = generation;
    pending = { controller, write:true };
    $('content').inert = $('close').disabled = true;
    message(payload.file ? 'Загрузка и проверка файла…' : 'Сохраняем изменения…');
    try {
      const result = await request(url, controller.signal, payload);
      if (id !== generation) return;
      invalidate();
      dismiss(false);
      await success(result);
    } catch (error) {
      if (generation !== id) return;
      invalidate();
      if (session?.linked === false && [400,404,409].includes(error.status)) {
        if (url === '/link/prove') return message('Не удалось проверить данные. Сверьте ID и код действующей попытки в кабинете PSina.',true);
        if (url === '/link/activate') return message('Проверьте согласие в кабинете PSina и повторите. Если попытка истекла, начните заново.',true);
      }
      if (error.status === 401 || error.status === 403 || error.status === 404) return unavailable(error);
      const text = error.status === 413 ? 'Файл превышает лимит. Выберите файл меньшего размера.' :
        error.status === 429 ? 'Достигнут лимит. Повторите запрос позже.' :
          error.status === 409 ? 'Состояние изменилось. Обновите список перед повтором.' :
            [400,415,422].includes(error.status) ? 'Проверьте формат файла и параметры передачи.' :
              'Нет подтверждения от сервера. Повторите запрос или обновите список.';
      message(text, true);
    }
  }

  const size = n => n >= 1048576 ? decimal.format(n / 1048576) + ' МиБ' :
    n >= 1024 ? decimal.format(n / 1024) + ' КиБ' : n + ' Б';
  const person = id => session.recipients.find(p => p.id === id)?.name || 'Участник проекта';
  const expiry = item => dates.format(new Date(item.expires));
  function summary(item, note) {
    const ext = item.name.split('.').at(-1).toLowerCase();
    const type = ext === 'jpeg' ? 'jpg' : ext;
    const label = ['pdf','jpg','png'].includes(type) ? type : '';
    return box('file', el('span', label.toUpperCase() || 'Файл', 'type ' + label),
      box('', el('h3', item.name), el('small', note)));
  }
  function entry(item, section) {
    const mine = section === 'files';
    const sent = section === 'sent';
    const status = states[item.state];
    const note = mine ? size(item.size) : sent ? 'Получатель · ' + person(item.recipient) :
      person(item.owner) + ' · ' + size(item.size);
    const details = box('details', el('span', status[0], 'badge ' + status[1]));
    if (!mine) details.append(el('small', 'Срок до ' + expiry(item)));
    const actions = box('actions');
    function action(name, text, run, cls, image) {
      const node = button(text, run, cls);
      node.dataset.action = name;
      node.setAttribute('aria-label', text + ' · ' + item.name);
      if (image) node.prepend(icon(image));
      actions.append(node);
      return node;
    }
    if (mine) {
      if (item.state === 'ready') action('share', 'Передать', b => share(b,item), 'primary','share');
      if (item.state === 'quarantine') action('retry', 'Проверить ещё раз', b => confirm(b,item,'retry'));
      const remove = action('delete','Удалить', b => confirm(b,item,'delete'),'square danger','delete');
      remove.lastChild.remove();
      remove.title = 'Удалить';
    } else if (sent && item.state === 'active') {
      action('copy','Ссылка', b => address(b,item),'','copy');
      action('revoke','Отозвать', b => confirm(b,item,'revoke'),'danger');
    } else if (!sent && item.state === 'active') {
      const download = link('Скачать', '/shares/' + item.id + '/content');
      download.prepend(icon('download'));
      download.dataset.action = 'download';
      download.setAttribute('aria-label', 'Скачать · ' + item.name);
      actions.append(download);
    }
    const row = el('article', null, 'entry');
    row.dataset.state = item.state;
    row.append(summary(item,note), details, actions);
    return row;
  }
  function render(note = '') {
    if (!session || pending?.write) return;
    message(note);
    const area = $('items');
    area.replaceChildren();
    $('sections').hidden = session.linked === false;
    $('upload').hidden = !session.canUpload;
    if (session.linked === false) {
      area.append(box('empty',document.querySelector('#intro .art').cloneNode(true),
        el('h2','Свяжите аккаунты'),
        el('p','Подтвердите свой аккаунт в кабинете PSina. Права на работу с файлами выдаются отдельно.'),
        button(provedId ? 'Продолжить привязку' : 'Связать с PSina',connect,'primary','connect')));
      return;
    }
    for (const section of tabs) {
      if (section === selected) $(section).setAttribute('aria-current', 'page');
      else $(section).removeAttribute('aria-current');
    }
    const visible = (direct ? [session.focused] : session[selected]).filter(x => uuid.test(x.id) && Object.hasOwn(states, x.state) &&
      (selected !== 'received' || x.state === 'active'));
    for (const item of visible) area.append(entry(item,selected));
    if (!visible.length) {
      const [title, body] = {
        files:session.canUpload ? ['Добавьте первый файл','Загрузите PDF, PNG или JPEG. После проверки файл можно передать коллеге из проекта.'] :
          ['Загрузка недоступна','Для загрузки нужно разрешение в проекте. Доступные вам файлы появятся в разделе «Полученные».'],
        sent:['Пока нет передач','После отправки здесь появятся получатели, сроки и состояние каждой передачи.'],
        received:['Пока нет полученных файлов','Здесь появятся файлы, которыми коллеги поделились с вами.'],
      }[selected];
      area.append(box('empty', document.querySelector('#intro .art').cloneNode(true), el('h2', title), el('p',body)));
    }
  }

  function form(trigger, title, action, send, fields, danger = false) {
    modal(trigger, title);
    const form = el('form');
    form.autocomplete = 'off';
    const submit = el('button', action, danger ? 'confirm' : 'primary', 'send');
    submit.type = 'submit';
    form.append(...fields, box('actions', button('Отмена', () => dismiss()), submit));
    let key = crypto.randomUUID();
    form.oninput = () => { key = crypto.randomUUID(); message(); };
    form.onsubmit = event => {
      event.preventDefault();
      if (!pending?.write) send(key);
    };
    $('content').append(form);
    form.querySelector('input,select,button').focus();
  }
  function connect(trigger) {
    if (pending?.write || session?.linked !== false) return;
    if (provedId) {
      const id = provedId;
      const restart = button('Ввести другую попытку', () => {
        provedId = null;
        trigger.textContent = 'Связать с PSina';
        connect(trigger);
      });
      form(trigger,'2 из 2 · Согласие в PSina','Завершить привязку', key => {
        mutate('/link/activate',{key,data:{id}}, result => {
          if (result.linked !== true) return unavailable();
          provedId = null;
          return updated('files','Аккаунт связан с PSina. Права на работу с файлами выдаются отдельно.');
        });
      }, [el('p','В кабинете PSina нажмите «Проверить привязку». Сверьте ID в продукте и подтвердите привязку. Затем вернитесь сюда.'),
        box('hint',el('strong',session.person.name),el('p','ID в продукте · ' + session.person.id)),restart]);
      $('title').tabIndex = -1;
      $('title').focus();
      return;
    }
    const attempt = el('input',null,'','attempt');
    const code = el('input',null,'','challenge');
    for (const input of [attempt,code]) {
      input.required = true;
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.autocapitalize = 'none';
      input.oninput = () => input.setCustomValidity('');
    }
    code.type = 'password';
    code.autocomplete = 'one-time-code';
    // Keep only the retry key for this attempt if the response is lost.
    let retry;
    form(trigger,'1 из 2 · Связать с PSina','Проверить код',key => {
      const id = attempt.value.trim().toLowerCase();
      const challenge = code.value.trim().toLowerCase();
      if (!uuid.test(id)) {
        attempt.setCustomValidity('Скопируйте ID попытки целиком, включая дефисы.');
        return attempt.reportValidity();
      }
      if (!/^[0-9a-f]{64}$/.test(challenge)) {
        code.setCustomValidity('Код содержит 64 символа от 0 до 9 и от a до f.');
        return code.reportValidity();
      }
      code.value = '';
      if (retry?.id !== id) retry = {id,key};
      mutate('/link/prove',{key:retry.key,data:{id,challenge}}, result => {
        if (result.id !== id) return unavailable();
        provedId = id;
        trigger.textContent = 'Продолжить привязку';
        connect(trigger);
      });
    }, [el('p','В другой вкладке откройте «Привязки» в кабинете PSina и нажмите «Привязать» у файлового сервиса. Скопируйте данные своей попытки сюда.'),
      field('ID попытки',attempt),field('Код из 64 символов',code)]);
  }
  function home(section) {
    if (direct) {
      history.replaceState(null, '', '/');
      direct = undefined;
    }
    selected = section;
  }
  async function updated(section, note) {
    home(section);
    await refresh(note, true);
    if (session) $(section).focus();
  }
  function upload(trigger) {
    const file = el('input', null, '', 'file');
    file.type = 'file';
    file.required = true;
    const types = ['image/png','image/jpeg','application/pdf'];
    file.accept = types.join(',');
    form(trigger, 'Загрузить файл', 'Загрузить', key => {
      const current = file.files[0];
      if (!current?.size || current.size > 25 * 1024 ** 2 || !types.includes(current.type)) {
        return message('Выберите непустой PDF, JPEG или PNG размером до 25 МиБ.', true);
      }
      mutate('/files', { key, file:current }, () => updated('files','Файл загружен. Передача доступна после успешной проверки.'));
    }, [field('Файл с устройства', file), el('p','PDF, PNG или JPEG до 25 МиБ. Загруженные файлы доступны только вам, пока вы не выберете получателя.')]);
  }
  function share(trigger, item) {
    const people = session.recipients.filter(p => p.id !== session.person.id);
    if (!people.length) return message('В проекте пока нет доступных получателей.', true);
    const recipient = el('select', null, '', 'recipient');
    recipient.required = true;
    recipient.add(new Option('Выберите коллегу',''));
    for (const p of people) {
      const duplicate = people.some(other => other.id !== p.id && other.name === p.name);
      recipient.add(new Option(duplicate ? p.name + ' · ' + p.id : p.name, p.id));
    }
    const hours = el('select', null, '', 'hours');
    hours.add(new Option('1 час','1'));
    hours.add(new Option('24 часа','24'));
    hours.add(new Option('7 суток','168'));
    hours.value = '24';
    form(trigger, 'Передать файл', 'Передать', key => {
      const data = { file:item.id, recipient:recipient.value, hours:Number(hours.value) };
      mutate('/shares', { key, data }, () => updated('sent','Доступ выдан. Получатель увидит файл в разделе «Полученные».'));
    }, [summary(item,size(item.size)),field('Получатель',recipient),field('Срок доступа',hours),
      el('p','Скачать файл сможет только выбранный коллега после входа. Доступ закончится не позднее срока хранения файла.','hint')]);
  }
  function address(trigger, item) {
    modal(trigger,'Ссылка на передачу');
    const fieldValue = el('input', null, '', 'address');
    fieldValue.readOnly = true;
    fieldValue.value = location.origin + '/shares/' + item.id;
    const copy = button('Скопировать', async () => {
      try {
        await navigator.clipboard.writeText(fieldValue.value);
        if (fieldValue.isConnected) message('Ссылка скопирована.');
      } catch {
        if (fieldValue.isConnected) {
          fieldValue.select();
          message('Скопируйте выделенную ссылку вручную.');
        }
      }
    }, 'primary');
    $('content').append(summary(item,'Получатель · ' + person(item.recipient)),
      field('Ссылка для получателя',fieldValue),el('p','Ссылка действует до ' + expiry(item) + '. Для скачивания потребуется вход.'),
      box('actions',copy));
    copy.focus();
  }
  function confirm(trigger, item, kind) {
    const [title,action,path,description,note] = {
      retry:['Повторить проверку?', 'Проверить', '/files/'+item.id+'/retry',
        'Передача останется закрытой до успешной проверки.', 'Проверка запрошена.'],
      delete:['Удалить файл?', 'Удалить', '/files/'+item.id,
        'Файл станет недоступен для новых скачиваний. Ранее скачанные копии останутся у получателей.', 'Файл удалён.'],
      revoke:['Отозвать доступ?', 'Отозвать', '/shares/'+item.id+'/revoke',
        'Получатель больше не сможет скачать файл по этой передаче. Скачанные копии останутся у него.', 'Доступ отозван.'],
    }[kind];
    const info = kind === 'revoke' ? 'Получатель · ' + person(item.recipient) : size(item.size);
    form(trigger,title,action,key => mutate(path,{ key, method:kind === 'delete' ? 'DELETE' : 'POST' },
      () => updated(selected,note)),[summary(item,info),el('p',description)],kind !== 'retry');
  }
  for (const section of tabs) $(section).onclick = () => {
    if (pending?.write || !session) return;
    if (direct) invalidate();
    home(section);
    render();
  };
  $('upload').onclick = () => { if (!pending?.write && session) upload($('upload')); };
  $('refresh').onclick = () => { if (!pending?.write) refresh('Список обновлён.',true); };
  $('logout').onclick = () => mutate('/logout', { key:crypto.randomUUID() }, login);
  window.addEventListener('pagehide', clear);
  window.addEventListener('pageshow', event => { if (event.persisted) refresh(); });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && session) refresh();
  });
  setInterval(() => { if (session) refresh(); }, 5000);
  refresh();
})();
