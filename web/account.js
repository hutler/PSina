'use strict';

const byId = id => document.getElementById(id);
const access = byId('access');
const field = name => access.elements.namedItem(name);
const storageKey = 'psina.csrf';
const externalKey = 'psina.external';
let review;
let listVersion = 0;
let mode = 'login';
let challenge = '';
let busy = false;
let rotation;
function clearRotation() {
  rotation = null;
  byId('replacement').textContent = '';
  byId('rotate').hidden = true;
  byId('rotate').reset();
}

function message(text, error = false) {
  const status = byId('status');
  status.hidden = !text;
  status.classList.toggle('error', error);
  status.textContent = text;
  if (text) status.focus();
}

function guest(next) {
  portal.reset();
  clearRotation();
  mode = next;
  challenge = '';
  sessionStorage.removeItem(storageKey);
  document.body.classList.remove('signed-in');
  byId('account').hidden = byId('owner').hidden = byId('logout').hidden = byId('retry').hidden = true;
  byId('guest').hidden = false;
  byId('devices').replaceChildren();
  byId('external-providers').replaceChildren();
  byId('external-tests').replaceChildren();
  byId('external-access').hidden = byId('external-account').hidden = true;
  byId('external-permission').hidden = byId('external-warning').hidden = true;
  listVersion++;
  if (next === 'login') loadProviders();
  byId('identity').textContent = byId('seed').textContent = '';
  byId('pairing').hidden = true;
  for (const form of document.forms) form.reset();
  for (const details of document.querySelectorAll('details')) details.open = false;
  for (const tab of document.querySelectorAll('[data-mode]')) {
    tab.setAttribute('aria-pressed', String(mode === tab.dataset.mode));
  }
  const login = mode === 'login' || mode === 'emergency';
  byId('title').textContent = login ? 'Вход в студию'
    : mode === 'activate' ? 'Активация аккаунта' : 'Восстановление доступа';
  byId('intro').textContent = login ? 'Используйте локальный аккаунт PSina.'
    : 'Введите данные от владельца студии и придумайте пароль от 15 до 128 символов.';
  for (const name of ['studio', 'token', 'code']) {
    const input = field(name);
    input.disabled = input.parentElement.hidden = name === 'code' ? !login : login;
  }
  for (const name of ['studio', 'login', 'token', 'password']) {
    field(name).readOnly = false;
    field(name).parentElement.hidden = field(name).disabled;
  }
  byId('code-label').textContent = 'Код из приложения или резервный код';
  byId('password-label').textContent = login ? 'Пароль' : 'Новый пароль';
  byId('submit').textContent = login ? 'Войти' : 'Настроить второй фактор';
  if (mode === 'emergency') {
    byId('title').textContent = 'Аварийный вход';
    byId('intro').textContent = 'Введите логин владельца. Пароль и код возьмите от отдельного аварийного профиля узла.';
    byId('code-label').textContent = 'Код аварийного профиля';
    byId('submit').textContent = 'Получить токен';
  } else if (mode === 'emergency-enroll') {
    byId('title').textContent = 'Настройка аварийного профиля';
    byId('intro').textContent = 'Введите токен с консоли узла и задайте отдельный пароль. Используйте независимое устройство для кодов.';
    for (const name of ['studio','login']) {
      field(name).value = 'emergency';
      field(name).parentElement.hidden = true;
    }
  }
  message('');
  byId('title').focus();
}

class Denied extends Error {}

async function post(action, data = {}) {
  const headers = { 'Content-Type': 'application/json', 'X-PSina': '1' };
  const csrf = sessionStorage.getItem(storageKey);
  if (csrf) headers['X-CSRF'] = csrf;
  const response = await fetch('/auth/' + action, {
    method: 'POST', credentials: 'same-origin', mode: 'same-origin',
    redirect: 'error', cache: 'no-store', headers, body: JSON.stringify(data),
  });
  if (response.status === 403) throw new Denied();
  if (!response.ok) throw new Error();
  return response.json();
}

async function run(work) {
  if (busy) return;
  busy = true;
  message('');
  document.querySelector('main').setAttribute('aria-busy', 'true');
  try {
    await work();
  } catch (error) {
    message(error instanceof Denied
      ? 'Действие отклонено. Проверьте данные и код. Если попыток было несколько, подождите перед повтором.'
      : 'Нет подтверждения от сервера. Проверьте соединение и состояние аккаунта перед повтором.', true);
  } finally {
    document.querySelector('main').removeAttribute('aria-busy');
    busy = false;
  }
}

function button(id, work) {
  byId(id).addEventListener('click', () => run(work));
}

function submit(id, work) {
  byId(id).addEventListener('submit', event => {
    event.preventDefault();
    const form = event.currentTarget;
    run(async () => {
      const data = Object.fromEntries(new FormData(form));
      if (form !== access) form.reset();
      await work(data);
    });
  });
}

function completeLogin(result, oidc) {
  sessionStorage.setItem(storageKey, result.csrf);
  if (oidc) return location.replace('/oidc/continue?' + oidc);
  return sessions();
}

function providerButton(provider, purpose) {
  const action = document.createElement('button');
  action.type = 'button';
  action.dataset[purpose] = provider.id;
  action.className = purpose === 'unlink' ? 'danger' : 'secondary';
  action.textContent = {
    login: 'Войти через ' + provider.id, test: 'Проверить', link: 'Привязать', unlink: 'Отвязать',
  }[purpose];
  if (purpose === 'login') {
    const issuer = document.createElement('small');
    issuer.textContent = provider.issuer;
    action.append(issuer);
  }
  action.addEventListener('click', () => run(async () => {
    if (purpose === 'unlink') {
      if (!confirm('Отвязать ' + provider.subject + ' у ' + provider.issuer + '?')) return;
      await post('unlink', {provider: provider.id});
      await sessions();
      return;
    }
    const {url, state} = await post('external-start', {provider: provider.id, purpose});
    const target = new URL(url);
    if (!state || target.protocol !== 'https:' || target.username || target.password || target.hash ||
        target.searchParams.get('state') !== state) throw new Denied();
    const oidc = purpose === 'login' ? new URLSearchParams(location.search).get('oidc') : null;
    sessionStorage.setItem(externalKey, JSON.stringify({
      state, provider: provider.id, issuer: provider.issuer, purpose, oidc,
    }));
    location.assign(target);
  }));
  return action;
}

function providerRow(provider, purpose) {
  const item = document.createElement('li');
  const text = document.createElement('div');
  const name = document.createElement('strong');
  const issuer = document.createElement('small');
  name.textContent = provider.id + (provider.subject ? ' · ' + provider.subject : '');
  issuer.textContent = provider.issuer;
  text.append(name, issuer);
  item.append(text, providerButton(provider, purpose));
  return item;
}

async function loadProviders(account) {
  const version = ++listVersion;
  const linked = account?.linked ?? [];
  const staged = account?.owner ? account.staged ?? [] : [];
  const list = byId('external-providers');
  list.replaceChildren(...linked.map(p => providerRow(p, 'unlink')));
  byId('external-tests').replaceChildren(...staged.map(p => providerRow(p, 'test')));
  byId('external-staged').hidden = !staged.length;
  byId('external-account').hidden = !linked.length && !staged.length;
  byId('external-access').hidden = true;
  // The list is local. Failure must not prevent use of the local account.
  let providers;
  try {
    ({providers} = await post('external-list'));
  } catch {
    return;
  }
  if (version !== listVersion) return;
  if (account) {
    for (const p of providers) {
      if (!linked.some(l => l.issuer === p.issuer)) list.append(providerRow(p, 'link'));
    }
    byId('external-account').hidden = !list.childElementCount && !staged.length;
  } else {
    byId('external-choices').replaceChildren(...providers.map(p => providerButton(p, 'login')));
    byId('external-access').hidden = !providers.length;
  }
}

function closeReview() {
  review = null;
  byId('external-review').hidden = true;
  for (const field of ['login', 'issuer', 'subject']) byId('external-' + field).textContent = '';
}

async function externalReturn(query) {
  const saved = sessionStorage.getItem(externalKey);
  sessionStorage.removeItem(externalKey);
  history.replaceState(null, '', '/account');
  let pending;
  try {
    pending = JSON.parse(saved);
    const states = query.getAll('external');
    if (!pending || states.length !== 1 || states[0] === 'denied' || states[0] !== pending.state) throw new Denied();
    const {state, purpose, issuer, provider, oidc} = pending;
    const info = await post('external-review', {state});
    if (info.purpose !== purpose || info.provider !== provider || info.issuer !== issuer) throw new Denied();
    if (purpose === 'login') {
      const result = await post('external-finish', {state, confirm: true});
      return completeLogin(result, oidc);
    }
    if (!['link', 'test'].includes(purpose) || !sessionStorage.getItem(storageKey)) throw new Denied();
    review = {state, purpose};
    const link = purpose === 'link';
    byId('external-title').textContent = link ? 'Привязать аккаунт?' : 'Подтвердить проверку?';
    byId('external-hint').textContent = link
      ? 'Этот внешний аккаунт сможет использоваться для входа в PSina. Сверьте оба аккаунта перед привязкой.'
      : 'Сверьте провайдера и данные входа. Проверка не создаёт привязку и не включает провайдера.';
    byId('external-login').textContent = info.login;
    byId('external-issuer').textContent = issuer;
    byId('external-subject').textContent = info.subject;
    byId('external-confirm').textContent = link ? 'Привязать аккаунт' : 'Подтвердить проверку';
    byId('external-review').hidden = false;
    byId('external-title').focus();
  } catch (error) {
    // Keep an interrupted product login available for a retry in this tab.
    if (pending?.purpose === 'login' && pending.oidc) {
      history.replaceState(null, '', '/account?' + new URLSearchParams({oidc: pending.oidc}));
    }
    if (sessionStorage.getItem(storageKey)) await sessions();
    else guest('login');
    if (!(error instanceof Denied)) throw error;
    message('Внешний вход отклонён. Начните заново и проверьте, что выбрали нужный аккаунт.', true);
  }
}

button('external-confirm', async () => {
  if (!review) return;
  const {state, purpose} = review;
  closeReview();
  try {
    await post('external-finish', {state, confirm: true});
  } finally {
    await sessions();
  }
  if (!byId('account').hidden) message(purpose === 'test' ? 'Проверка провайдера подтверждена.' : 'Аккаунт привязан.');
});
button('external-cancel', async () => {
  if (!review) return;
  const {state} = review;
  closeReview();
  try {
    await post('external-finish', {state, confirm: false});
  } finally {
    await sessions();
  }
  if (!byId('account').hidden) message('Действие отменено.');
});

function showSecrets(result) {
  const codes = Array.isArray(result.codes);
  byId('secret-title').textContent = codes ? 'Резервные коды' : 'Одноразовый токен';
  byId('secret-help').textContent = result.rescue
    ? 'Откройте «Восстановление» и используйте этот токен для аккаунта владельца в течение 15 минут.'
    : codes
    ? 'Сохраните коды в безопасном месте. Каждый действует один раз. После закрытия списка посмотреть его снова нельзя.'
    : 'Передайте токен сотруднику по доверенному каналу вместе с его логином и идентификатором студии. После закрытия токен будет скрыт.';
  const values = byId('values');
  values.replaceChildren();
  for (const value of codes ? result.codes : [result.token]) {
    const element = document.createElement('code');
    element.textContent = value;
    if (codes) element.dataset.code = '';
    values.append(element);
  }
  byId('secrets').showModal();
}

function clearSecrets() {
  byId('values').replaceChildren();
  byId('secrets').close();
}

byId('done').addEventListener('click', clearSecrets);
byId('secrets').addEventListener('close', () => byId('values').replaceChildren());
window.addEventListener('pagehide', () => {
  clearRotation();
  clearSecrets();
  challenge = '';
  byId('seed').textContent = '';
  for (const form of document.forms) form.reset();
});
window.addEventListener('pageshow', event => {
  if (event.persisted) location.reload();
});

function checkNew(password) {
  const length = Array.from(password).length;
  if (length < 15 || length > 128) {
    message('Пароль должен содержать от 15 до 128 символов.', true);
    return false;
  }
  return true;
}

for (const tab of document.querySelectorAll('[data-mode]')) {
  button(tab.id, () => guest(tab.dataset.mode));
}
button('restart', () => guest(mode));

submit('access', async data => {
  if (mode === 'emergency') {
    field('password').value = field('code').value = '';
    const result = await post(mode, data);
    guest('recover');
    showSecrets({ ...result, rescue:true });
    return;
  }
  if (mode === 'login') {
    field('password').value = field('code').value = '';
    const result = await post('login', data);
    return completeLogin(result, new URLSearchParams(location.search).get('oidc'));
  }
  if (!challenge) {
    if (!checkNew(data.password)) return;
    const { studio, login, token } = data;
    const result = await post('setup', { studio, login, token });
    challenge = result.challenge;
    for (const name of ['studio', 'login', 'token', 'password']) {
      field(name).readOnly = true;
      field(name).parentElement.hidden = true;
    }
    byId('intro').textContent = 'Подтвердите новый второй фактор.';
    byId('pairing').hidden = false;
    byId('seed').textContent = result.seed;
    byId('code-label').textContent = 'Шестизначный код из приложения';
    field('code').disabled = field('code').parentElement.hidden = false;
    byId('submit').textContent = mode === 'activate' ? 'Активировать аккаунт' : 'Восстановить доступ';
    if (mode === 'emergency-enroll') byId('submit').textContent = 'Подтвердить аварийный профиль';
    field('code').focus();
    return;
  }
  field('code').value = '';
  const result = await post(mode, { ...data, challenge });
  guest('login');
  if (result.enrolled) return message('Аварийный профиль настроен. Храните пароль и второй фактор отдельно.');
  message('Дождитесь следующего кода в приложении перед входом. Для нового сотрудника потребуется подтверждение владельца.');
  showSecrets(result);
});

function browserName(agent) {
  const found = /(Edg|Firefox|Chrome|Version)\/(\d+)/.exec(agent.replace(/.*(?=Edg\/)/, ''));
  if (!found) return agent || 'Неизвестный браузер';
  return ({ Edg: 'Edge', Version: 'Safari' }[found[1]] ?? found[1]) + ' ' + found[2];
}

function localTime(value) {
  const date = new Date(value.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
  return Number.isNaN(date.valueOf()) ? value
    : date.toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
}

async function sessions() {
  let state;
  try {
    state = await post('sessions');
  } catch (error) {
    if (!(error instanceof Denied)) {
      byId('retry').hidden = false;
      throw error;
    }
    guest('login');
    message('Сеанс завершён. Войдите снова.', true);
    return;
  }
  byId('retry').hidden = byId('guest').hidden = true;
  document.body.classList.add('signed-in');
  byId('account').hidden = byId('logout').hidden = false;
  byId('identity').textContent = state.login;
  byId('owner').hidden = !state.owner;
  byId('external-permission').hidden = !(state.owner && state.external === true);
  if (byId('external-permission').hidden) byId('external-approve').reset();
  byId('external-warning').hidden = !state.devices.some(d => d.method && d.method !== 'local');
  loadProviders(state);
  const devices = byId('devices');
  devices.replaceChildren();
  for (const device of state.devices) {
    const item = document.createElement('li');
    const name = document.createElement('strong');
    const meta = document.createElement('small');
    const browser = browserName(device.browser);
    name.textContent = browser + (device.current ? ' · Этот сеанс' : '');
    const method = device.method && device.method !== 'local' ? 'Провайдер ' + device.method : 'Локальный вход';
    meta.textContent = method + ' · ' + device.source + ' · Вход ' + localTime(device.created) + ' · Активность ' + localTime(device.last);
    const description = document.createElement('div');
    description.append(name, meta);
    item.append(description);
    if (!device.current) {
      const revoke = document.createElement('button');
      revoke.type = 'button';
      revoke.dataset.revoke = '';
      revoke.className = 'danger';
      revoke.textContent = 'Завершить';
      revoke.addEventListener('click', () => run(async () => {
        if (!confirm('Завершить сеанс ' + browser + ' с адреса ' + device.source + '?')) return;
        await post('revoke', { id: device.id });
        await sessions();
      }));
      item.append(revoke);
    }
    devices.append(item);
  }
  // Session controls must work even when the optional directory is slow.
  void portal.mount(state);
  if (byId('status').hidden) byId('identity').focus();
}

button('refresh', sessions);
button('replace', async () => {
  clearRotation();
  const context = {studio:'rotation', login:byId('identity').textContent, token:sessionStorage.getItem(storageKey)};
  const result = await post('setup', context);
  rotation = {...context, challenge:result.challenge};
  byId('replacement').textContent = result.seed;
  byId('rotate').hidden = false;
});
submit('rotate', async data => {
  const result = await post('rotate', {...rotation,...data});
  guest('login');
  showSecrets(result);
});
button('retry', sessions);
button('logout', async () => {
  await post('logout');
  guest('login');
});
button('logout-all', async () => {
  if (!confirm('Завершить все сеансы, включая текущий?')) return;
  const {pending} = await post('logout-all');
  guest('login');
  if (pending.length) {
    message('Сеансы PSina закрыты. На момент выхода ещё не подтвердили завершение сеанса ' + pending.join(', ') + '.');
  } else {
    message('Все сеансы PSina закрыты.');
  }
});
button('codes', async () => {
  if (confirm('Заменить все резервные коды?')) showSecrets(await post('codes'));
});
submit('reauth', async data => {
  await post('reauth', data);
  message('Вход подтверждён.');
});
submit('external-approve', async data => {
  if (byId('external-permission').hidden) return;
  const args = data.args.trim().split(/\s+/);
  const [action, target, level, methods] = args;
  const provider = id => /^[a-z0-9_-]{1,64}$/.test(id);
  const change = args.length === 2 && ['enable', 'disable'].includes(action) &&
    provider(target) && target !== 'local';
  const policy = args.length === 4 && action === 'policy' &&
    (target === '*' || /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(target)) &&
    ['single', 'mfa'].includes(level) && methods.split(',').every(provider);
  if (!change && !policy) {
    return message('Проверьте параметры команды. Допустимы только enable, disable и policy в указанном формате.', true);
  }
  if (!confirm('Разрешить один запуск этой команды на узле?\n\npsina external DB.json ' + args.join(' '))) return;
  const result = await post('external-approve', {args});
  if (result.ok !== true) throw new Denied();
  message('Разрешение выдано. Запустите команду на узле в течение 5 минут с момента подтверждения входа вторым фактором.');
});
submit('password', async data => {
  if (!checkNew(data.new_password)) return;
  await post('password', data);
  guest('login');
  message('Пароль изменён. Войдите снова.');
});
submit('manage', async ({ login, action }) => {
  const label = byId('manage').querySelector('option[value="' + action + '"]').textContent;
  if (!confirm(label + ' для ' + login + '?')) return;
  const result = await post(action, { login });
  if (result.token) showSecrets(result);
  else message('Изменения сохранены.');
});

const query = new URLSearchParams(location.search);
if (query.has('external')) {
  run(() => externalReturn(query));
} else if (sessionStorage.getItem(storageKey) && !query.has('oidc')) {
  run(sessions);
} else {
  guest('login');
}
