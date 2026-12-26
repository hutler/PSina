'use strict';

const byId = id => document.getElementById(id);
const access = byId('access');
const field = name => access.elements.namedItem(name);
const storageKey = 'psina.csrf';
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
  clearRotation();
  mode = next;
  challenge = '';
  sessionStorage.removeItem(storageKey);
  document.body.classList.remove('signed-in');
  byId('account').hidden = byId('owner').hidden = byId('logout').hidden = byId('retry').hidden = true;
  byId('guest').hidden = false;
  byId('devices').replaceChildren();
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
    sessionStorage.setItem(storageKey, result.csrf);
    const oidc = new URLSearchParams(location.search).get('oidc');
    if (oidc) {
      location.replace('/oidc/continue?' + oidc);
      return;
    }
    return sessions();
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
  const devices = byId('devices');
  devices.replaceChildren();
  for (const device of state.devices) {
    const item = document.createElement('li');
    const name = document.createElement('strong');
    const meta = document.createElement('small');
    const browser = browserName(device.browser);
    name.textContent = browser + (device.current ? ' · Этот сеанс' : '');
    meta.textContent = device.source + ' · Вход ' + localTime(device.created) + ' · Активность ' + localTime(device.last);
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
  byId('identity').focus();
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

if (sessionStorage.getItem(storageKey) && !new URLSearchParams(location.search).has('oidc')) {
  run(sessions);
} else {
  guest('login');
}
