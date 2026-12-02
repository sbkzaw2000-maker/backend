(function () {
  'use strict';

  const apiBase = String(window.TORNADOCODE_AUTH_API || '').replace(/\/$/, '');

  const widget = document.createElement('aside');
  widget.id = 'tornadocode-auth-widget';
  widget.setAttribute('aria-live', 'polite');
  widget.innerHTML = `
    <style>
      #tornadocode-auth-widget{position:fixed;z-index:2147483000;top:12px;right:12px;font:14px/1.45 Arial,sans-serif;color:#edf7ff}
      #tornadocode-auth-widget *{box-sizing:border-box}
      #tornadocode-auth-widget .tc-card{max-width:min(360px,calc(100vw - 24px));padding:12px 14px;border:1px solid #315164;border-radius:10px;background:#0b1925;box-shadow:0 12px 40px #0008}
      #tornadocode-auth-widget .tc-row{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex-wrap:wrap}
      #tornadocode-auth-widget .tc-button{border:1px solid #54d5ff;border-radius:6px;padding:7px 10px;background:#102b3c;color:#fff;font:inherit;cursor:pointer}
      #tornadocode-auth-widget .tc-button:hover{background:#16425b}
      #tornadocode-auth-widget .tc-muted{color:#b4c6d2;font-size:12px;margin:6px 0 0}
      #tornadocode-auth-widget .tc-form{display:grid;gap:8px;margin-top:10px}
      #tornadocode-auth-widget label{display:grid;gap:4px;font-size:12px;color:#c5d6e0}
      #tornadocode-auth-widget input{width:100%;padding:8px;border:1px solid #456274;border-radius:5px;background:#07131c;color:#fff;font:inherit}
      #tornadocode-auth-widget [hidden]{display:none!important}
      #tc-project-access-overlay{position:fixed;inset:0;z-index:2147482000;display:grid;place-items:center;padding:24px;background:#06101a;color:#edf7ff;font:16px/1.6 Arial,sans-serif;text-align:center}
      #tc-project-access-overlay .tc-overlay-card{max-width:520px;padding:28px;border:1px solid #315164;border-radius:14px;background:#0b1925}
    </style>
    <div class="tc-card">
      <div class="tc-row" id="tc-auth-main"><span id="tc-auth-status">Sprawdzam konto…</span></div>
      <div id="tc-auth-form-area" hidden></div>
      <p class="tc-muted" id="tc-auth-message"></p>
    </div>
  `;
  document.body.appendChild(widget);

  const status = widget.querySelector('#tc-auth-status');
  const main = widget.querySelector('#tc-auth-main');
  const formArea = widget.querySelector('#tc-auth-form-area');
  const message = widget.querySelector('#tc-auth-message');
  const projectPage = document.body.hasAttribute('data-requires-project-access');
  let csrfToken = '';
  let user = null;
  let loading = false;

  function showMessage(text) {
    message.textContent = text || '';
  }

  async function request(path, options) {
    if (!apiBase) throw new Error('Najpierw ustaw adres API w pliku auth-config.js.');
    const response = await fetch(apiBase + path, Object.assign({
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' }
    }, options || {}));
    const data = await response.json().catch(function () { return {}; });
    if (!response.ok) throw new Error(data.error || 'Nie udało się połączyć z serwerem.');
    if (data.csrfToken) csrfToken = data.csrfToken;
    return data;
  }

  function lockProjectPage(text) {
    if (!projectPage || document.getElementById('tc-project-access-overlay')) return;
    document.body.style.overflow = 'hidden';
    const overlay = document.createElement('div');
    overlay.id = 'tc-project-access-overlay';
    overlay.innerHTML = '<div class="tc-overlay-card"><h2>Dostęp do projektów</h2><p></p><p>Zaloguj się, połącz Discorda i poproś administratora o nadanie dostępu.</p></div>';
    overlay.querySelector('p').textContent = text;
    document.body.appendChild(overlay);
  }

  function unlockProjectPage() {
    const overlay = document.getElementById('tc-project-access-overlay');
    if (overlay) overlay.remove();
    document.body.style.overflow = '';
  }

  function render() {
    main.replaceChildren();
    formArea.hidden = true;
    if (loading) {
      status.textContent = 'Łączenie…';
      return;
    }

    if (!user) {
      status.textContent = 'Konto Tornadocode';
      addButton('Zaloguj / utwórz konto', showAuthForm);
      if (projectPage) lockProjectPage('Zaloguj się, aby sprawdzić uprawnienia.');
      return;
    }

    status.textContent = user.email;
    if (user.discordLinked) {
      const linkStatus = user.canCreateProjects
        ? 'Discord połączony · masz dostęp do projektów'
        : 'Discord połączony · oczekiwanie na nadanie dostępu';
      const note = document.createElement('span');
      note.className = 'tc-muted';
      note.textContent = linkStatus;
      main.appendChild(note);
    } else {
      addButton('Połącz Discord', linkDiscord);
    }
    addButton('Wyloguj', logout);

    if (projectPage && user.canCreateProjects) unlockProjectPage();
    else if (projectPage) lockProjectPage('To konto nie ma jeszcze dostępu do tworzenia projektów.');
  }

  function addButton(label, action) {
    const button = document.createElement('button');
    button.className = 'tc-button';
    button.type = 'button';
    button.textContent = label;
    button.addEventListener('click', action);
    main.appendChild(button);
  }

  function showAuthForm() {
    if (!apiBase) {
      showMessage('Najpierw ustaw adres API w pliku auth-config.js.');
      return;
    }
    formArea.hidden = false;
    formArea.innerHTML = `
      <form class="tc-form" id="tc-login-form">
        <label>Email<input name="email" type="email" autocomplete="email" required maxlength="254"></label>
        <label>Hasło (minimum 12 znaków)<input name="password" type="password" autocomplete="current-password" required minlength="12" maxlength="72"></label>
        <div class="tc-row">
          <button class="tc-button" type="submit">Zaloguj</button>
          <button class="tc-button" type="button" id="tc-register">Utwórz konto</button>
        </div>
      </form>`;
    formArea.querySelector('#tc-login-form').addEventListener('submit', function (event) {
      event.preventDefault();
      submitAuth('login', new FormData(event.currentTarget));
    });
    formArea.querySelector('#tc-register').addEventListener('click', function () {
      const form = formArea.querySelector('#tc-login-form');
      submitAuth('register', new FormData(form));
    });
  }

  async function submitAuth(action, formData) {
    if (loading) return;
    loading = true;
    render();
    try {
      const data = await request('/api/auth/' + action, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({
          email: formData.get('email'),
          password: formData.get('password')
        })
      });
      user = data.user;
      showMessage(action === 'register' ? 'Konto utworzone. Teraz połącz Discorda.' : '');
    } catch (error) {
      showMessage(error.message);
    } finally {
      loading = false;
      render();
    }
  }

  async function linkDiscord() {
    if (loading) return;
    loading = true;
    render();
    try {
      const data = await request('/api/discord/link', {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken }
      });
      window.location.assign(data.authorizationUrl);
    } catch (error) {
      showMessage(error.message);
      loading = false;
      render();
    }
  }

  async function logout() {
    if (loading) return;
    loading = true;
    render();
    try {
      const data = await request('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken }
      });
      csrfToken = data.csrfToken;
      user = null;
      showMessage('Wylogowano.');
    } catch (error) {
      showMessage(error.message);
    } finally {
      loading = false;
      render();
    }
  }

  async function initialize() {
    const query = new URLSearchParams(window.location.search);
    if (query.has('discord')) {
      showMessage(query.get('discord') === 'linked'
        ? 'Konto Discord zostało połączone.'
        : 'Nie udało się połączyć konta Discord.');
      query.delete('discord');
      const cleanUrl = window.location.pathname + (query.toString() ? '?' + query.toString() : '') + window.location.hash;
      window.history.replaceState({}, '', cleanUrl);
    }

    if (!apiBase) {
      render();
      showMessage('Ustaw adres API w pliku auth-config.js, aby uruchomić logowanie.');
      if (projectPage) lockProjectPage('Logowanie i weryfikacja dostępu wymagają skonfigurowanego API.');
      return;
    }

    try {
      const data = await request('/api/auth/session');
      user = data.user;
      render();
      if (projectPage && !user) lockProjectPage('Zaloguj się, aby sprawdzić uprawnienia.');
    } catch (error) {
      showMessage(error.message);
      status.textContent = 'Logowanie niedostępne';
      if (projectPage) lockProjectPage('Nie można zweryfikować dostępu. Spróbuj ponownie później.');
    }
  }

  initialize();
})();
