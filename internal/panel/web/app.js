// PortBridge panel page.
//
// Plain JavaScript, no libraries. Everything shown is built with DOM calls and
// textContent, never by pasting text in as HTML, so nothing a server reports can
// turn into script on this page. Requests that change something carry the
// session's anti-forgery token in a header.
'use strict';

(() => {
  const $ = (id) => document.getElementById(id);

  let csrf = '';
  let currentUser = '';
  let currentTab = 'servers';
  let refreshTimer = null;
  let lastServers = '';
  let lastTunnels = '';
  const REFRESH_MS = 10000;

  // ------------------------------------------------------------------- theme

  const THEME_KEY = 'pb-theme';

  function getSavedTheme() {
    try {
      return localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light';
    } catch (e) {
      return 'light';
    }
  }

  function applyTheme(theme) {
    const isDark = theme === 'dark';
    if (isDark) document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
    for (const lbl of document.querySelectorAll('.theme-label')) {
      lbl.textContent = isDark ? 'Light mode' : 'Dark mode';
    }
    try {
      localStorage.setItem(THEME_KEY, isDark ? 'dark' : 'light');
    } catch (e) {
      // Storage may be unavailable in private browsing.
    }
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    applyTheme(current === 'dark' ? 'light' : 'dark');
  }

  applyTheme(getSavedTheme());
  for (const id of ['theme-toggle', 'login-theme-toggle']) {
    const btn = $(id);
    if (btn) btn.addEventListener('click', toggleTheme);
  }

  // ------------------------------------------------------------------ helpers

  // h builds an element: h('p', {class: 'x'}, 'text', child, ...).
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  function panelBasePrefix() {
    const p = window.location.pathname || '/';
    return p.replace(/\/index\.html$/, '').replace(/\/+$/, '');
  }

  async function api(method, path, body) {
    const opts = { method, headers: {}, credentials: 'same-origin', cache: 'no-store' };
    if (method !== 'GET') opts.headers['X-PB-CSRF'] = csrf;
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const reqUrl = path.startsWith('/') ? panelBasePrefix() + path : path;
    let res;
    try {
      res = await fetch(reqUrl, opts);
    } catch (e) {
      throw new ApiError(0, 'The panel cannot be reached right now. Check your connection.');
    }
    let data = null;
    try {
      data = await res.json();
    } catch (e) {
      data = null;
    }
    if (res.status === 401 && path !== '/api/login') {
      showLogin(csrf ? 'You were logged out. Please sign in again.' : '');
      throw new ApiError(401, (data && data.error) || 'Please sign in.');
    }
    if (!res.ok) throw new ApiError(res.status, (data && data.error) || `The panel answered with error ${res.status}.`);
    return data;
  }

  function sentence(s) {
    if (!s) return '';
    s = String(s).trim();
    s = s.charAt(0).toUpperCase() + s.slice(1);
    return /[.!?]$/.test(s) ? s : s + '.';
  }

  function plural(n, one, many) {
    return `${n} ${n === 1 ? one : (many || one + 's')}`;
  }

  function ago(iso) {
    const t = Date.parse(iso);
    if (!t) return '';
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 10) return 'just now';
    if (s < 60) return `${s} seconds ago`;
    if (s < 3600) return `${plural(Math.round(s / 60), 'minute')} ago`;
    if (s < 86400) return `${plural(Math.round(s / 3600), 'hour')} ago`;
    return new Date(t).toLocaleString();
  }

  function duration(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${plural(d, 'day')} ${hr} h`;
    if (hr > 0) return `${hr} h ${m} min`;
    if (m > 0) return `${m} min`;
    return `${sec} s`;
  }

  function ports(list) {
    if (!list || !list.length) return '';
    return list.join(', ');
  }

  // syncChoiceCards keeps .is-selected in sync on .choice-card and .check-card
  function syncChoiceCards(root = document) {
    for (const card of root.querySelectorAll('.choice-card, .check-card')) {
      const inp = card.querySelector('input[type="radio"], input[type="checkbox"]');
      if (inp) card.classList.toggle('is-selected', !!inp.checked);
    }
  }
  document.addEventListener('change', (ev) => {
    if (ev.target && (ev.target.type === 'radio' || ev.target.type === 'checkbox')) {
      syncChoiceCards();
    }
  });

  // setStatus shows a short message at the foot of the page. A problem stays until
  // things work again; good news goes after a little while.
  let statusTimer = null;
  let statusIsProblem = false;
  function setStatus(msg, bad) {
    const el = $('status-line');
    el.textContent = msg || '';
    el.classList.toggle('bad', !!bad);
    statusIsProblem = !!bad;
    if (statusTimer) clearTimeout(statusTimer);
    statusTimer = msg && !bad ? setTimeout(() => setStatus(''), 8000) : null;
  }

  let pointerPressedUntil = 0;
  document.addEventListener('pointerdown', () => { pointerPressedUntil = Date.now() + 900; }, true);
  document.addEventListener('pointerup', () => { pointerPressedUntil = 0; }, true);
  document.addEventListener('pointercancel', () => { pointerPressedUntil = 0; }, true);

  function pickScrollAnchor() {
    const main = $('main');
    if (!main || window.scrollY <= 4) return null;
    const topBar = document.querySelector('.top');
    const topEdge = topBar ? Math.max(0, topBar.getBoundingClientRect().bottom) : 56;
    const vh = window.innerHeight || document.documentElement.clientHeight || 800;
    let spanning = null;
    for (const el of main.querySelectorAll('[data-scroll-anchor]')) {
      if (el.hidden || el.offsetParent === null) continue;
      const r = el.getBoundingClientRect();
      if (r.height <= 0 || r.bottom <= topEdge + 4 || r.top >= vh - 4) continue;
      if (r.top >= topEdge - 6) {
        return { key: el.dataset.scrollAnchor, top: r.top };
      }
      spanning = { key: el.dataset.scrollAnchor, top: r.top };
    }
    return spanning;
  }

  // Re-drawing a list must neither throw away keyboard focus nor scroll-jump
  // the viewport when live traffic updates off-screen summary buttons.
  function keepFocus(draw) {
    const sx = window.scrollX;
    const sy = window.scrollY;
    const anchor = pickScrollAnchor();
    const active = document.activeElement;
    const key = active && active.dataset ? active.dataset.focus : '';
    draw();
    if (key) {
      const el = document.querySelector(`[data-focus="${CSS.escape(key)}"]`);
      if (el && document.activeElement !== el) {
        try {
          el.focus({ preventScroll: true });
        } catch (_) {
          el.focus();
        }
      }
    }
    if (sy > 4 && anchor && anchor.key) {
      const nextEl = document.querySelector(`[data-scroll-anchor="${CSS.escape(anchor.key)}"]`);
      if (nextEl && !nextEl.hidden && nextEl.offsetParent !== null) {
        if (window.scrollY !== sy || window.scrollX !== sx) window.scrollTo(sx, sy);
        const delta = nextEl.getBoundingClientRect().top - anchor.top;
        if (Math.abs(delta) >= 0.5) {
          window.scrollTo(sx, Math.max(0, window.scrollY + delta));
        }
        return;
      }
    }
    if (window.scrollY !== sy || window.scrollX !== sx) {
      window.scrollTo(sx, sy);
    }
  }

  function makeSVG(paths, viewBox) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', viewBox || '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    for (const d of paths) {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', d);
      svg.appendChild(p);
    }
    return svg;
  }

  let activityState = { gen: 0, running: false };
  function isActivityRunning() {
    return !!(activityState && activityState.running);
  }

  // Dialogs give the keyboard back to whatever opened them without scrolling.
  function openDialog(dlg) {
    const key = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focus : '';
    dlg.dataset.returnTo = key || '';
    syncChoiceCards(dlg);
    dlg.showModal();
  }
  const backdropCloseDialogs = new Set(['confirm-dialog', 'msg-dialog', 'code-dialog', 'logs-dialog', 'wp-setup-dialog', 'isp-scanner-dialog']);
  for (const dlg of document.querySelectorAll('dialog')) {
    const hdr = dlg.querySelector('.dialog-header');
    if (hdr && !hdr.querySelector('.dialog-close-x')) {
      const closeBtn = h('button', {
        type: 'button',
        class: 'dialog-close-x',
        title: 'Close',
        'aria-label': 'Close dialog',
        onclick: () => {
          if (dlg.id === 'confirm-dialog' && $('confirm-yes') && $('confirm-yes').disabled) return;
          dlg.close();
        },
      }, '✕');
      hdr.appendChild(closeBtn);
    }
    if (backdropCloseDialogs.has(dlg.id)) {
      dlg.addEventListener('click', (ev) => {
        if (ev.target !== dlg) return;
        if (dlg.id === 'confirm-dialog' && $('confirm-yes') && $('confirm-yes').disabled) return;
        dlg.close();
      });
    }
    dlg.addEventListener('close', () => {
      const key = dlg.dataset.returnTo;
      const el = key ? document.querySelector(`[data-focus="${CSS.escape(key)}"]`) : null;
      if (el) {
        try {
          el.focus({ preventScroll: true });
        } catch (_) {
          el.focus();
        }
      }
    });
  }

  // -------------------------------------------------------------- logging in

  function showLogin(msg) {
    stopRefresh();
    csrf = '';
    activityState.gen++;
    activityState.running = false;
    if ($('activity-dock')) $('activity-dock').hidden = true;
    for (const dlg of document.querySelectorAll('dialog[open]')) dlg.close();
    $('shell').hidden = true;
    $('login').hidden = false;
    $('login-error').textContent = msg || '';
    $('login-user').focus();
  }

  let loadedVersion = '';

  function setDirectLabCount(n) {
    const count = Math.max(0, Number(n) || 0);
    const cnt = $('count-directlab');
    if (cnt) {
      cnt.textContent = String(count);
      cnt.hidden = count === 0;
    }
    const tab = $('tab-directlab');
    if (tab) tab.classList.toggle('has-live', count > 0);
  }

  function enter(me) {
    if ((loadedVersion && me.version && loadedVersion !== me.version) || !$('tn-probe-live') || !$('activity-dock')) {
      window.location.reload();
      return;
    }
    loadedVersion = me.version || loadedVersion;
    csrf = me.csrf;
    currentUser = me.user;
    $('version').textContent = me.version || '';
    if (typeof me.directlab_count === 'number') setDirectLabCount(me.directlab_count);
    $('login').hidden = true;
    $('shell').hidden = false;
    lastServers = lastTunnels = '';
    try {
      const savedTab = sessionStorage.getItem('pb-open-tab');
      if (savedTab && TABS.includes(savedTab)) {
        currentTab = savedTab;
        sessionStorage.removeItem('pb-open-tab');
      }
    } catch (_) {}
    selectTab(currentTab, false);
    startRefresh();
  }

  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = ev.target.querySelector('button[type=submit]');
    const user = $('login-user').value.trim();
    const password = $('login-pass').value;
    if (!user || !password) {
      $('login-error').textContent = 'Enter your username and password.';
      return;
    }
    btn.disabled = true;
    $('login-error').textContent = '';
    try {
      const me = await api('POST', '/api/login', { user, password });
      $('login-pass').value = '';
      enter(me);
    } catch (e) {
      $('login-error').textContent = e.message;
      $('login-pass').select();
    } finally {
      btn.disabled = false;
    }
  });

  $('logout').addEventListener('click', async () => {
    try {
      await api('POST', '/api/logout');
    } catch (e) {
      // Logged out either way.
    }
    showLogin('');
  });

  if ($('account-shortcut')) {
    $('account-shortcut').addEventListener('click', () => {
      selectTab('settings', false);
      if ($('acc-current')) $('acc-current').focus();
    });
  }

  // ------------------------------------------------------------------- tabs

  const TABS = ['servers', 'tunnels', 'websites', 'directlab', 'dns', 'settings'];
  let cfLoadedOnce = false;

  function isWebsiteBridge(t) {
    if (!t) return false;
    const ei = t.edge && t.edge.info ? t.edge.info : null;
    const oi = t.origin && t.origin.info ? t.origin.info : null;
    return !!((ei && ei.website_bridge) || (oi && oi.website_bridge));
  }

  function selectTab(name, focus) {
    currentTab = name;
    if (name === 'dns') cfLoadedOnce = false;
    for (const t of TABS) {
      const on = t === name;
      const tab = $('tab-' + t);
      if (!tab) continue;
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      const view = $('view-' + t);
      if (view) view.hidden = !on;
    }
    const activeTab = $('tab-' + name);
    if (activeTab && typeof activeTab.scrollIntoView === 'function') {
      activeTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    if (focus && activeTab) activeTab.focus();
    refresh();
  }

  for (const t of TABS) {
    const tab = $('tab-' + t);
    if (!tab) continue;
    tab.addEventListener('click', () => selectTab(t, false));
    tab.addEventListener('keydown', (ev) => {
      let i = TABS.indexOf(t);
      if (ev.key === 'ArrowRight') i = (i + 1) % TABS.length;
      else if (ev.key === 'ArrowLeft') i = (i + TABS.length - 1) % TABS.length;
      else if (ev.key === 'Home') i = 0;
      else if (ev.key === 'End') i = TABS.length - 1;
      else return;
      ev.preventDefault();
      selectTab(TABS[i], true);
    });
  }

  // --------------------------------------------------------------- refreshing

  let serversCache = [];
  let tunnelsCache = [];
  let updatesCache = null;

  function updateSummaryStrip() {
    const relays = serversCache.filter((s) => s.group === 'relay');
    const foreigns = serversCache.filter((s) => s.group === 'foreign');
    const relaysOnline = relays.filter((s) => s.online).length;
    const foreignsOnline = foreigns.filter((s) => s.online).length;

    if ($('sum-relays')) {
      $('sum-relays').textContent = String(relays.length);
      $('sum-relays-sub').textContent = relays.length ? `${relaysOnline} of ${relays.length} online` : 'No relay servers yet';
    }
    if ($('sum-foreigns')) {
      $('sum-foreigns').textContent = String(foreigns.length);
      $('sum-foreigns-sub').textContent = foreigns.length ? `${foreignsOnline} of ${foreigns.length} online` : 'No foreign servers yet';
    }

    const totalServers = serversCache.length;
    const cs = $('count-servers');
    if (cs) {
      cs.textContent = String(totalServers);
      cs.hidden = totalServers === 0;
    }

    const vpnTunnels = tunnelsCache.filter((t) => !isWebsiteBridge(t));
    const webBridges = tunnelsCache.filter((t) => isWebsiteBridge(t));
    const totalTunnels = tunnelsCache.length;
    let runningTunnels = 0;
    let activeUsers = 0;
    let activeConns = 0;
    let totalUpBps = 0;
    let totalDownBps = 0;
    for (const t of tunnelsCache) {
      const e = t.edge, o = t.origin;
      const halves = [e, o].filter(Boolean);
      if (halves.length && halves.every((x) => x.info && x.info.running)) runningTunnels++;
      const edgeLive = e && e.info && e.info.live ? e.info.live : null;
      const live = edgeLive || (o && o.info && o.info.live) || null;
      if (edgeLive && typeof edgeLive.active_users === 'number') {
        activeUsers += Number(edgeLive.active_users) || 0;
      } else if (live && typeof live.active_users === 'number') {
        activeUsers += Number(live.active_users) || 0;
      }
      if (live && live.active_sessions) activeConns += Number(live.active_sessions) || 0;
      if (t.traffic) {
        totalUpBps += Number(t.traffic.up_bps) || 0;
        totalDownBps += Number(t.traffic.down_bps) || 0;
      } else if (live) {
        totalUpBps += Number(live.up_bps) || 0;
        totalDownBps += Number(live.down_bps) || 0;
      }
    }

    if ($('sum-tunnels')) {
      $('sum-tunnels').textContent = String(totalTunnels);
      $('sum-tunnels-sub').textContent = totalTunnels ? `${runningTunnels} running now` : 'No tunnels configured';
    }
    if ($('sum-users')) {
      $('sum-users').textContent = String(activeUsers);
      const rateSuffix = fmtDualRate(totalUpBps, totalDownBps);
      $('sum-users-sub').textContent = `${activeUsers === 1 ? '1 unique IP' : activeUsers + ' unique IPs'} · ${activeConns} TCP ${activeConns === 1 ? 'conn' : 'conns'}${rateSuffix ? ' · ' + rateSuffix : ''}`;
    }

    const ct = $('count-tunnels');
    if (ct) {
      ct.textContent = String(vpnTunnels.length);
      ct.hidden = vpnTunnels.length === 0;
    }
    const cw = $('count-websites');
    if (cw) {
      cw.textContent = String(webBridges.length);
      cw.hidden = webBridges.length === 0;
    }
  }

  async function refresh(bg) {
    if ($('shell').hidden) return;
    if (bg && Date.now() < pointerPressedUntil) return;
    try {
      if (currentTab === 'servers') {
        await Promise.all([loadServers(bg), loadTunnels(bg)]);
      } else if (currentTab === 'tunnels' || currentTab === 'websites') {
        await Promise.all([loadTunnels(bg), loadServers(bg)]);
      } else if (currentTab === 'directlab') {
        await Promise.all([loadServers(bg), loadDirectLabs(bg)]);
      } else if (currentTab === 'dns') {
        await Promise.all([loadServers(bg), loadCloudflare(false)]);
      } else {
        await loadSettings();
      }
      if (statusIsProblem) setStatus('');
    } catch (e) {
      if (e.status !== 401 && !(e.status === 0 && isActivityRunning())) {
        setStatus(e.message, true);
      }
    }
  }

  function startRefresh() {
    stopRefresh();
    refreshTimer = setInterval(() => {
      // Settings holds a form; refreshing it would wipe what is being typed.
      if (document.visibilityState === 'visible' && currentTab !== 'settings') refresh(true);
    }, REFRESH_MS);
  }

  function stopRefresh() {
    if (refreshTimer) clearInterval(refreshTimer);
    refreshTimer = null;
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && currentTab !== 'settings') refresh(true);
  });

  // ---------------------------------------------------------------- servers

  let srvSearch = '';
  let srvFilter = 'all';
  let srvDensity = 'detailed';
  try {
    if (localStorage.getItem('pb-srv-density') === 'compact') srvDensity = 'compact';
  } catch (_) {}

  function syncServerBarControls() {
    for (const btn of document.querySelectorAll('[data-srv-filter]')) {
      const on = btn.dataset.srvFilter === srvFilter;
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-pressed', String(on));
    }
    for (const btn of document.querySelectorAll('[data-srv-density]')) {
      const on = btn.dataset.srvDensity === srvDensity;
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-pressed', String(on));
    }
  }
  syncServerBarControls();

  if ($('srv-search')) {
    $('srv-search').addEventListener('input', () => {
      srvSearch = $('srv-search').value.trim().toLowerCase();
      renderServers(serversCache);
    });
  }
  for (const btn of document.querySelectorAll('[data-srv-filter]')) {
    btn.addEventListener('click', () => {
      srvFilter = btn.dataset.srvFilter || 'all';
      syncServerBarControls();
      renderServers(serversCache);
    });
  }
  for (const btn of document.querySelectorAll('[data-srv-density]')) {
    btn.addEventListener('click', () => {
      srvDensity = btn.dataset.srvDensity === 'compact' ? 'compact' : 'detailed';
      try { localStorage.setItem('pb-srv-density', srvDensity); } catch (_) {}
      syncServerBarControls();
      renderServers(serversCache);
    });
  }

  const retryDiagByServer = {};

  if ($('srv-refresh-btn')) {
    $('srv-refresh-btn').addEventListener('click', async () => {
      const btn = $('srv-refresh-btn');
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Checking…';
      try {
        const data = await api('POST', '/api/servers/refresh');
        if (data && typeof data.directlab_count === 'number') {
          setDirectLabCount(data.directlab_count);
        }
        if (data && Array.isArray(data.servers)) {
          serversCache = data.servers;
          updateSummaryStrip();
          lastServers = JSON.stringify(serversCache) + JSON.stringify(updatesCache && updatesCache.servers);
          keepFocus(() => renderServers(serversCache));
        }
        const onCount = serversCache.filter((s) => s.online).length;
        setStatus(`Checked all servers (${onCount}/${serversCache.length} online).`);
      } catch (e) {
        setStatus(e.message, true);
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
        btn.textContent = 'Refresh All';
      }
    });
  }

  async function retryServer(s, btn) {
    if (btn) {
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Trying routes…';
    }
    try {
      const res = await api('POST', `/api/servers/${encodeURIComponent(s.id)}/reconnect`);
      if (res && res.server) {
        const idx = serversCache.findIndex((x) => x.id === s.id);
        if (idx >= 0) serversCache[idx] = res.server;
      }
      if (res && res.ok) {
        delete retryDiagByServer[s.id];
        setStatus(res.message || `Reconnected to ${s.name || s.address}.`);
      } else if (res) {
        retryDiagByServer[s.id] = {
          diagnosis: res.diagnosis || '',
          steps: Array.isArray(res.steps) ? res.steps : [],
        };
        setStatus(res.diagnosis || `${s.name || s.address} is still unreachable.`, true);
      }
      updateSummaryStrip();
      lastServers = '';
      keepFocus(() => renderServers(serversCache));
      if (res && res.ok) refresh();
    } catch (e) {
      setStatus(e.message, true);
      if (btn) {
        btn.classList.remove('is-loading');
        btn.disabled = false;
        btn.textContent = 'Retry';
      }
    }
  }

  function matchesServerFilter(s) {
    if (srvFilter === 'online' && !s.online) return false;
    if (srvFilter === 'offline' && s.online) return false;
    if (!srvSearch) return true;
    const ov = s.overview || {};
    const tNames = ((ov.tunnels) || []).map((t) => t.name || '').join(' ');
    const v6 = (ov.ipv6 || []).join(' ');
    const hay = `${s.name || ''} ${s.address || ''} ${ov.hostname || ''} ${ov.version || ''} ${tNames} ${v6}`.toLowerCase();
    return hay.includes(srvSearch);
  }

  function updateStickyServerColumns() {
    const colR = $('sec-col-relay');
    const colF = $('sec-col-foreign');
    if (!colR || !colF) return;
    colR.classList.remove('column-sticky');
    colF.classList.remove('column-sticky');
    if (window.innerWidth <= 760 || currentTab !== 'servers') return;
    const hR = colR.offsetHeight;
    const hF = colF.offsetHeight;
    if (!hR || !hF || Math.abs(hR - hF) < 90) return;
    if (hR < hF) colR.classList.add('column-sticky');
    else colF.classList.add('column-sticky');
  }
  window.addEventListener('resize', updateStickyServerColumns);

  async function loadServers(bg) {
    const [data] = await Promise.all([api('GET', '/api/servers'), loadUpdates()]);
    if (data && typeof data.directlab_count === 'number') {
      setDirectLabCount(data.directlab_count);
    }
    serversCache = data.servers || [];
    if (dragged || (bg && Date.now() < pointerPressedUntil)) return;
    const text = JSON.stringify(serversCache) + JSON.stringify(updatesCache && updatesCache.servers);
    if (text === lastServers) {
      keepFocus(() => updateSummaryStrip());
      return;
    }
    lastServers = text;
    keepFocus(() => {
      updateSummaryStrip();
      renderServers(serversCache);
    });
  }

  function renderServers(list) {
    const relay = [], foreign = [];
    let relayTotal = 0, relayOnline = 0, foreignTotal = 0, foreignOnline = 0;
    let unassigned = null;
    for (const s of list) {
      if (s.group === 'relay') {
        relayTotal++;
        if (s.online) relayOnline++;
        if (matchesServerFilter(s)) relay.push(serverCard(s));
      } else if (s.group === 'foreign') {
        foreignTotal++;
        if (s.online) foreignOnline++;
        if (matchesServerFilter(s)) foreign.push(serverCard(s));
      } else if (s.this) {
        unassigned = s;
      }
    }
    const rc = $('relay-col-count');
    if (rc) {
      rc.hidden = relayTotal === 0;
      rc.textContent = relay.length !== relayTotal
        ? `${relay.length} shown · ${relayOnline}/${relayTotal} online`
        : `${relayOnline}/${relayTotal} online`;
    }
    const fc = $('foreign-col-count');
    if (fc) {
      fc.hidden = foreignTotal === 0;
      fc.textContent = foreign.length !== foreignTotal
        ? `${foreign.length} shown · ${foreignOnline}/${foreignTotal} online`
        : `${foreignOnline}/${foreignTotal} online`;
    }
    const isCompact = srvDensity === 'compact';
    $('col-relay').classList.toggle('is-compact', isCompact);
    $('col-foreign').classList.toggle('is-compact', isCompact);
    $('this-unassigned').hidden = !unassigned;
    $('this-card').replaceChildren(...(unassigned ? [serverCard(unassigned)] : []));
    const filteredMsg = (srvSearch || srvFilter !== 'all')
      ? 'No matching servers for the current search/filter.'
      : null;
    $('col-relay').replaceChildren(...(relay.length ? relay
      : [h('p', { class: 'empty' }, filteredMsg && relayTotal > 0 ? filteredMsg : 'No relay servers yet. Click "+ Add Server" to add one.')]));
    $('col-foreign').replaceChildren(...(foreign.length ? foreign
      : [h('p', { class: 'empty' }, filteredMsg && foreignTotal > 0 ? filteredMsg : 'No foreign servers yet. Click "+ Add Server" to add one.')]));
    requestAnimationFrame(updateStickyServerColumns);
  }

  function serverState(s) {
    if (s.online) return h('span', { class: 'state ok' }, 'Online');
    if (s.problem === 'not checked yet') return h('span', { class: 'state unknown' }, 'Checking');
    return h('span', { class: 'state bad' }, 'Offline');
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';

  function svgEl(tag, attrs, ...kids) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid);
    }
    return el;
  }

  function fmtBytes(bytes) {
    const b = Number(bytes) || 0;
    const gb = 1024 * 1024 * 1024;
    if (b >= 0.95 * gb) return `${(b / gb).toFixed(1)} GB`;
    const mb = 1024 * 1024;
    return `${Math.round(b / mb)} MB`;
  }

  function fmtTrafficBytes(bytes) {
    const b = Math.max(0, Number(bytes) || 0);
    const kb = 1024;
    const mb = kb * 1024;
    const gb = mb * 1024;
    const tb = gb * 1024;
    if (b < kb) return '0 MB';
    if (b < mb) return `${Math.max(1, Math.round(b / kb))} KB`;
    if (b < gb) return `${(b / mb).toFixed(b >= 100 * mb ? 0 : 1)} MB`;
    if (b < tb) return `${(b / gb).toFixed(b >= 100 * gb ? 1 : 2)} GB`;
    return `${(b / tb).toFixed(2)} TB`;
  }

  function fmtQuotaCap(gbVal) {
    const g = Number(gbVal) || 0;
    if (g <= 0) return 'Unlimited';
    if (g >= 1024 && g % 1024 === 0) return `${g / 1024} TB`;
    return `${Number.isInteger(g) ? g : g.toFixed(1)} GB`;
  }

  function fmtSingleRate(bytesPerSec) {
    const bits = Math.max(0, Number(bytesPerSec) || 0) * 8;
    if (bits >= 1000000000) return `${(bits / 1000000000).toFixed(2)} Gbps`;
    if (bits >= 1000000) return `${(bits / 1000000).toFixed(bits >= 100000000 ? 0 : 1)} Mbps`;
    if (bits >= 10000) return `${Math.round(bits / 1000)} Kbps`;
    return '0 Kbps';
  }

  function fmtDualRate(upBytesPerSec, downBytesPerSec) {
    const up = Math.max(0, Number(upBytesPerSec) || 0);
    const dn = Math.max(0, Number(downBytesPerSec) || 0);
    if ((up + dn) * 8 < 16000) return '';
    return `↑ ${fmtSingleRate(up)} · ↓ ${fmtSingleRate(dn)}`;
  }

  function metricRing(pct) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const r = 17;
    const c = 2 * Math.PI * r;
    const offset = c * (1 - clamped / 100);
    const tone = clamped >= 90 ? 'bad' : (clamped >= 70 ? 'warn' : 'ok');
    return h('div', { class: `metric-ring ring-${tone}`, 'aria-hidden': 'true' },
      svgEl('svg', { viewBox: '0 0 44 44', width: '44', height: '44', class: 'metric-ring-svg' },
        svgEl('circle', { class: 'metric-ring-track', cx: '22', cy: '22', r: String(r) }),
        svgEl('circle', {
          class: 'metric-ring-fill',
          cx: '22',
          cy: '22',
          r: String(r),
          'stroke-dasharray': c.toFixed(2),
          'stroke-dashoffset': offset.toFixed(2),
        })),
      h('span', { class: 'metric-ring-val mono' }, `${Math.round(clamped)}%`));
  }

  function serverMetrics(ov, name) {
    if (!ov) return null;
    const cores = Number(ov.cpu_cores) || 0;
    const memTotal = Number(ov.mem_total_bytes) || 0;
    if (!cores && !memTotal) return null;

    const boxes = [];
    if (cores > 0) {
      const cpuPct = Math.max(0, Math.min(100, Number(ov.cpu_percent) || 0));
      const freePct = Math.max(0, 100 - cpuPct);
      const coresLabel = `${cores} ${cores === 1 ? 'Core' : 'Cores'}`;
      boxes.push(h('div', { class: 'metric-box', title: `CPU usage: ${cpuPct.toFixed(1)}% across ${coresLabel} (${freePct.toFixed(1)}% available)` },
        metricRing(cpuPct),
        h('div', { class: 'metric-info' },
          h('div', { class: 'metric-head' },
            h('span', { class: 'metric-label' }, 'CPU'),
            h('span', { class: 'metric-val mono' }, `${cpuPct.toFixed(1)}%`)),
          h('div', { class: 'metric-sub' }, `${coresLabel} · ${Math.round(freePct)}% free`))));
    }
    if (memTotal > 0) {
      const memAvail = Math.min(memTotal, Math.max(0, Number(ov.mem_avail_bytes) || 0));
      const memUsed = Math.max(0, memTotal - memAvail);
      const memPct = Math.max(0, Math.min(100, Number(ov.mem_used_percent) || ((memUsed * 100) / memTotal)));
      const gb = 1024 * 1024 * 1024;
      const usedTotalStr = memTotal >= 0.9 * gb
        ? `${(memUsed / gb).toFixed(1)} / ${(memTotal / gb).toFixed(1)} GB`
        : `${fmtBytes(memUsed)} / ${fmtBytes(memTotal)}`;
      boxes.push(h('div', { class: 'metric-box', title: `Memory: ${fmtBytes(memUsed)} used of ${fmtBytes(memTotal)} (${fmtBytes(memAvail)} available)` },
        metricRing(memPct),
        h('div', { class: 'metric-info' },
          h('div', { class: 'metric-head' },
            h('span', { class: 'metric-label' }, 'Memory'),
            h('span', { class: 'metric-val mono' }, usedTotalStr)),
          h('div', { class: 'metric-sub' }, `${fmtBytes(memAvail)} available`))));
    }
    return h('div', { class: 'server-metrics', 'aria-label': `CPU and memory usage on ${name}` }, ...boxes);
  }

  function serverCard(s) {
    const ov = s.overview;
    const tunnels = (ov && ov.tunnels) || [];
    const running = tunnels.filter((t) => t.running).length;
    const name = s.name || s.address || 'Server';
    const headingId = 'srv-' + s.id;
    const isDraggable = s.group === 'relay' || s.group === 'foreign';
    const roleClass = s.group === 'relay' ? ' server-relay' : (s.group === 'foreign' ? ' server-foreign' : '');

    const chips = [];
    if (s.address) {
      const ipCopyIcon = () => makeSVG([
        'M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2z',
        'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
      ]);
      const ipCheckIcon = () => makeSVG(['M20 6L9 17l-5-5']);
      const iconSlot = h('span', { class: 'chip-copy-ico', 'aria-hidden': 'true' }, ipCopyIcon());
      chips.push(h('button', {
        type: 'button',
        class: 'meta-chip chip-ip chip-ip-copy',
        draggable: 'false',
        title: `Copy IP address ${s.address}`,
        'aria-label': `Copy IP address ${s.address}`,
        'data-focus': `srv-${s.id}-copy-ip`,
        ondragstart: (ev) => { ev.preventDefault(); ev.stopPropagation(); },
        onmousedown: (ev) => { ev.stopPropagation(); },
        onclick: async (ev) => {
          ev.stopPropagation();
          const btn = ev.currentTarget;
          await copyTextSilent(s.address);
          btn.classList.add('is-copied');
          iconSlot.replaceChildren(ipCheckIcon());
          setStatus(`Copied ${s.address} to clipboard.`);
          if (btn._copyTimer) clearTimeout(btn._copyTimer);
          btn._copyTimer = setTimeout(() => {
            btn.classList.remove('is-copied');
            iconSlot.replaceChildren(ipCopyIcon());
          }, 1500);
        },
      },
        h('span', { class: 'chip-ip-val' }, s.address),
        iconSlot));
    }
    if (ov && ov.version) chips.push(h('span', { class: 'meta-chip' }, 'PortBridge ' + ov.version));
    chips.push(h('span', { class: 'meta-chip' }, tunnels.length ? `${plural(tunnels.length, 'tunnel')} (${running} running)` : 'No tunnels'));
    let srvUpBps = 0, srvDownBps = 0, srvTotalBytes = 0;
    for (const ti of tunnels) {
      if (ti.running && ti.live) {
        srvUpBps += Number(ti.live.up_bps) || 0;
        srvDownBps += Number(ti.live.down_bps) || 0;
      }
    }
    if (tunnelsCache && tunnelsCache.length) {
      for (const tv of tunnelsCache) {
        const onThis = (tv.edge && tv.edge.server_id === s.id) || (tv.origin && tv.origin.server_id === s.id);
        if (onThis && tv.traffic) {
          srvTotalBytes += (Number(tv.traffic.total_up) || 0) + (Number(tv.traffic.total_down) || 0);
        }
      }
    } else {
      for (const ti of tunnels) {
        if (ti.live) srvTotalBytes += (Number(ti.live.bytes_up) || 0) + (Number(ti.live.bytes_down) || 0);
      }
    }
    const srvRateStr = s.online ? fmtDualRate(srvUpBps, srvDownBps) : '';
    if (srvRateStr) {
      chips.push(h('span', { class: 'meta-chip mono', title: 'Aggregate live throughput across tunnels on this server' }, srvRateStr));
    }
    if (srvTotalBytes >= 1024 * 1024) {
      chips.push(h('span', { class: 'meta-chip mono', title: 'Cumulative bandwidth transferred across tunnels on this server' }, `Traffic ${fmtTrafficBytes(srvTotalBytes)}`));
    }
    if (ov && (Number(ov.cpu_cores) > 0 || Number(ov.mem_total_bytes) > 0)) {
      const cpuStr = Number(ov.cpu_cores) > 0 ? `CPU ${Math.round(Number(ov.cpu_percent) || 0)}%` : '';
      const memTotal = Number(ov.mem_total_bytes) || 0;
      const memAvail = Math.min(memTotal, Math.max(0, Number(ov.mem_avail_bytes) || 0));
      const memPct = memTotal > 0 ? Math.round(Number(ov.mem_used_percent) || (((memTotal - memAvail) * 100) / memTotal)) : 0;
      const ramStr = memTotal > 0 ? `RAM ${memPct}%` : '';
      const compactLoad = [cpuStr, ramStr].filter(Boolean).join(' · ');
      if (compactLoad) chips.push(h('span', { class: 'meta-chip chip-compact-load', title: 'Live CPU & Memory load' }, compactLoad));
    }

    const badges = [];
    if (s.this) badges.push(h('span', { class: 'badge badge-accent' }, 'Panel Host (This Server)'));
    if (s.calls_panel || s.route === 'hub') {
      badges.push(h('span', { class: 'badge', title: 'This server connects in to the panel over /hub/poll.' },
        'Callback Mode'));
    } else if (s.route === 'stealth') {
      badges.push(h('span', { class: 'badge badge-accent', title: 'Reached using Chrome uTLS + fragmented ClientHello.' },
        'Stealth TLS'));
    } else if (s.route === 'ipv6') {
      badges.push(h('span', { class: 'badge', title: 'Reached directly over IPv6.' },
        'IPv6 Route'));
    } else if (s.route === 'jump') {
      badges.push(h('span', { class: 'badge badge-accent', title: 'Reached end-to-end with pinned TLS via an online peer server.' },
        'Via Peer Jump'));
    }
    if (ov && ov.bbr_active) {
      badges.push(h('span', { class: 'badge badge-ok', title: 'BBR TCP congestion control is active on this server.' }, 'BBR Active'));
    } else if (ov && ov.congestion_control) {
      badges.push(h('span', { class: 'badge', title: `TCP congestion control: ${ov.congestion_control}` }, `TCP: ${ov.congestion_control}`));
    }
    if (ov && ov.abuse_shield_active) {
      const btNote = ov.abuse_block_torrent !== false ? ' + BitTorrent/P2P blocked' : '';
      badges.push(h('span', {
        class: 'badge badge-ok',
        title: `Outbound Abuse & Netscan Shield active on this server${btNote}.`,
      }, 'Abuse Shield'));
    }

    if (s.online) delete retryDiagByServer[s.id];

    let problem = null;
    if (!s.online && s.problem && s.problem !== 'not checked yet') {
      const diag = retryDiagByServer[s.id];
      let text = sentence((diag && diag.diagnosis) || s.problem);
      if (s.last_seen) text += ` Last seen ${ago(s.last_seen)}.`;
      const actionBtns = [
        h('button', {
          type: 'button',
          'data-focus': `srv-${s.id}-retry`,
          'aria-label': `Retry connecting to ${name} now`,
          onclick: (ev) => retryServer(s, ev.currentTarget),
        }, 'Retry'),
      ];
      if (!s.this) {
        actionBtns.push(h('button', {
          type: 'button',
          'data-focus': `srv-${s.id}-repair-inline`,
          'aria-label': `Repair or reconnect ${name}`,
          onclick: () => openRepairServer(s),
        }, 'Repair'));
      }
      const stepsList = diag && Array.isArray(diag.steps) && diag.steps.length
        ? h('details', { class: 'retry-steps' },
            h('summary', null, `Route check details (${plural(diag.steps.length, 'path')} tested)`),
            h('ul', null, diag.steps.map((st) => h('li', null, `${st.route}: ${st.detail}`))))
        : null;
      problem = h('div', { class: 'problem', role: 'status' },
        h('div', { class: 'problem-row' },
          h('span', { class: 'problem-text' }, text),
          h('div', { class: 'problem-actions' }, ...actionBtns)),
        stepsList);
    }

    const mini = tunnels.length ? h('ul', { class: 'mini', 'aria-label': `Tunnels on ${name}` },
      tunnels.map((t) => {
        const isV6 = String(t.peer_ip || '').includes(':') || String(t.local_ip || '').includes(':');
        const modeTag = (t.mode === 'reverse' ? 'Reverse' : 'Direct') + (isV6 ? ' (IPv6)' : '');
        const detail = [modeTag, shortLinkLabel(t)].filter(Boolean).join(' · ');
        return h('li', null,
          h('div', { class: 'mini-left' },
            h('span', { class: 'state ' + (t.running ? 'ok' : 'bad') }, t.running ? 'Running' : 'Stopped'),
            ' ',
            h('span', null, t.name)),
          detail ? h('span', { class: 'mini-right' }, detail) : null);
      })) : null;

    const upd = updatesCache && (updatesCache.servers || []).find((u) => u.id === s.id);
    const sshUpdate = upd && upd.needs_ssh ? h('p', { class: 'problem' },
      `Its PortBridge (${upd.version}) is older than the panel's and needs a one-time SSH upgrade. `,
      h('button', { type: 'button', class: 'link', 'data-focus': `srv-${s.id}-ssh`, onclick: () => openSSHUpdate(s) },
        'Upgrade via SSH')) : null;

    const compactClass = srvDensity === 'compact' ? ' is-compact' : '';
    const card = h('article', {
      class: 'card server' + roleClass + compactClass,
      'aria-labelledby': headingId,
      'data-scroll-anchor': 'srv:' + s.id,
    },
      h('div', { class: 'head' },
        h('div', { class: 'server-title-wrap' },
          isDraggable ? h('span', { class: 'drag-grip', 'aria-hidden': 'true', title: 'Drag onto a server in the other column to link them' }, '⠿') : null,
          h('h4', { id: headingId }, name)),
        serverState(s)),
      h('div', { class: 'meta-chips' }, chips),
      badges.length ? h('div', { class: 'badges' }, badges) : null,
      serverMetrics(ov, name),
      problem,
      sshUpdate,
      mini,
      h('div', { class: 'actions' },
        isDraggable
          ? h('button', { type: 'button', 'data-focus': `srv-${s.id}-tunnel`, 'aria-label': `New tunnel with ${name}`, onclick: () => openNewTunnel(s.group === 'relay' ? s.id : '', s.group === 'foreign' ? s.id : '') }, '+ New Tunnel')
          : null,
        h('button', { type: 'button', 'data-focus': `srv-${s.id}-tune`, 'aria-label': `Network tuning for ${name}`, onclick: () => openServerTune(s) },
          'Network Tuning'),
        h('button', { type: 'button', 'data-focus': `srv-${s.id}-fw`, 'aria-label': `Firewall and Outbound Abuse Shield for ${name}`, onclick: () => openServerFirewall(s) },
          'Firewall & Shield'),
        !s.online && !s.this
          ? h('button', { type: 'button', 'data-focus': `srv-${s.id}-repair`, 'aria-label': `Repair or reconnect ${name}`, onclick: () => openRepairServer(s) },
              'Repair')
          : null,
        h('button', { type: 'button', 'data-focus': `srv-${s.id}-share`, 'aria-label': `Share ${name} with another panel`, onclick: () => openShareServer(s) },
          'Share'),
        h('button', { type: 'button', 'data-focus': `srv-${s.id}-edit`, 'aria-label': `Edit ${name}`, onclick: () => openEdit(s) },
          'Edit'),
        s.this ? null : h('button', { type: 'button', class: 'danger-text', 'data-focus': `srv-${s.id}-remove`, 'aria-label': `Remove ${name} from the panel`, onclick: () => confirmRemove(s) },
          'Remove')));
    makeDraggable(card, s);
    return card;
  }

  // Dragging a relay server onto a foreign one (or the other way round) starts
  // a new tunnel between them. "New Tunnel" on each card does the same from the
  // keyboard.
  let dragged = null;

  function makeDraggable(card, s) {
    if (s.group !== 'relay' && s.group !== 'foreign') return;
    card.draggable = true;
    card.addEventListener('dragstart', (ev) => {
      if (ev.target && ev.target.closest && ev.target.closest('button, a, input, select, textarea')) {
        ev.preventDefault();
        return;
      }
      dragged = s;
      ev.dataTransfer.effectAllowed = 'link';
      ev.dataTransfer.setData('text/plain', s.id);
      card.classList.add('dragging');
    });
    card.addEventListener('dragend', () => {
      dragged = null;
      card.classList.remove('dragging');
      for (const c of document.querySelectorAll('.drop-target')) c.classList.remove('drop-target');
    });
    card.addEventListener('dragover', (ev) => {
      if (!dragged || dragged.group === s.group) return;
      ev.preventDefault();
      ev.dataTransfer.dropEffect = 'link';
      card.classList.add('drop-target');
    });
    card.addEventListener('dragleave', () => card.classList.remove('drop-target'));
    card.addEventListener('drop', (ev) => {
      ev.preventDefault();
      card.classList.remove('drop-target');
      if (!dragged || dragged.group === s.group) return;
      const relay = dragged.group === 'relay' ? dragged : s;
      const foreign = dragged.group === 'foreign' ? dragged : s;
      dragged = null;
      openNewTunnel(relay.id, foreign.id);
    });
  }

  for (const btn of document.querySelectorAll('[data-this-group]')) {
    btn.addEventListener('click', async () => {
      try {
        await api('PATCH', '/api/servers/this', { group: btn.dataset.thisGroup });
        lastServers = '';
        await refresh();
      } catch (e) {
        setStatus(e.message, true);
      }
    });
  }

  // Editing / Renaming / Moving

  let editing = null;

  function openEdit(s) {
    editing = s;
    $('edit-title').textContent = s.this ? 'Edit This Server' : `Edit ${s.name || s.address}`;
    $('edit-name').value = s.name || '';
    for (const r of document.querySelectorAll('input[name="edit-group"]')) r.checked = r.value === s.group;
    $('edit-error').textContent = '';
    openDialog($('edit-dialog'));
    $('edit-name').focus();
  }

  $('edit-cancel').addEventListener('click', () => $('edit-dialog').close());

  $('edit-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const checked = document.querySelector('input[name="edit-group"]:checked');
    const name = $('edit-name').value.trim();
    if (!checked) {
      $('edit-error').textContent = 'Select a server role.';
      return;
    }
    if (!name && !editing.this) {
      $('edit-error').textContent = 'Enter a display name.';
      return;
    }
    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      await api('PATCH', '/api/servers/' + encodeURIComponent(editing.id), { name, group: checked.value });
      $('edit-dialog').close();
      lastServers = '';
      await refresh();
    } catch (e) {
      $('edit-error').textContent = e.message;
    } finally {
      btn.disabled = false;
    }
  });

  // Removing

  let confirmAction = null;

  function openConfirm(title, text, yes, action) {
    const isDanger = /^(delete|remove|reset)\b/i.test(String(yes || '').trim());
    $('confirm-title').textContent = title;
    $('confirm-text').textContent = text;
    const yesBtn = $('confirm-yes');
    yesBtn.textContent = yes;
    yesBtn.dataset.origLabel = yes;
    yesBtn.className = isDanger ? 'danger' : 'primary';
    yesBtn.disabled = false;
    $('confirm-no').disabled = false;
    const iconBox = $('confirm-icon');
    if (iconBox) {
      iconBox.className = 'confirm-badge ' + (isDanger ? 'is-danger' : 'is-info');
      iconBox.replaceChildren(isDanger
        ? makeSVG(['M3 6h18', 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2', 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6', 'M10 11v6', 'M14 11v6'])
        : makeSVG(['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', 'M9 12l2 2 4-4']));
    }
    if ($('confirm-loading-wrap')) $('confirm-loading-wrap').hidden = true;
    $('confirm-error').textContent = '';
    confirmAction = action;
    openDialog($('confirm-dialog'));
    $('confirm-no').focus();
  }

  // Resolves true only if the person accepts the fingerprint shown.
  function confirmHostKey(address, fingerprint, viaName) {
    return new Promise((resolve) => {
      let ok = false;
      $('confirm-dialog').addEventListener('close', () => resolve(ok), { once: true });
      const routeNote = viaName ? ` (reached via jump server "${viaName}")` : '';
      openConfirm(`Is this the right server?`,
        `${address}${routeNote} shows this SSH fingerprint: ${fingerprint}. ` +
        'If you can, compare it with the one on the server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub, or the other ssh_host_*_key.pub files). ' +
        'Your password or key is only sent to a server that shows exactly this.',
        'Yes, continue', async () => { ok = true; });
    });
  }

  $('confirm-no').addEventListener('click', () => $('confirm-dialog').close());
  $('confirm-yes').addEventListener('click', async () => {
    const btn = $('confirm-yes');
    const orig = btn.dataset.origLabel || btn.textContent;
    btn.disabled = true;
    btn.classList.add('is-loading');
    if (/^delete/i.test(orig)) {
      btn.textContent = 'Deleting…';
    } else if (/^remove/i.test(orig)) {
      btn.textContent = 'Removing…';
    } else {
      btn.textContent = 'Working…';
    }
    $('confirm-no').disabled = true;
    $('confirm-error').textContent = '';
    if ($('confirm-loading-wrap')) $('confirm-loading-wrap').hidden = false;
    try {
      await confirmAction();
      $('confirm-dialog').close();
    } catch (e) {
      $('confirm-error').textContent = e.message;
    } finally {
      if ($('confirm-loading-wrap')) $('confirm-loading-wrap').hidden = true;
      btn.classList.remove('is-loading');
      btn.textContent = orig;
      btn.disabled = false;
      $('confirm-no').disabled = false;
    }
  });

  function confirmRemove(s) {
    const name = s.name || s.address;
    openConfirm(`Remove ${name} from the panel?`,
      'PortBridge and any active tunnels on that server will continue running untouched. This only unlinks it from the panel, and you can add it back anytime.',
      'Remove from Panel',
      async () => {
        await api('DELETE', '/api/servers/' + encodeURIComponent(s.id));
        lastServers = '';
        await refresh();
      });
  }

  // ------------------------------------------------------------ adding a server

  let keyFromFile = '';

  function authKind() {
    const c = document.querySelector('input[name="auth"]:checked');
    return c ? c.value : 'password';
  }

  function showAuth() {
    const kind = authKind();
    const usr = ($('add-user') && $('add-user').value.trim()) || 'root';
    $('auth-password').hidden = kind !== 'password';
    $('auth-key').hidden = kind !== 'key';
    $('auth-file').hidden = kind !== 'file';
    $('auth-passphrase').hidden = kind === 'password';
    if ($('auth-sudo')) $('auth-sudo').hidden = usr === 'root';
    if (kind === 'password') $('add-passphrase').value = '';
    syncChoiceCards($('add-dialog'));
  }
  if ($('add-user')) {
    $('add-user').addEventListener('input', showAuth);
  }
  for (const r of document.querySelectorAll('input[name="auth"]')) {
    r.addEventListener('change', () => {
      $('add-passphrase').value = '';
      showAuth();
    });
  }

  function clearSecrets() {
    $('add-password').value = '';
    if ($('add-sudo-password')) $('add-sudo-password').value = '';
    $('add-key').value = '';
    $('add-passphrase').value = '';
    $('add-file').value = '';
    if ($('add-link-code')) $('add-link-code').value = '';
    keyFromFile = '';
  }

  $('add-file').addEventListener('change', () => {
    keyFromFile = '';
    $('add-error').textContent = '';
    const f = $('add-file').files[0];
    if (!f) return;
    if (f.size > 64 * 1024) {
      $('add-error').textContent = 'That file is too large to be an SSH private key.';
      $('add-file').value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = () => { keyFromFile = String(reader.result || ''); };
    reader.onerror = () => { $('add-error').textContent = 'Could not read that file.'; };
    reader.readAsText(f);
  });

  let addMode = { kind: 'add' };
  let joinPollTimer = null;

  function stopJoinPoll() {
    if (joinPollTimer) {
      clearTimeout(joinPollTimer);
      joinPollTimer = null;
    }
  }

  function resetJoinPane() {
    stopJoinPoll();
    if ($('join-cmd-wrap')) $('join-cmd-wrap').hidden = true;
    if ($('join-cmd-text')) $('join-cmd-text').value = '';
    if ($('join-panel-alt')) $('join-panel-alt').hidden = true;
    if ($('join-panel-cmd-text')) $('join-panel-cmd-text').value = '';
    if ($('join-wait-box')) $('join-wait-box').hidden = false;
    if ($('join-done-msg')) {
      $('join-done-msg').hidden = true;
      $('join-done-msg').textContent = '';
    }
  }

  function addMethodKind() {
    const c = document.querySelector('input[name="add-method"]:checked');
    return c ? c.value : 'ssh';
  }

  function populateAddViaOptions(excludeAddr) {
    const targets = [$('add-via'), $('add-link-via')].filter(Boolean);
    if (!targets.length) return;
    const onlinePeers = serversCache.filter((s) => !s.this && s.online && (!excludeAddr || s.address !== excludeAddr));
    for (const sel of targets) {
      const prev = sel.value || 'auto';
      const opts = [
        h('option', { value: 'auto' }, 'Auto — Try Direct (IPv4/IPv6), then jump via online server'),
        h('option', { value: 'direct' }, 'Direct from Panel only (no jump)'),
      ];
      for (const s of onlinePeers) {
        const role = s.group === 'foreign' ? 'Foreign' : 'Relay';
        opts.push(h('option', { value: s.id }, `Jump via ${s.name || s.address} (${role} · ${s.address})`));
      }
      sel.replaceChildren(...opts);
      if (Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      } else {
        sel.value = 'auto';
      }
    }
  }

  function syncAddMethodUI() {
    const add = addMode.kind === 'add';
    const repair = addMode.kind === 'repair';
    const showMethods = add || repair;
    const method = showMethods ? addMethodKind() : 'ssh';
    const isJoin = showMethods && method === 'join';
    const isLink = add && method === 'link';
    if (!isJoin) stopJoinPoll();
    if ($('add-method-box')) $('add-method-box').hidden = !showMethods;
    if ($('add-method-link-card')) $('add-method-link-card').hidden = !add;
    if ($('add-method-grid')) {
      $('add-method-grid').classList.toggle('cols-3', add);
      $('add-method-grid').classList.toggle('cols-2', !add);
    }
    if ($('add-ssh-pane')) $('add-ssh-pane').hidden = isJoin || isLink;
    if ($('add-address-wrap')) $('add-address-wrap').hidden = !(add || repair);
    if ($('add-join-pane')) $('add-join-pane').hidden = !isJoin;
    if ($('add-link-pane')) $('add-link-pane').hidden = !isLink;
    $('add-submit').hidden = isJoin;
    $('add-submit').textContent = isLink
      ? 'Link Server'
      : (add ? 'Add Server' : (repair ? 'Repair Server' : 'Upgrade Server'));
    $('add-cancel').textContent = isJoin ? 'Close' : 'Cancel';
    syncChoiceCards($('add-dialog'));
  }

  for (const r of document.querySelectorAll('input[name="add-method"]')) {
    r.addEventListener('change', () => {
      $('add-error').textContent = '';
      syncAddMethodUI();
    });
  }

  if ($('add-link-code')) {
    $('add-link-code').addEventListener('input', () => {
      const raw = $('add-link-code').value.trim().replace(/^["'`]|["'`]$/g, '');
      if (!raw.startsWith('pbpanel://')) return;
      try {
        const b64 = raw.slice('pbpanel://'.length).replace(/-/g, '+').replace(/_/g, '/');
        const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
        const sp = JSON.parse(atob(b64 + pad));
        if (sp && (sp.g === 'relay' || sp.g === 'foreign') && !document.querySelector('input[name="group"]:checked')) {
          const r = document.querySelector(`input[name="group"][value="${sp.g}"]`);
          if (r) {
            r.checked = true;
            syncChoiceCards($('add-dialog'));
          }
        }
        if (sp && sp.n && $('add-name') && !$('add-name').value.trim()) {
          $('add-name').placeholder = `${sp.n} (inherited from link code)`;
        }
      } catch (_) {}
    });
  }

  async function copyTextSilent(text) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (_) {}
      ta.remove();
    }
  }

  async function copyTextWithButton(text, btn, defaultLabel) {
    if (!text) return;
    await copyTextSilent(text);
    if (btn) {
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = defaultLabel; }, 1800);
    }
  }

  if ($('join-copy-btn')) {
    $('join-copy-btn').addEventListener('click', () => {
      copyTextWithButton($('join-cmd-text').value, $('join-copy-btn'), 'Copy Command');
    });
  }
  if ($('join-panel-copy-btn')) {
    $('join-panel-copy-btn').addEventListener('click', () => {
      copyTextWithButton($('join-panel-cmd-text').value, $('join-panel-copy-btn'), 'Copy Offline Command');
    });
  }

  if ($('join-gen-btn')) {
    $('join-gen-btn').addEventListener('click', async () => {
      const err = $('add-error');
      err.textContent = '';
      const repairing = addMode.kind === 'repair';
      let ticketReq;
      if (repairing) {
        ticketReq = {
          group: (addMode.server && addMode.server.group) || '',
          name: (addMode.server && addMode.server.name) || '',
          repair_id: addMode.server.id,
        };
      } else {
        const group = document.querySelector('input[name="group"]:checked');
        if (!group) {
          err.textContent = 'Select whether this is a Relay (Iran) or Foreign server first.';
          return;
        }
        ticketReq = {
          group: group.value,
          name: ($('add-name') && $('add-name').value.trim()) || '',
        };
      }
      const btn = $('join-gen-btn');
      btn.disabled = true;
      btn.classList.add('is-loading');
      resetJoinPane();
      try {
        const res = await api('POST', '/api/join-tickets', ticketReq);
        $('join-cmd-text').value = res.command || '';
        if (res.panel_command && $('join-panel-alt') && $('join-panel-cmd-text')) {
          $('join-panel-cmd-text').value = res.panel_command;
          $('join-panel-alt').hidden = false;
        }
        $('join-cmd-wrap').hidden = false;
        $('join-wait-box').hidden = false;
        const pollTicket = async () => {
          if (!$('add-dialog').open || addMethodKind() !== 'join') return;
          try {
            const st = await api('GET', '/api/join-tickets/' + encodeURIComponent(res.ticket_id));
            if (st && st.done) {
              stopJoinPoll();
              $('join-wait-box').hidden = true;
              if (st.server_id) delete retryDiagByServer[st.server_id];
              $('join-done-msg').textContent = repairing
                ? `Success: reconnected "${st.server_name || 'server'}" — it is back online.`
                : `Success: paired "${st.server_name || 'server'}" — it is now in your server list.`;
              $('join-done-msg').hidden = false;
              lastServers = '';
              refresh();
              return;
            }
          } catch (pe) {
            if (pe.status === 404) {
              stopJoinPoll();
              $('join-wait-box').hidden = true;
              err.textContent = pe.message;
              return;
            }
          }
          joinPollTimer = setTimeout(pollTicket, 2000);
        };
        joinPollTimer = setTimeout(pollTicket, 2000);
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
      }
    });
  }

  function setAddMode(mode) {
    const wasRepair = addMode.kind === 'repair';
    addMode = mode;
    const add = mode.kind === 'add';
    const repair = mode.kind === 'repair';
    resetJoinPane();
    if (add || repair) {
      const sshRadio = document.querySelector('input[name="add-method"][value="ssh"]');
      if (sshRadio) sshRadio.checked = true;
    }
    if (repair) {
      $('add-address').value = (mode.server && mode.server.address) || '';
    } else if (add && wasRepair) {
      $('add-address').value = '';
    }
    if ($('add-method-ssh-title')) $('add-method-ssh-title').textContent = repair ? 'Repair via SSH' : 'SSH Auto-Setup';
    if ($('add-method-join-title')) $('add-method-join-title').textContent = repair ? '1-Line Reconnect Command' : '1-Line Join Command';
    if ($('join-gen-btn')) $('join-gen-btn').textContent = repair ? 'Generate 1-Line Reconnect Command' : 'Generate 1-Line Join Command';
    populateAddViaOptions(add ? '' : (mode.server && mode.server.address));
    $('add-only').hidden = !add;
    $('add-only-name').hidden = !add;
    $('add-update-row').hidden = !(add || repair);
    const srvLabel = (mode.server && (mode.server.name || mode.server.address)) || 'Server';
    if ($('add-name')) $('add-name').placeholder = 'e.g. Iran-Asiatech or Germany-Hetzner';
    $('add-title').textContent = add
      ? 'Add a Server'
      : (repair ? `Repair / Reconnect ${srvLabel}` : `Upgrade ${srvLabel} via SSH`);
    $('add-intro').textContent = add
      ? 'Connect via SSH once, pair via a 1-Line Join Command, or link a server already managed by another PortBridge panel. SSH credentials are never stored.'
      : (repair
        ? 'Reconnects this existing server in place without losing its tunnels or settings — either via SSH (Direct or Peer Jump) or with a 1-Line Reconnect Command.'
        : 'This server runs an older PortBridge version from before one-click updates. Enter its SSH login once to upgrade it; future updates will work with one click.');
    $('add-submit').textContent = add ? 'Add Server' : (repair ? 'Repair Server' : 'Upgrade Server');
    $('add-form').hidden = false;
    $('add-error').textContent = '';
    syncAddMethodUI();
    showAuth();
  }

  function openSSHUpdate(s) {
    setAddMode({ kind: 'ssh-update', server: s });
    openDialog($('add-dialog'));
    $('add-user').focus();
  }

  function openRepairServer(s) {
    setAddMode({ kind: 'repair', server: s });
    openDialog($('add-dialog'));
    $('add-user').focus();
  }

  $('add-server').addEventListener('click', () => {
    setAddMode({ kind: 'add' });
    openDialog($('add-dialog'));
    const first = document.querySelector('input[name="group"]:checked') || document.querySelector('input[name="group"]');
    first.focus();
  });

  $('add-cancel').addEventListener('click', () => {
    clearSecrets();
    $('add-dialog').close();
  });
  // However the window is closed, Escape included, the password or key typed in
  // it is gone. Otherwise it would still be sitting in the form for the next
  // server the window is opened for.
  $('add-dialog').addEventListener('close', () => {
    stopJoinPoll();
    clearSecrets();
  });

  $('add-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const err = $('add-error');
    err.textContent = '';
    const group = document.querySelector('input[name="group"]:checked');

    if (addMode.kind === 'add' && addMethodKind() === 'link') {
      const code = ($('add-link-code') && $('add-link-code').value.trim()) || '';
      if (!code) {
        err.textContent = 'Paste the pbpanel:// Server Link Code from your other panel.';
        if ($('add-link-code')) $('add-link-code').focus();
        return;
      }
      const btn = $('add-submit');
      btn.disabled = true;
      btn.classList.add('is-loading');
      try {
        const res = await api('POST', '/api/servers/link', {
          code,
          name: ($('add-name') && $('add-name').value.trim()) || '',
          group: group ? group.value : '',
          via_server: ($('add-link-via') && $('add-link-via').value) || 'auto',
        });
        clearSecrets();
        $('add-dialog').close();
        lastServers = '';
        await refresh();
        const extra = res.note ? ' ' + res.note : '';
        setStatus(`Linked "${res.name}" (${res.address}) with ${plural(res.tunnels || 0, 'tunnel')}.${extra}`);
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
      }
      return;
    }

    const address = $('add-address').value.trim();
    const port = Number($('add-port').value || 22);
    const kind = authKind();
    if (kind === 'file' && !keyFromFile.trim()) {
      const f = $('add-file').files && $('add-file').files[0];
      if (f) {
        if (f.size > 64 * 1024) {
          err.textContent = 'That file is too large to be an SSH private key.';
          return;
        }
        try {
          keyFromFile = await f.text();
        } catch (_) {
          err.textContent = 'Could not read that file.';
          return;
        }
      }
    }
    const viaServer = ($('add-via') && $('add-via').value) || 'auto';
    const body = {
      name: $('add-name').value.trim(),
      group: group ? group.value : '',
      address,
      ssh_port: port,
      user: $('add-user').value.trim() || 'root',
      allow_update: $('add-update').checked,
      via_server: viaServer,
    };
    if (kind === 'password') body.password = $('add-password').value;
    else body.private_key = kind === 'key' ? $('add-key').value : keyFromFile;
    if (kind !== 'password' && $('add-passphrase').value) body.passphrase = $('add-passphrase').value;
    if ($('add-sudo-password') && $('add-sudo-password').value) body.sudo_password = $('add-sudo-password').value;

    const updating = addMode.kind === 'ssh-update';
    const repairing = addMode.kind === 'repair';
    if (updating) {
      delete body.name;
      delete body.group;
      delete body.address;
      delete body.allow_update;
    } else if (repairing) {
      delete body.name;
      delete body.group;
    }
    if (!updating && !repairing && !body.group) { err.textContent = 'Select whether this is a Relay (Iran) or Foreign server.'; return; }
    if (!updating && !address) { err.textContent = 'Enter the server IP address or hostname.'; $('add-address').focus(); return; }
    if (!Number.isInteger(port) || port < 1 || port > 65535) { err.textContent = 'SSH port must be between 1 and 65535.'; return; }
    if (kind === 'password' && !body.password) { err.textContent = 'Enter the SSH password.'; $('add-password').focus(); return; }
    if (kind === 'key' && !body.private_key.trim()) { err.textContent = 'Paste the SSH private key (OpenSSH, PEM, or PuTTY .ppk).'; $('add-key').focus(); return; }
    if (kind === 'file' && !body.private_key.trim()) { err.textContent = 'Select the SSH private key file (OpenSSH, PEM, or PuTTY .ppk).'; $('add-file').focus(); return; }

    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      // The server's SSH fingerprint is shown first, and the password or key is
      // only sent to a server that shows exactly that one.
      const hostAddr = updating ? addMode.server.address : address;
      const fp = await api('POST', '/api/servers/hostkey', {
        address: hostAddr,
        ssh_port: port,
        group: (updating || repairing) ? (addMode.server.group || '') : body.group,
        via_server: viaServer,
      });
      if (!(await confirmHostKey(hostAddr, fp.host_key, fp.via))) return;
      body.host_key = fp.host_key;
      const path = updating
        ? `/api/servers/${encodeURIComponent(addMode.server.id)}/ssh-update`
        : (repairing ? `/api/servers/${encodeURIComponent(addMode.server.id)}/repair` : '/api/servers');
      const res = await api('POST', path, body);
      startJob(res.job);
    } catch (e) {
      err.textContent = e.message;
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------ floating activity dock

  function setActivityCollapsed(collapsed) {
    const dock = $('activity-dock');
    const toggle = $('act-toggle');
    if (!dock) return;
    dock.classList.toggle('is-collapsed', !!collapsed);
    if (toggle) {
      toggle.textContent = collapsed ? '▴' : '▾';
      toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      toggle.setAttribute('aria-label', collapsed ? 'Expand task details' : 'Minimize task details');
    }
  }

  if ($('act-toggle')) {
    $('act-toggle').addEventListener('click', (ev) => {
      ev.stopPropagation();
      const dock = $('activity-dock');
      if (dock) setActivityCollapsed(!dock.classList.contains('is-collapsed'));
    });
  }
  if ($('act-dismiss')) {
    $('act-dismiss').addEventListener('click', (ev) => {
      ev.stopPropagation();
      if ($('activity-dock')) $('activity-dock').hidden = true;
    });
  }
  if ($('activity-dock')) {
    const head = $('activity-dock').querySelector('.act-head');
    if (head) {
      head.addEventListener('click', (ev) => {
        if (ev.target.closest('.act-ctrls')) return;
        const dock = $('activity-dock');
        setActivityCollapsed(!dock.classList.contains('is-collapsed'));
      });
    }
  }

  function openActivityDock(title, subText) {
    const gen = ++activityState.gen;
    activityState.running = true;
    const dock = $('activity-dock');
    if (!dock) return gen;
    dock.className = 'activity-dock';
    dock.hidden = false;
    setActivityCollapsed(false);
    $('act-title').textContent = title;
    $('act-sub').textContent = subText || 'Running in background…';
    const icon = $('act-icon');
    icon.className = 'act-icon is-running';
    icon.replaceChildren(h('span', { class: 'act-spinner', 'aria-hidden': 'true' }));
    $('act-steps').replaceChildren();
    $('act-banner').hidden = true;
    $('act-banner').textContent = '';
    $('act-banner').className = 'act-banner';
    $('act-actions').hidden = true;
    $('act-actions').replaceChildren();
    return gen;
  }

  function renderActivitySteps(lines, state) {
    const box = $('act-steps');
    if (!box) return;
    const list = lines || [];
    const nodes = list.map((line, idx) => {
      const isLast = idx === list.length - 1;
      let cls = 'is-done';
      let mark = '✓';
      if (isLast && state === 'running') {
        cls = 'is-active';
        mark = '';
      } else if (isLast && state === 'error') {
        cls = 'is-fail';
        mark = '✕';
      }
      return h('div', { class: 'act-step ' + cls },
        h('span', { class: 'act-step-dot', 'aria-hidden': 'true' }, mark),
        h('span', { class: 'act-step-text' }, line));
    });
    box.replaceChildren(...nodes);
    box.scrollTop = box.scrollHeight;
    if (state === 'running' && $('act-sub')) {
      $('act-sub').textContent = list.length
        ? `Running in background · Step ${list.length}`
        : 'Starting in background…';
    }
  }

  function setActivityInfoBanner(text) {
    const b = $('act-banner');
    if (!b) return;
    b.textContent = text;
    b.className = 'act-banner is-info';
    b.hidden = !text;
  }

  function finishActivityDock(ok, lines, summaryText, actionDefs) {
    activityState.running = false;
    const dock = $('activity-dock');
    if (!dock) return;
    dock.classList.remove('is-done', 'is-error');
    dock.classList.add(ok ? 'is-done' : 'is-error');
    if (!ok) setActivityCollapsed(false);
    renderActivitySteps(lines || [], ok ? 'done' : 'error');
    $('act-sub').textContent = ok ? 'Completed' : 'Failed';
    const icon = $('act-icon');
    icon.className = 'act-icon ' + (ok ? 'is-done' : 'is-error');
    icon.replaceChildren(ok
      ? makeSVG(['M20 6L9 17l-5-5'])
      : makeSVG(['M12 9v4', 'M12 17h.01', 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z']));
    const banner = $('act-banner');
    banner.textContent = summaryText || (ok ? 'Completed.' : 'Task failed.');
    banner.className = 'act-banner ' + (ok ? 'is-ok' : 'is-bad');
    banner.hidden = false;
    const actBox = $('act-actions');
    if (actionDefs && actionDefs.length) {
      actBox.replaceChildren(...actionDefs.map((a) => h('button', {
        type: 'button',
        class: a.primary ? 'primary' : '',
        onclick: a.onClick,
      }, a.label)));
      actBox.hidden = false;
    } else {
      actBox.replaceChildren();
      actBox.hidden = true;
    }
  }

  function startJob(id) {
    const modeSnap = { kind: addMode.kind, server: addMode.server };
    const updating = modeSnap.kind === 'ssh-update';
    const repairing = modeSnap.kind === 'repair';
    const targetLabel = (modeSnap.server && (modeSnap.server.name || modeSnap.server.address))
      || $('add-name').value.trim()
      || $('add-address').value.trim()
      || 'Server';
    const title = repairing
      ? `Repairing ${targetLabel}`
      : (updating ? `Upgrading ${targetLabel}` : `Setting up ${targetLabel}`);

    if ($('add-dialog') && $('add-dialog').open) $('add-dialog').close();
    const gen = openActivityDock(title, 'Connecting over SSH…');
    let curLines = [];

    const reopenAddForm = (switchToJoin) => {
      setAddMode(modeSnap);
      if (switchToJoin) {
        const joinRadio = document.querySelector('input[name="add-method"][value="join"]');
        if (joinRadio) joinRadio.checked = true;
        syncAddMethodUI();
      }
      openDialog($('add-dialog'));
      if (switchToJoin && $('join-gen-btn')) $('join-gen-btn').focus();
      else (modeSnap.kind === 'add' ? $('add-address') : $('add-user')).focus();
    };

    const poll = async () => {
      if (gen !== activityState.gen) return;
      let job;
      try {
        job = await api('GET', '/api/jobs/' + encodeURIComponent(id));
        if (gen !== activityState.gen) return;
      } catch (e) {
        if (gen !== activityState.gen) return;
        if (e.status === 401) return;
        finishActivityDock(false, curLines, e.message, [
          { label: 'Edit & Retry', primary: true, onClick: () => reopenAddForm(false) },
        ]);
        return;
      }
      curLines = job.lines || [];
      if (!job.done) {
        renderActivitySteps(curLines, 'running');
        setTimeout(poll, 1000);
        return;
      }
      if (job.error) {
        if (/older than the panel/i.test(job.error)) $('add-update').checked = true;
        const prefix = updating ? 'Upgrade failed. ' : (repairing ? 'Repair failed. ' : 'Could not add server. ');
        const actions = [];
        if (!updating) {
          actions.push({
            label: repairing ? '1-Line Reconnect' : '1-Line Join Command',
            primary: false,
            onClick: () => reopenAddForm(true),
          });
        }
        actions.push({ label: 'Edit & Retry', primary: true, onClick: () => reopenAddForm(false) });
        finishActivityDock(false, curLines, prefix + sentence(job.error), actions);
      } else {
        clearSecrets();
        if (repairing && modeSnap.server) delete retryDiagByServer[modeSnap.server.id];
        const okMsg = updating
          ? 'Server updated and supports one-click updates from now on.'
          : (repairing ? 'Server repaired and back online.' : 'Server has been added to the panel.');
        finishActivityDock(true, curLines, okMsg, []);
        $('add-address').value = '';
        $('add-name').value = '';
      }
      lastServers = '';
      refresh();
    };
    poll();
  }

  function followJob(id, title, okText, failText) {
    const gen = openActivityDock(title, 'Running in background…');
    let curLines = [];
    let restartTries = 0;
    const syncMe = async () => {
      try {
        const me = await api('GET', '/api/me');
        if (me && me.version) {
          loadedVersion = me.version;
          $('version').textContent = me.version;
        }
        if (me && me.csrf) csrf = me.csrf;
      } catch (_) {}
    };
    const poll = async () => {
      if (gen !== activityState.gen) return;
      let job;
      try {
        job = await api('GET', '/api/jobs/' + encodeURIComponent(id));
        if (gen !== activityState.gen) return;
        restartTries = 0;
      } catch (e) {
        if (gen !== activityState.gen) return;
        if (e.status === 401) return;
        if (e.status === 404 && restartTries < 25) {
          restartTries++;
          try {
            const u = await api('GET', '/api/updates');
            if (u && u.job && u.job !== id) {
              id = u.job;
              setTimeout(poll, 1000);
              return;
            }
            if (u && !u.running && !u.panel_older) {
              await syncMe();
              const finalLines = [...curLines, `The panel's own server is now on ${u.panel}.`];
              finishActivityDock(!u.note, finalLines, u.note ? `${failText} ${sentence(u.note)}` : okText, []);
              lastServers = lastTunnels = '';
              refresh();
              return;
            }
          } catch (_) {}
        }
        if ((e.status === 0 || e.status === 404 || e.status === 502 || e.status === 503 || e.status === 504) && restartTries < 25) {
          restartTries++;
          setActivityInfoBanner('Restarting panel service on the new version, please wait…');
          setTimeout(poll, 1500);
          return;
        }
        finishActivityDock(false, curLines, e.message, []);
        return;
      }
      curLines = job.lines || [];
      if (!job.done) {
        setActivityInfoBanner('');
        renderActivitySteps(curLines, 'running');
        setTimeout(poll, 1500);
        return;
      }
      await syncMe();
      finishActivityDock(!job.error, curLines, job.error ? `${failText} ${sentence(job.error)}` : okText, []);
      lastServers = lastTunnels = '';
      refresh();
    };
    poll();
  }

  function showResults(title, results) {
    $('msg-title').textContent = title;
    $('msg-list').replaceChildren(...(results || []).map((r) => h('li', { class: r.ok ? 'good' : 'bad' },
      h('strong', null, r.server + ': '), r.ok ? 'completed.' : sentence(r.error),
      r.manual ? h('p', { class: 'manual' }, 'Manual command: ' + r.manual) : null)));
    openDialog($('msg-dialog'));
    $('msg-close').focus();
  }
  $('msg-close').addEventListener('click', () => $('msg-dialog').close());

  // ---------------------------------------------------------------- tunnels

  let tunSearch = '';
  let tunFilter = 'all';
  let tunServerFilter = '';
  let tunLayout = 'flat';
  try {
    const savedTunLayout = localStorage.getItem('pb-tun-layout');
    if (savedTunLayout === 'flat' || savedTunLayout === 'relay') tunLayout = savedTunLayout;
  } catch (e) {
    // Ignore storage errors in private browsing.
  }

  function tunnelKeyOf(t) {
    const e = t.edge, o = t.origin;
    return `${t.name}:${e ? e.server_id : ''}:${o ? o.server_id : ''}`;
  }

  function isTunnelHealthy(t) {
    const e = t.edge, o = t.origin;
    if (!e || !o || !e.info || !o.info) return false;
    if (!e.info.running || !o.info.running) return false;
    if (e.info.problem || o.info.problem) return false;
    const live = e.info.live || o.info.live;
    if (live && (live.path_state === 'blocked' || live.path_state === 'degraded')) return false;
    return true;
  }

  function tunnelMatchesSearch(t, q) {
    if (!q) return true;
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const any = ei || oi || {};
    const ah = t.auto_heal || {};
    const userPorts = ei && ei.user_ports && ei.user_ports.length ? ei.user_ports : (oi ? oi.service_ports : null);
    const servicePorts = oi && oi.service_ports && oi.service_ports.length ? oi.service_ports : (ei ? ei.service_ports : null);
    const linkPort = (ei && ei.link_port) || (oi && oi.link_port) || '';
    const hay = [
      t.name,
      e && e.server_name,
      e && e.address,
      o && o.server_name,
      o && o.address,
      shortLinkLabel(any),
      any.link,
      any.transport,
      any.mode,
      ports(userPorts),
      ports(servicePorts),
      String(linkPort),
      ah.cdn_domain,
      ei && ei.route_hosts,
      any.website_domains,
      ei && ei.shared_port ? 'shared sni' : '',
    ].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  }

  function filterVPNTunnels(vpnList) {
    const q = tunSearch.trim().toLowerCase();
    return vpnList.filter((t) => {
      if (tunFilter === 'healthy' && !isTunnelHealthy(t)) return false;
      if (tunFilter === 'issues' && isTunnelHealthy(t)) return false;
      if (tunServerFilter) {
        const matchEdge = t.edge && t.edge.server_id === tunServerFilter;
        const matchOrig = t.origin && t.origin.server_id === tunServerFilter;
        if (!matchEdge && !matchOrig) return false;
      }
      return tunnelMatchesSearch(t, q);
    });
  }

  function currentVisibleVPNTunnels() {
    const vpnList = (tunnelsCache || []).filter((t) => !isWebsiteBridge(t));
    return filterVPNTunnels(vpnList);
  }

  function syncTunnelExpandBtn(visibleList) {
    const btn = $('tun-expand-btn');
    if (!btn) return;
    if (!visibleList.length) {
      btn.disabled = true;
      btn.textContent = 'Expand All';
      return;
    }
    btn.disabled = false;
    const allOpen = visibleList.every((t) => expandedTunnels.has(tunnelKeyOf(t)));
    btn.textContent = allOpen ? 'Collapse All' : 'Expand All';
  }

  function populateTunnelServerFilter(vpnList) {
    const sel = $('tun-srv-filter');
    if (!sel) return;
    const counts = {};
    const names = {};
    const roles = {};
    for (const s of serversCache) {
      names[s.id] = s.name || s.address || s.id;
      roles[s.id] = s.group === 'foreign' ? 'Foreign' : 'Relay';
    }
    for (const t of vpnList) {
      if (t.edge && t.edge.server_id) {
        counts[t.edge.server_id] = (counts[t.edge.server_id] || 0) + 1;
        if (!names[t.edge.server_id]) names[t.edge.server_id] = t.edge.server_name || t.edge.address || t.edge.server_id;
        if (!roles[t.edge.server_id]) roles[t.edge.server_id] = 'Relay';
      }
      if (t.origin && t.origin.server_id) {
        counts[t.origin.server_id] = (counts[t.origin.server_id] || 0) + 1;
        if (!names[t.origin.server_id]) names[t.origin.server_id] = t.origin.server_name || t.origin.address || t.origin.server_id;
        if (!roles[t.origin.server_id]) roles[t.origin.server_id] = 'Foreign';
      }
    }
    const ids = Object.keys(counts).sort((a, b) => {
      if (roles[a] !== roles[b]) return roles[a] === 'Relay' ? -1 : 1;
      return (names[a] || '').localeCompare(names[b] || '');
    });
    if (tunServerFilter && !counts[tunServerFilter]) {
      tunServerFilter = '';
    }
    sel.replaceChildren(
      h('option', { value: '' }, `All Servers (${vpnList.length})`),
      ...ids.map((id) => h('option', { value: id }, `${names[id]} · ${roles[id]} (${counts[id]})`))
    );
    sel.value = tunServerFilter;
  }

  async function loadTunnels(bg) {
    const data = await api('GET', '/api/tunnels');
    tunnelsCache = data.tunnels || [];
    if (bg && Date.now() < pointerPressedUntil) return;
    const text = JSON.stringify(tunnelsCache);
    if (text === lastTunnels) {
      keepFocus(() => updateSummaryStrip());
      return;
    }
    lastTunnels = text;
    keepFocus(() => {
      updateSummaryStrip();
      renderTunnels(tunnelsCache);
    });
  }

  function renderTunnels(list) {
    const vpnList = (list || []).filter((t) => !isWebsiteBridge(t));
    const webList = (list || []).filter((t) => isWebsiteBridge(t));
    if ($('tunnels-bar')) $('tunnels-bar').hidden = !vpnList.length;
    populateTunnelServerFilter(vpnList);
    const visible = filterVPNTunnels(vpnList);
    syncTunnelExpandBtn(visible);
    const box = $('tunnel-list');
    if (box) {
      if (!vpnList.length) {
        box.replaceChildren(h('p', { class: 'empty' },
          'No VPN tunnels yet. Click "+ New Tunnel", or drag a Relay server onto a Foreign server on the Servers tab.'));
      } else if (!visible.length) {
        box.replaceChildren(h('p', { class: 'empty' },
          'No tunnels match the active search or filter.'));
      } else if (tunLayout === 'relay') {
        const order = [];
        const groups = {};
        for (const t of visible) {
          const gid = (t.edge && t.edge.server_id) || '__unpaired__';
          if (!groups[gid]) {
            groups[gid] = {
              id: gid,
              name: t.edge ? (t.edge.server_name || t.edge.address || 'Relay Server') : 'Unpaired Foreign Tunnels',
              addr: t.edge ? (t.edge.address || '') : '',
              items: [],
            };
            order.push(gid);
          }
          groups[gid].items.push(t);
        }
        box.replaceChildren(...order.map((gid) => {
          const g = groups[gid];
          const healthyCount = g.items.filter(isTunnelHealthy).length;
          let totalUsers = 0;
          for (const t of g.items) {
            const ei = t.edge && t.edge.info;
            const oi = t.origin && t.origin.info;
            const live = (ei && ei.live) || (oi && oi.live);
            totalUsers += (ei && ei.live && typeof ei.live.active_users === 'number')
              ? (Number(ei.live.active_users) || 0)
              : (live && typeof live.active_users === 'number' ? (Number(live.active_users) || 0) : 0);
          }
          return h('section', { class: 'tunnel-group-block' },
            h('div', { class: 'tunnel-group-head' },
              h('div', { class: 'tunnel-group-title' },
                h('span', { class: 'role-dot ' + (gid === '__unpaired__' ? 'foreign-dot' : 'relay-dot'), 'aria-hidden': 'true' }),
                h('span', null, g.name),
                g.addr && g.addr !== g.name ? h('span', { class: 'muted small mono' }, g.addr) : null),
              h('div', { class: 'column-head-meta' },
                h('span', { class: 'column-count' }, `${healthyCount}/${g.items.length} healthy`),
                h('span', { class: 'column-tag' }, `${totalUsers} ${totalUsers === 1 ? 'user' : 'users'}`))),
            h('div', { class: 'tunnels' }, ...g.items.map(tunnelCard)));
        }));
      } else {
        box.replaceChildren(...visible.map(tunnelCard));
      }
    }
    renderWebsiteBridges(webList);
  }

  for (const btn of document.querySelectorAll('[data-tun-layout]')) {
    const active = btn.dataset.tunLayout === tunLayout;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-pressed', String(active));
    btn.addEventListener('click', () => {
      tunLayout = btn.dataset.tunLayout || 'flat';
      try { localStorage.setItem('pb-tun-layout', tunLayout); } catch (e) {}
      for (const b of document.querySelectorAll('[data-tun-layout]')) {
        const on = b.dataset.tunLayout === tunLayout;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', String(on));
      }
      renderTunnels(tunnelsCache);
    });
  }

  for (const btn of document.querySelectorAll('[data-tun-filter]')) {
    btn.addEventListener('click', () => {
      tunFilter = btn.dataset.tunFilter || 'all';
      for (const b of document.querySelectorAll('[data-tun-filter]')) {
        const on = b.dataset.tunFilter === tunFilter;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', String(on));
      }
      renderTunnels(tunnelsCache);
    });
  }

  if ($('tun-search')) {
    $('tun-search').addEventListener('input', (ev) => {
      tunSearch = ev.target.value || '';
      renderTunnels(tunnelsCache);
    });
  }

  if ($('tun-srv-filter')) {
    $('tun-srv-filter').addEventListener('change', (ev) => {
      tunServerFilter = ev.target.value || '';
      renderTunnels(tunnelsCache);
    });
  }

  if ($('tun-expand-btn')) {
    $('tun-expand-btn').addEventListener('click', () => {
      const visible = currentVisibleVPNTunnels();
      if (!visible.length) return;
      const allOpen = visible.every((t) => expandedTunnels.has(tunnelKeyOf(t)));
      for (const t of visible) {
        const k = tunnelKeyOf(t);
        if (allOpen) expandedTunnels.delete(k);
        else expandedTunnels.add(k);
      }
      renderTunnels(tunnelsCache);
    });
  }

  const PATH_WORDS = {
    ok: ['ok', 'Healthy'],
    degraded: ['warn', 'Degraded'],
    blocked: ['bad', 'Blocked'],
    unknown: ['unknown', 'Checking...'],
  };

  const expandedTunnels = new Set();

  function shortLinkLabel(any) {
    if (!any) return 'TCP';
    if (any.gre) return 'GRE';
    if (any.sit) return '6in4 (Protocol 41)';
    if (any.ip_spoof) return any.spoof_ip ? `IP Spoof (${any.spoof_ip})` : 'IP Spoof (KCP)';
    if (any.anti_freeze) return 'Split-Stream TLS';
    const raw = String(any.link || any.transport || '');
    if (/source IP spoofing/i.test(raw)) return 'IP Spoof (KCP)';
    if (/6in4/i.test(raw)) return '6in4 (Protocol 41)';
    if (/split-stream/i.test(raw)) return 'Split-Stream TLS';
    if (/FakeTCP/i.test(raw) || any.transport === 'faketcp') return 'FakeTCP · Paqet (KCP)';
    if (/ICMP/i.test(raw) || any.transport === 'icmp') return 'ICMP Ping (KCP)';
    if (any.transport === 'webrtc' || /WebRTC/i.test(raw)) {
      if (any.twin_path && any.port_hop) return 'WebRTC (Twin+Hop)';
      if (any.twin_path) return 'WebRTC (Twin 1+1)';
      if (any.port_hop) return 'WebRTC Port-Hop';
      return 'WebRTC (STUN+SRTP)';
    }
    const m = raw.match(/\(([^(),]+)\)/);
    const host = m ? m[1] : '';
    const sniSuffix = any.sni_spoof ? ' + Decoy SNI' : '';
    if (any.asymmetric || /asymmetric/i.test(raw)) {
      const up = String(any.asym_uplink || 'xhttp').toUpperCase();
      const dn = String(any.asym_downlink || 'kcp-hop').toUpperCase();
      if (any.cdn) return (host ? `Asymmetric CDN (${host})` : `Asymmetric (CDN ${up}↑ + ${dn}↓)`);
      return `Asymmetric (${up}↑ + ${dn}↓)`;
    }
    if (/CDN backup/i.test(raw)) return (host ? `HTTPS (${host}) + CDN` : 'HTTPS + CDN Backup') + sniSuffix;
    if (any.transport === 'h3' || /HTTP\/3|QUIC/i.test(raw)) {
      if (any.cdn || /through a CDN/i.test(raw)) return (host ? `HTTP/3 + CDN (${host})` : 'HTTP/3 + CDN') + sniSuffix;
      return (host ? `QUIC / HTTP/3 (${host})` : 'QUIC / HTTP/3') + sniSuffix;
    }
    if (/SplitHTTP|XHTTP/i.test(raw) || any.transport === 'xhttp') {
      if (any.cdn || /through a CDN/i.test(raw)) return (host ? `XHTTP + CDN (${host})` : 'XHTTP + CDN') + sniSuffix;
      return (host ? `XHTTP (${host})` : 'SplitHTTP / XHTTP') + sniSuffix;
    }
    if (/gRPC through a CDN/i.test(raw)) return (host ? `gRPC + CDN (${host})` : 'gRPC + CDN') + sniSuffix;
    if (/through a CDN/i.test(raw)) return (host ? `CDN (${host})` : 'CDN (WebSocket)') + sniSuffix;
    if (/gRPC/i.test(raw)) return (host ? `gRPC (${host})` : 'gRPC') + sniSuffix;
    if (/HTTPS site/i.test(raw) || any.transport === 'tls' || any.transport === 'tlsmux') {
      return (host ? `HTTPS (${host})` : 'HTTPS') + sniSuffix;
    }
    if (any.twin_path || /twin-path/i.test(raw)) {
      return (any.port_hop ? 'Twin-Path + Port-Hop (UDP)' : 'Twin-Path 1+1 (UDP)') + sniSuffix;
    }
    if (any.port_hop || /port hopping/i.test(raw)) return 'KCP Port-Hop (UDP)' + sniSuffix;
    if (/KCP/i.test(raw) || any.transport === 'kcp') return 'KCP (UDP)' + sniSuffix;
    if (/website header/i.test(raw)) return (host ? `TCP + HTTP (${host})` : 'TCP + HTTP Header') + sniSuffix;
    if (/plain/i.test(raw) || any.transport === 'tcp' || any.transport === 'tcpmux') return 'Plain TCP' + sniSuffix;
    return (raw.length > 28 ? raw.slice(0, 28) + '…' : (raw || 'TCP')) + sniSuffix;
  }

  function buildTunnelTrafficWidgets(t, live) {
    const tr = t.traffic || null;
    const upBps = tr ? (Number(tr.up_bps) || 0) : (live ? (Number(live.up_bps) || 0) : 0);
    const downBps = tr ? (Number(tr.down_bps) || 0) : (live ? (Number(live.down_bps) || 0) : 0);
    const totalUp = tr ? (Number(tr.total_up) || 0) : (live ? (Number(live.bytes_up) || 0) : 0);
    const totalDown = tr ? (Number(tr.total_down) || 0) : (live ? (Number(live.bytes_down) || 0) : 0);
    const monthUp = tr ? (Number(tr.month_up) || 0) : totalUp;
    const monthDown = tr ? (Number(tr.month_down) || 0) : totalDown;
    const totalUsed = totalUp + totalDown;
    const monthUsed = monthUp + monthDown;
    const quotaGB = tr ? (Number(tr.quota_gb) || 0) : 0;
    const pausedByQuota = !!(tr && tr.paused_by_quota);

    const rateStr = fmtDualRate(upBps, downBps);
    const rateBadge = rateStr
      ? h('span', { class: 'badge badge-rate mono', title: 'Live throughput (Upload · Download)' }, rateStr)
      : null;

    let trafficBadge = null;
    let quotaPct = 0;
    if (quotaGB > 0) {
      const quotaBytes = quotaGB * 1024 * 1024 * 1024;
      quotaPct = quotaBytes > 0 ? Math.min(999, Math.round((monthUsed / quotaBytes) * 100)) : 0;
      const tone = (pausedByQuota || quotaPct >= 100) ? ' is-over' : (quotaPct >= 80 ? ' is-warn' : '');
      trafficBadge = h('span', {
        class: 'badge badge-traffic mono' + tone,
        title: `Monthly usage (${(tr && tr.month_key) || 'UTC'}): ↑ ${fmtTrafficBytes(monthUp)} · ↓ ${fmtTrafficBytes(monthDown)} · Lifetime: ${fmtTrafficBytes(totalUsed)}`
      }, `${fmtTrafficBytes(monthUsed)} / ${fmtQuotaCap(quotaGB)} (${quotaPct}%)`);
    } else if (totalUsed >= 100 * 1024) {
      trafficBadge = h('span', {
        class: 'badge badge-traffic mono',
        title: `↑ ${fmtTrafficBytes(totalUp)} · ↓ ${fmtTrafficBytes(totalDown)} · This month: ${fmtTrafficBytes(monthUsed)}`
      }, fmtTrafficBytes(totalUsed));
    }

    let quotaInline = null;
    if (quotaGB > 0) {
      const progCls = 'tf-progress tf-progress-inline' + ((pausedByQuota || quotaPct >= 100) ? ' is-over' : (quotaPct >= 80 ? ' is-warn' : ''));
      const prog = h('progress', { class: progCls, max: '100', value: String(Math.min(100, Math.max(0, quotaPct))) });
      quotaInline = h('div', { class: 'tunnel-traffic-quota' },
        prog,
        h('span', { class: 'mono small' }, `${quotaPct}% of ${fmtQuotaCap(quotaGB)}${tr && tr.auto_pause ? ' (Auto-Pause)' : ''}`));
    }

    const stripEl = h('div', { class: 'tunnel-traffic-strip' },
      h('div', { class: 'tunnel-traffic-metrics' },
        h('span', null,
          h('strong', null, 'Live: '),
          h('span', { class: 'mono' }, rateStr || 'Idle (0 Kbps)')),
        h('span', null,
          h('strong', null, `Month${tr && tr.month_key ? ' (' + tr.month_key + ')' : ''}: `),
          h('span', { class: 'mono' }, `${fmtTrafficBytes(monthUsed)} (↑ ${fmtTrafficBytes(monthUp)} · ↓ ${fmtTrafficBytes(monthDown)})`)),
        h('span', null,
          h('strong', null, 'Total: '),
          h('span', { class: 'mono' }, fmtTrafficBytes(totalUsed)))),
      quotaInline);

    return { rateBadge, trafficBadge, stripEl, pausedByQuota };
  }

  function tunnelCard(t) {
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const any = ei || oi || {};
    const reverse = any.mode === 'reverse';
    const shortLink = shortLinkLabel(any);
    const linkPort = (ei && ei.link_port) || (oi && oi.link_port) || 0;
    const userPorts = ei && ei.user_ports && ei.user_ports.length ? ei.user_ports : (oi ? oi.service_ports : null);
    const servicePorts = (oi && oi.service_ports && oi.service_ports.length) ? oi.service_ports : (ei ? ei.service_ports : null);
    const live = (ei && ei.live) || (oi && oi.live) || null;

    const relayBridgeIP = (ei && ei.local_ip) || (oi && oi.peer_ip) || '';
    const foreignBridgeIP = (ei && ei.peer_ip) || (oi && oi.local_ip) || '';
    const isIPv6 = relayBridgeIP.includes(':') || foreignBridgeIP.includes(':');
    const protoTag = isIPv6 ? 'IPv6' : 'IPv4';

    const tfWidgets = buildTunnelTrafficWidgets(t, live);
    let overall = ['ok', 'Running'];
    const halves = [e, o].filter(Boolean);
    if (halves.some((x) => !x.info.running)) overall = tfWidgets.pausedByQuota ? ['warn', 'Paused (Quota)'] : ['bad', 'Stopped'];
    else if (live && live.path_state === 'blocked') overall = ['bad', 'Blocked'];
    else if (halves.some((x) => x.info.problem)) overall = ['warn', 'Warning'];
    else if (live && live.path_state === 'degraded') overall = ['warn', 'Degraded'];
    else if (!e || !o) overall = ['unknown', 'Unpaired'];

    const relayName = e ? (e.server_name || e.address) : (oi && oi.peer_ip ? oi.peer_ip : 'Not in panel');
    const foreignName = o ? (o.server_name || o.address) : (ei && ei.peer_ip ? ei.peer_ip : 'Not in panel');
    const mainPort = ports(userPorts || servicePorts);
    const edgeLive = ei && ei.live ? ei.live : null;
    const uniqueUsers = (edgeLive && typeof edgeLive.active_users === 'number')
      ? (Number(edgeLive.active_users) || 0)
      : (live && typeof live.active_users === 'number' ? (Number(live.active_users) || 0) : 0);
    const activeConns = live ? (Number(live.active_sessions) || 0) : 0;
    const userBadgeText = `${uniqueUsers} ${uniqueUsers === 1 ? 'user' : 'users'} · ${activeConns} ${activeConns === 1 ? 'conn' : 'conns'}`;

    const tunKey = `${t.name}:${e ? e.server_id : ''}:${o ? o.server_id : ''}`;
    const headingId = 'tun-' + t.name + (e ? e.server_id : '') + (o ? o.server_id : '');
    const isOpen = expandedTunnels.has(tunKey);

    // Essential details inside expanded view
    const relayAddr = e && e.address ? e.address : (oi && oi.peer_ip ? oi.peer_ip : '—');
    const foreignAddr = o && o.address ? o.address : (ei && ei.peer_ip ? ei.peer_ip : '—');
    const modeLabel = reverse
      ? `Reverse · ${protoTag} (Foreign → Relay)`
      : `Direct · ${protoTag} (Relay → Foreign)`;
    const combinedLinkDesc = `${(ei && ei.link) || ''} ${(oi && oi.link) || ''}`;
    const extraTags = [];
    if (/fragmented/i.test(combinedLinkDesc)) extraTags.push('Stealth (uTLS + Frag)');
    else if (/browser TLS/i.test(combinedLinkDesc)) extraTags.push('uTLS');
    if (any.sit) extraTags.push('6in4 (Protocol 41)');
    if (any.asymmetric) extraTags.push(`Dual-Path (${String(any.asym_uplink || 'xhttp').toUpperCase()}↑ + ${String(any.asym_downlink || 'kcp-hop').toUpperCase()}↓)`);
    if (any.anti_freeze) extraTags.push('Anti-Freeze (14 KB Rotation)');
    if (any.port_hop) extraTags.push(`Port-Hop (${any.port_hop_ports || 8} UDP ports)`);
    if (any.twin_path) extraTags.push('Twin-Path 1+1 (Dual UDP)');
    if (any.sni_spoof) extraTags.push(`Decoy SNI (${any.spoof_sni || 'challenges.cloudflare.com'})`);
    if (any.ip_spoof) extraTags.push(`Spoof IP (${any.spoof_ip || '104.18.4.130'})`);
    if (any.real_site) extraTags.push('Real-Site Cover');
    if (any.cdn && !/CDN/i.test(shortLink)) extraTags.push('CDN Ready');
    const fwdProto = (ei && ei.forward_proto) || (oi && oi.forward_proto) || 'tcp';
    if (fwdProto === 'udp') extraTags.push('UDP-Only Forwarding');
    else if (fwdProto === 'both') extraTags.push('TCP + UDP Forwarding');
    if (any.proxy_protocol && any.proxy_protocol !== 'off') extraTags.push(`PROXY ${any.proxy_protocol}`);
    if (live && live.on_backup_route) extraTags.push('On Backup Route');
    const ahInfo = t.auto_heal || {};
    if (ahInfo.on_standby && ahInfo.primary_foreign_name) {
      extraTags.push(`HA Standby (Primary: ${ahInfo.primary_foreign_name})`);
    } else if (ahInfo.standby_foreign_name) {
      extraTags.push(`HA Backup: ${ahInfo.standby_foreign_name}`);
    }
    const cleanList = (ei && ei.clean_ips && ei.clean_ips.length) ? ei.clean_ips : ((any.clean_ips && any.clean_ips.length) ? any.clean_ips : []);
    if (cleanList.length) {
      extraTags.push(`${cleanList.length} Clean CF ${cleanList.length === 1 ? 'IP' : 'IPs'}`);
    }
    const guardMaxIP = (ei && ei.max_per_ip) || 0;
    const guardRateIP = (ei && ei.rate_per_ip) || 0;
    const guardBlocked = (ei && ei.blocked_ips && ei.blocked_ips.length) ? ei.blocked_ips : [];
    if (guardMaxIP || guardRateIP || guardBlocked.length) {
      const gParts = [];
      if (guardMaxIP) gParts.push(`${guardMaxIP}/IP`);
      if (guardRateIP) gParts.push(`${guardRateIP}/s`);
      if (guardBlocked.length) gParts.push(`${guardBlocked.length} blocked`);
      extraTags.push(`IP Guard (${gParts.join(', ')})`);
    }
    const routeHostsRaw = (ei && ei.route_hosts) ? String(ei.route_hosts).trim() : '';
    const routeHostList = routeHostsRaw ? routeHostsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const routeDefaultOn = !!(ei && ei.route_default);
    if (routeHostList.length && routeDefaultOn) {
      extraTags.push(`Shared-Port SNI (${routeHostList.join(', ')} + Default)`);
    } else if (routeHostList.length) {
      extraTags.push(`Shared-Port SNI (${routeHostList.join(', ')})`);
    } else if (routeDefaultOn) {
      extraTags.push('Shared-Port Default Fallback');
    }

    let healthParts = [];
    if (live) {
      const pw = PATH_WORDS[live.path_state] || PATH_WORDS.unknown;
      healthParts.push(pw[1]);
      const connKind = fwdProto === 'udp' ? 'UDP' : (fwdProto === 'both' ? 'TCP/UDP' : 'TCP');
      healthParts.push(`${uniqueUsers} online ${uniqueUsers === 1 ? 'user' : 'users'} (${activeConns} ${connKind} ${activeConns === 1 ? 'session' : 'sessions'})`);
      if (any.mux) {
        healthParts.push(`${live.links || 0}/${live.link_target || any.mux_links || 1} mux links`);
      } else {
        healthParts.push(`${live.parked_spares || 0}/${live.pool_target || any.pool_size || 1} pool ready`);
      }
      if (live.uptime_seconds) healthParts.push(`Up ${duration(live.uptime_seconds)}`);
    } else if (halves.some((x) => x.info.running)) {
      healthParts.push('Syncing live stats...');
    } else {
      healthParts.push('Service stopped');
    }

    const relaySub = isIPv6 && relayBridgeIP
      ? `${relayAddr} · IPv6 [${relayBridgeIP}] · Listen :${ports(userPorts) || '—'}`
      : `${relayAddr} · Listen :${ports(userPorts) || '—'}`;
    const foreignSub = isIPv6 && foreignBridgeIP
      ? `${foreignAddr} · IPv6 [${foreignBridgeIP}] · Inbound :${ports(servicePorts) || '—'}`
      : `${foreignAddr} · Inbound :${ports(servicePorts) || '—'}`;

    const detailsGrid = h('div', { class: 'tunnel-details-grid' },
      h('div', { class: 'detail-item detail-relay' },
        h('span', { class: 'detail-label' }, 'Relay (Iran) · Entry'),
        h('span', { class: 'detail-primary' }, relayName),
        h('span', { class: 'detail-sub mono' }, relaySub)),
      h('div', { class: 'detail-item detail-foreign' },
        h('span', { class: 'detail-label' }, 'Foreign · Exit'),
        h('span', { class: 'detail-primary' }, foreignName),
        h('span', { class: 'detail-sub mono' }, foreignSub)),
      h('div', { class: 'detail-item' },
        h('span', { class: 'detail-label' }, 'Bridge & Transport'),
        h('span', { class: 'detail-primary' }, `${shortLink}${linkPort ? ' · :' + linkPort : ''}${isIPv6 ? ' (IPv6)' : ''}`),
        h('span', { class: 'detail-sub' }, [modeLabel, ...extraTags].join(' · '))),
      h('div', { class: 'detail-item' },
        h('span', { class: 'detail-label' }, 'Health & Capacity'),
        h('span', { class: 'detail-primary' }, healthParts.slice(0, 2).join(' · ')),
        h('span', { class: 'detail-sub' }, healthParts.slice(2).join(' · ') || 'End-to-end tunnel monitor')));

    const problems = halves.filter((x) => x.info.problem).map((x) => `${x.server_name}: ${sentence(x.info.problem)}`);
    if (live && live.path_note && live.path_state !== 'ok') problems.push(sentence(live.path_note));

    const bodyEl = h('div', {
      class: 'tunnel-body',
      hidden: !isOpen,
      'data-scroll-anchor': 'tun-body:' + tunKey,
    },
      detailsGrid,
      tfWidgets.stripEl,
      problems.map((p) => h('p', { class: 'problem' }, p)),
      t.stale ? h('p', { class: 'muted small' }, 'One of the servers cannot be reached right now, so these stats may be cached.') : null,
      tunnelActions(t, halves));

    const ah = t.auto_heal || {};
    let ahBadge = null;
    if (ah.state === 'probing' || ah.state === 'switching') {
      ahBadge = h('span', { class: 'badge badge-autoheal is-healing', title: ah.last_note || 'Auto-healing tunnel...' }, 'Auto-Healing…');
    } else if (ah.on_standby) {
      ahBadge = h('span', { class: 'badge badge-autoheal is-standby', title: ah.last_note || 'Running on Backup Foreign server; watching Primary for failback' }, 'HA: On Standby');
    } else if (ah.enabled) {
      ahBadge = h('span', { class: 'badge badge-autoheal is-on', title: ah.last_note || 'Auto-Heal & Smart Failover enabled' },
        ah.standby_foreign_id ? 'Auto-Heal + HA' : 'Auto-Heal: ON');
    }
    const protoBadge = fwdProto === 'udp'
      ? h('span', { class: 'badge badge-proto-udp', title: 'UDP user-port forwarding active' }, 'UDP')
      : (fwdProto === 'both'
          ? h('span', { class: 'badge badge-proto-udp', title: 'Both TCP and UDP user-port forwarding active' }, 'TCP+UDP')
          : null);
    const abuseDrops = live ? (Number(live.abuse_drops) || 0) : 0;
    const hasGuard = !!(guardMaxIP || guardRateIP || guardBlocked.length || abuseDrops > 0);
    const guardBadge = hasGuard
      ? h('span', {
          class: 'badge badge-guard' + (abuseDrops > 0 ? ' has-drops' : ''),
          title: abuseDrops > 0
            ? `Per-IP Abuse Guard dropped ${abuseDrops} abusive or blocked connection attempts`
            : 'Per-IP Abuse & Port-Scan Guard active',
        }, abuseDrops > 0 ? `IP Guard · ${abuseDrops} drops` : 'IP Guard')
      : null;
    let sniBadge = null;
    if (routeHostList.length || routeDefaultOn) {
      const sniLabel = routeHostList.length
        ? `SNI: ${routeHostList[0]}${routeHostList.length > 1 ? ' +' + (routeHostList.length - 1) : ''}${routeDefaultOn ? ' · Default' : ''}`
        : 'Shared Port · Default';
      const sniTitle = routeHostList.length
        ? `Shared-Port SNI/Host routing active for: ${routeHostList.join(', ')}${routeDefaultOn ? ' (plus Default Fallback)' : ''}`
        : 'Shared-Port Default Fallback route (receives unmatched SNI/Host or raw TCP)';
      sniBadge = h('span', { class: 'badge badge-sni-route', title: sniTitle }, sniLabel);
    }

    const toggleBtn = h('button', {
      type: 'button',
      class: 'tunnel-summary',
      'aria-expanded': String(isOpen),
      'data-focus': `tun-toggle-${tunKey}`,
    },
      h('div', { class: 'tunnel-summary-left' },
        h('span', { class: 'state ' + overall[0] }, overall[1]),
        h('span', { class: 'tunnel-summary-name', id: headingId }, t.name),
        sniBadge,
        h('span', { class: 'tunnel-summary-route' },
          `${relayName} ↔ ${foreignName}`,
          mainPort ? h('span', { class: 'tunnel-summary-port mono' }, `:${mainPort}`) : null)),
      h('div', { class: 'tunnel-summary-right' },
        tfWidgets.rateBadge,
        ahBadge,
        protoBadge,
        guardBadge,
        tfWidgets.trafficBadge,
        h('span', { class: 'badge badge-transport' }, `${reverse ? 'Reverse' : 'Direct'}${isIPv6 ? ' (IPv6)' : ''} · ${shortLink}`),
        live ? h('span', { class: 'badge badge-users', title: 'Unique connected client IPs · Active sessions' }, userBadgeText) : null,
        h('span', { class: 'tunnel-chevron', 'aria-hidden': 'true' }, '▾')));

    const card = h('article', {
      class: 'card tunnel' + (isOpen ? ' is-open' : ''),
      'aria-labelledby': headingId,
      'data-scroll-anchor': 'tun:' + tunKey,
    },
      toggleBtn,
      bodyEl);

    toggleBtn.addEventListener('click', () => {
      const nowOpen = !expandedTunnels.has(tunKey);
      if (nowOpen) expandedTunnels.add(tunKey);
      else expandedTunnels.delete(tunKey);
      card.classList.toggle('is-open', nowOpen);
      toggleBtn.setAttribute('aria-expanded', String(nowOpen));
      bodyEl.hidden = !nowOpen;
      syncTunnelExpandBtn(currentVisibleVPNTunnels());
    });

    return card;
  }

  function tunnelActions(t, halves) {
    const target = { name: t.name, edge: t.edge ? t.edge.server_id : '', origin: t.origin ? t.origin.server_id : '' };
    const key = `tun-${t.name}-${target.edge}-${target.origin}`;
    const allRunning = halves.length > 0 && halves.every((x) => x.info.running);
    const service = (action, doing) => async (ev) => {
      const btn = ev.currentTarget;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = `${doing}…`;
      setStatus(`${doing} ${t.name}...`);
      try {
        const res = await api('POST', '/api/tunnels/service', { ...target, action });
        const bad = (res.results || []).filter((r) => !r.ok);
        setStatus(bad.length ? '' : `${t.name}: done.`);
        if (bad.length) showResults(`${t.name}: action incomplete`, res.results);
        lastTunnels = '';
        await refresh();
      } catch (e) {
        setStatus(e.message, true);
      } finally {
        btn.classList.remove('is-loading');
        btn.textContent = orig;
        btn.disabled = false;
      }
    };
    const ahOn = !!(t.auto_heal && t.auto_heal.enabled);
    const canOpenAH = !!(target.edge && (target.origin || ahOn || (t.auto_heal && (t.auto_heal.primary_foreign_id || t.auto_heal.standby_foreign_id))));
    return h('div', { class: 'actions left tunnel-actions', 'data-scroll-anchor': 'tun-act:' + key },
      canOpenAH
        ? h('button', {
            type: 'button',
            class: ahOn ? 'btn-autoheal is-on' : 'btn-autoheal',
            'data-focus': key + '-autoheal',
            onclick: () => openTunnelAutoHeal(t)
          }, ahOn ? 'Auto-Heal (ON)' : 'Auto-Heal & Failover')
        : null,
      target.edge && target.origin
        ? h('button', {
            type: 'button',
            'data-focus': key + '-switch',
            onclick: () => openSwitchTunnel(t)
          }, 'Switch Mode')
        : null,
      target.edge ? h('button', { type: 'button', 'data-focus': key + '-edit', onclick: () => openEditTunnel(t) }, 'Edit') : null,
      h('button', { type: 'button', 'data-focus': key + '-traffic', onclick: () => openTunnelTraffic(t) }, 'Traffic & Quota'),
      target.edge ? h('button', { type: 'button', 'data-focus': key + '-guard', onclick: () => openTunnelDiag(t, target, true) }, 'Clients & Abuse Guard') : null,
      h('button', { type: 'button', 'data-focus': key + '-diag', onclick: () => openTunnelDiag(t, target, false) }, 'Diagnose & Speed Test'),
      h('button', { type: 'button', 'data-focus': key + '-logs', onclick: () => openTunnelLogs(t, target) }, 'Logs'),
      h('button', { type: 'button', 'data-focus': key + '-restart', onclick: service('restart', 'Restarting') }, 'Restart'),
      allRunning
        ? h('button', { type: 'button', 'data-focus': key + '-stop', onclick: service('stop', 'Stopping') }, 'Stop')
        : h('button', { type: 'button', 'data-focus': key + '-start', onclick: service('start', 'Starting') }, 'Start'),
      target.edge ? h('button', { type: 'button', 'data-focus': key + '-code', onclick: () => showCode(target) }, 'Pairing Code') : null,
      h('button', { type: 'button', class: 'danger-text', 'data-focus': key + '-delete', onclick: () => confirmDeleteTunnel(t, target) }, 'Delete'));
  }

  // ------------------------------------------------------------- edit tunnel

  let editingTunnel = null;

  function editTunnelLinkKey(any) {
    if (!any) return 'website';
    if (any.gre) return 'gre';
    if (any.sit) return 'sit';
    if (any.asymmetric) return any.cdn ? 'asymmetric-cdn' : 'asymmetric';
    if (any.ip_spoof) return 'ip-spoof';
    if (any.transport === 'webrtc') return 'webrtc';
    if (any.twin_path) return 'twin';
    if (any.port_hop) return 'kcp-hop';
    if (any.anti_freeze) return 'split';
    if (any.sni_spoof && !any.cdn) return 'sni-spoof';
    if (any.cdn && any.transport === 'xhttp') return 'xhttp-cdn';
    if (any.cdn && any.transport === 'h3') return 'h3-cdn';
    if (any.cdn && any.transport === 'grpc') return 'grpc-cdn';
    if (any.cdn && any.alt_target) return 'website-cdn-backup';
    if (any.cdn) return 'cdn';
    if (['xhttp', 'h3', 'grpc', 'kcp', 'icmp', 'faketcp', 'plain'].includes(any.transport)) return any.transport;
    return 'website';
  }

  function recommendCapacityFor(linkKey, loadPreset) {
    const preset = ['light', 'medium', 'heavy'].includes(loadPreset) ? loadPreset : 'light';
    const isRawKCP = ['icmp', 'faketcp', 'ip-spoof'].includes(linkKey);
    const isCDN = ['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(linkKey);
    const isMuxFirst = ['split', 'xhttp', 'h3', 'asymmetric', 'grpc', 'kcp', 'kcp-hop', 'webrtc', 'twin'].includes(linkKey);

    if (isRawKCP) {
      if (preset === 'heavy') return { shared: true, muxLinks: 4, pool: 100, maxConn: 8000 };
      if (preset === 'medium') return { shared: true, muxLinks: 2, pool: 50, maxConn: 4000 };
      return { shared: true, muxLinks: 2, pool: 25, maxConn: 2000 };
    }
    if (isCDN) {
      if (preset === 'heavy') return { shared: true, muxLinks: 8, pool: 100, maxConn: 8000 };
      if (preset === 'medium') return { shared: true, muxLinks: 6, pool: 50, maxConn: 4000 };
      return { shared: true, muxLinks: 4, pool: 25, maxConn: 2000 };
    }
    if (isMuxFirst) {
      if (preset === 'heavy') return { shared: true, muxLinks: 16, pool: 120, maxConn: 8000 };
      if (preset === 'medium') return { shared: true, muxLinks: 8, pool: 60, maxConn: 4000 };
      return { shared: true, muxLinks: 4, pool: 30, maxConn: 2000 };
    }
    // Standard direct links: website, sni-spoof, plain, gre, sit
    if (preset === 'heavy') return { shared: true, muxLinks: 16, pool: 120, maxConn: 8000 };
    if (preset === 'medium') return { shared: true, muxLinks: 8, pool: 60, maxConn: 4000 };
    return { shared: false, muxLinks: 4, pool: 30, maxConn: 2000 };
  }

  function detectCapacityPreset(linkKey, isShared, poolSize, muxLinks, maxConn) {
    for (const p of ['light', 'medium', 'heavy']) {
      const rec = recommendCapacityFor(linkKey, p);
      if (rec.shared === isShared && rec.maxConn === maxConn) {
        if (isShared && rec.muxLinks === muxLinks) return p;
        if (!isShared && (rec.pool === poolSize || (p === 'light' && poolSize === 25))) return p;
      }
    }
    return 'custom';
  }

  function describeCapacityAdvice(linkKey, isShared, poolSize, muxLinks, maxConn) {
    const isRawKCP = ['icmp', 'faketcp', 'ip-spoof'].includes(linkKey);
    const isCDN = ['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(linkKey);
    const sessions = (maxConn || 2000).toLocaleString();
    if (isRawKCP) {
      if (!isShared) {
        return `⚠ Note: Raw packet modes (ICMP, FakeTCP, IP-Spoof) work best with Multiplexed Shared Links (Mux) using 2–4 links to avoid raw-socket contention.`;
      }
      return `✓ Recommended for raw packet transport: ${muxLinks || 2} Multiplexed Shared Link(s) carry up to ${sessions} concurrent user sessions smoothly without raw-socket overhead.`;
    }
    if (isCDN) {
      if (!isShared) {
        return `⚠ Note: Opening ${poolSize || 25} separate pool connections through a CDN can trigger Cloudflare rate limits. Multiplexed Shared Links (4–8 links) is recommended for CDN tunnels.`;
      }
      return `✓ Recommended for CDN transport: ${muxLinks || 4} Multiplexed Shared links avoid Cloudflare connection-rate limits while serving up to ${sessions} concurrent sessions.`;
    }
    if (isShared) {
      return `✓ Multiplexed Shared Links (${muxLinks || 4} parallel trunks, up to ${sessions} sessions): All users share ${muxLinks || 4} persistent encrypted connections — best for 30–500+ concurrent users because it prevents connection spikes and avoids head-of-line blocking.`;
    }
    return `✓ Dedicated Connection Pool (${poolSize || 30} pre-warmed spare links, up to ${sessions} sessions): Each user session gets its own dedicated bridge connection — lowest latency for 1–30 users on clean links. For 30+ concurrent users, switch to Multiplexed Shared Links (Mux).`;
  }

  function currentEditLinkKey() {
    if (!editingTunnel) return 'website';
    const e = editingTunnel.edge, o = editingTunnel.origin;
    const any = (e && e.info) || (o && o.info) || {};
    return editTunnelLinkKey(any);
  }

  function syncEditTunnelCapacityUI() {
    const isMux = radio('et-shared') === 'shared';
    if ($('et-pool-wrap')) $('et-pool-wrap').hidden = isMux;
    if ($('et-mux-wrap')) $('et-mux-wrap').hidden = !isMux;
    if ($('et-spare-ttl-wrap')) $('et-spare-ttl-wrap').hidden = isMux;
    if ($('et-sni-route-wrap')) {
      const hasEdge = !!(editingTunnel && editingTunnel.edge && editingTunnel.edge.server_id);
      $('et-sni-route-wrap').hidden = !hasEdge || (radio('et-fwd-proto') || 'tcp') !== 'tcp';
    }
    if ($('et-capacity-hint')) {
      const poolSize = Number(($('et-pool') && $('et-pool').value) || 30);
      const muxLinks = Number(($('et-mux-links') && $('et-mux-links').value) || 4);
      const maxConn = Number(($('et-max-conn') && $('et-max-conn').value) || 2000);
      $('et-capacity-hint').textContent = describeCapacityAdvice(currentEditLinkKey(), isMux, poolSize, muxLinks, maxConn);
    }
    syncChoiceCards($('edit-tunnel-dialog'));
  }

  function openEditTunnel(t) {
    editingTunnel = t;
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const any = ei || oi || {};
    const servicePorts = (oi && oi.service_ports && oi.service_ports.length) ? oi.service_ports : (ei ? ei.service_ports : []);
    const userPorts = (ei && ei.user_ports && ei.user_ports.length) ? ei.user_ports : servicePorts;
    const linkPort = (ei && ei.link_port) || (oi && oi.link_port) || 443;
    const isMux = !!any.mux;
    const poolVal = (ei && ei.pool_size) || (oi && oi.pool_size) || 30;
    const muxVal = (ei && ei.mux_links) || (oi && oi.mux_links) || 4;
    const maxConnVal = (ei && ei.max_conn) || (oi && oi.max_conn) || 2000;

    $('et-title').textContent = `Edit Tunnel: ${t.name}`;
    const where = [e && e.server_name, o && o.server_name].filter(Boolean).join(' ↔ ');
    $('et-sub').textContent = where
      ? `Update ports, capacity, or firewall settings across ${where}. Both servers will restart automatically.`
      : 'Update ports, capacity, or firewall settings for this tunnel.';

    $('et-service').value = (servicePorts || []).join(',');
    $('et-users').value = (userPorts || []).join(',') === (servicePorts || []).join(',') ? '' : (userPorts || []).join(',');
    $('et-linkport').value = String(linkPort);
    const curFwdProto = (ei && ei.forward_proto) || (oi && oi.forward_proto) || 'tcp';
    setRadio('et-fwd-proto', ['tcp', 'udp', 'both'].includes(curFwdProto) ? curFwdProto : 'tcp');
    if ($('et-route-hosts')) $('et-route-hosts').value = (ei && ei.route_hosts) || '';
    if ($('et-route-default')) $('et-route-default').checked = !!(ei && ei.route_default);

    setRadio('et-shared', isMux ? 'shared' : 'one');
    $('et-pool').value = String(poolVal);
    $('et-mux-links').value = String(muxVal);
    $('et-max-conn').value = String(maxConnVal);
    const linkKey = editTunnelLinkKey(any);
    setRadio('et-load', detectCapacityPreset(linkKey, isMux, Number(poolVal), Number(muxVal), Number(maxConnVal)));

    const pp = (ei && ei.proxy_protocol) || (oi && oi.proxy_protocol) || 'off';
    setRadio('et-proxy', ['off', 'v1', 'v2'].includes(pp) ? pp : 'off');

    const fw = ei && typeof ei.firewall === 'boolean' ? ei.firewall : true;
    $('et-firewall').checked = fw;

    if ($('et-peer-ip')) $('et-peer-ip').value = (ei && ei.peer_ip) || (oi && oi.peer_ip) || '';
    if ($('et-peer-wrap')) $('et-peer-wrap').hidden = !!(any.gre || any.sit);
    if ($('et-spare-ttl')) $('et-spare-ttl').value = (ei && ei.spare_ttl) || (oi && oi.spare_ttl) || '1m0s';
    if ($('et-drain')) $('et-drain').value = (ei && ei.drain) || (oi && oi.drain) || '10s';
    if ($('et-advanced')) $('et-advanced').open = false;

    if ($('et-guard-wrap')) {
      $('et-guard-wrap').hidden = !(e && e.server_id);
      if ($('et-max-per-ip')) $('et-max-per-ip').value = String((ei && ei.max_per_ip) || 0);
      if ($('et-rate-per-ip')) $('et-rate-per-ip').value = String((ei && ei.rate_per_ip) || 0);
      if ($('et-blocked-ips')) $('et-blocked-ips').value = ((ei && ei.blocked_ips) || []).join(', ');
    }

    const isEditCDN = !!(e && e.server_id && (any.cdn || any.alt_host));
    if ($('et-clean-section')) {
      $('et-clean-section').hidden = !isEditCDN;
      if ($('et-cleanips')) {
        $('et-cleanips').value = ((ei && ei.clean_ips) || []).join(', ');
      }
      resetCleanIPScanUI('et-cfscan-msg', 'et-cfscan-results');
    }

    if ($('et-mode-banner')) {
      const bothManaged = !!(e && o && e.server_id && o.server_id);
      $('et-mode-banner').hidden = !bothManaged;
      if (bothManaged && $('et-mode-summary')) {
        const relayBridgeIP = (ei && ei.local_ip) || (oi && oi.peer_ip) || '';
        const foreignBridgeIP = (ei && ei.peer_ip) || (oi && oi.local_ip) || '';
        const isIPv6 = relayBridgeIP.includes(':') || foreignBridgeIP.includes(':');
        $('et-mode-summary').textContent = `${any.mode === 'reverse' ? 'Reverse' : 'Direct'}${isIPv6 ? ' (IPv6)' : ''} · ${shortLinkLabel(any)} · Bridge :${linkPort}`;
      }
    }

    syncEditTunnelCapacityUI();

    $('et-error').textContent = '';
    $('et-ports-result').replaceChildren();
    $('edit-tunnel-form').hidden = false;
    openDialog($('edit-tunnel-dialog'));
    $('et-service').focus();
  }

  if ($('et-switch-mode-btn')) {
    $('et-switch-mode-btn').addEventListener('click', () => {
      const t = editingTunnel;
      $('edit-tunnel-dialog').close();
      if (t) openSwitchTunnel(t);
    });
  }
  if ($('et-guard-rec-btn')) {
    $('et-guard-rec-btn').addEventListener('click', () => {
      if ($('et-max-per-ip')) $('et-max-per-ip').value = '128';
      if ($('et-rate-per-ip')) $('et-rate-per-ip').value = '30';
    });
  }

  for (const el of document.querySelectorAll('input[name="et-load"]')) {
    el.addEventListener('change', () => {
      const preset = radio('et-load');
      if (preset && preset !== 'custom') {
        const rec = recommendCapacityFor(currentEditLinkKey(), preset);
        setRadio('et-shared', rec.shared ? 'shared' : 'one');
        if ($('et-pool')) $('et-pool').value = String(rec.pool);
        if ($('et-mux-links')) $('et-mux-links').value = String(rec.muxLinks);
        if ($('et-max-conn')) $('et-max-conn').value = String(rec.maxConn);
      }
      syncEditTunnelCapacityUI();
    });
  }
  for (const el of document.querySelectorAll('input[name="et-shared"]')) {
    el.addEventListener('change', () => {
      setRadio('et-load', 'custom');
      syncEditTunnelCapacityUI();
    });
  }
  for (const id of ['et-pool', 'et-mux-links', 'et-max-conn']) {
    if ($(id)) {
      $(id).addEventListener('input', () => {
        setRadio('et-load', 'custom');
        syncEditTunnelCapacityUI();
      });
    }
  }
  for (const el of document.querySelectorAll('input[name="et-proxy"], input[name="et-fwd-proto"]')) {
    el.addEventListener('change', () => syncEditTunnelCapacityUI());
  }

  $('et-cancel').addEventListener('click', () => $('edit-tunnel-dialog').close());

  const CDN_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];
  const CDN_OTHER_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
  const ALL_CDN_PORTS = [...CDN_HTTPS_PORTS, ...CDN_OTHER_PORTS];

  function portOwnedByTunnel(p, ownNameOrTag, includeSharedSolo) {
    if (!p || !ownNameOrTag) return false;
    const name = String(ownNameOrTag).replace(/^PortBridge tunnel\s+/, '').replace(/^"|"$/g, '').trim();
    if (!name) return false;
    const by = String(p.by || '');
    if (by === `PortBridge tunnel ${name}` || by.startsWith(`PortBridge tunnel ${name} `) ||
        by === `PortBridge tunnel "${name}"` || by.startsWith(`PortBridge tunnel "${name}" `)) {
      return true;
    }
    return !!(includeSharedSolo && p.shared && Array.isArray(p.shared_tunnels) && p.shared_tunnels.length === 1 && p.shared_tunnels[0] === name);
  }

  async function scanCDNPorts(relayId, foreignId, mode, ownTag, outEl, linkInput) {
    outEl.replaceChildren(h('li', null, 'Scanning Cloudflare & CDN ports on both servers...'));
    const portStr = ALL_CDN_PORTS.join(',');
    const fetchMap = async (srvId) => {
      if (!srvId) return null;
      try {
        const res = await api('POST', '/api/ports', { server: srvId, ports: portStr });
        const map = {};
        for (const p of (res.ports || [])) map[p.port] = p;
        return map;
      } catch (e) {
        return null;
      }
    };
    const [rMap, fMap] = await Promise.all([fetchMap(relayId), fetchMap(foreignId)]);
    if (!rMap && !fMap) {
      outEl.replaceChildren(h('li', { class: 'bad' }, 'Could not query ports on either server.'));
      return;
    }
    const items = ALL_CDN_PORTS.map((port) => {
      const rp = rMap ? rMap[port] : null;
      const fp = fMap ? fMap[port] : null;
      const rFree = rp && (rp.state === 'free' || portOwnedByTunnel(rp, ownTag, false));
      const fFree = fp && (fp.state === 'free' || portOwnedByTunnel(fp, ownTag, false));
      const isCF = CDN_HTTPS_PORTS.includes(port);
      const cdnLabel = isCF ? 'Cloudflare HTTPS' : 'Other CDN';
      const needFree = mode === 'direct' ? fFree : rFree;
      const bothFree = (!rMap || rFree) && (!fMap || fFree);
      let cls = 'bad';
      let statusText = 'Busy';
      if (bothFree) {
        cls = 'good';
        statusText = 'Free on both servers';
      } else if (needFree) {
        cls = 'good';
        statusText = mode === 'direct' ? 'Usable (free on Foreign)' : 'Usable (free on Relay)';
      } else {
        const rDesc = rp ? rp.state : '—';
        const fDesc = fp ? fp.state : '—';
        statusText = `Relay: ${rDesc} · Foreign: ${fDesc}`;
      }
      const useBtn = (bothFree || needFree) && linkInput
        ? h('button', {
            type: 'button',
            class: 'use-port-btn',
            onclick: () => {
              linkInput.value = String(port);
              if (linkInput.id === 'tn-linkport' && $('tn-probe-linkport')) {
                $('tn-probe-linkport').value = String(port);
              }
              linkInput.focus();
            }
          }, `Use :${port}`)
        : null;
      return h('li', { class: cls },
        h('strong', { class: 'mono' }, `Port ${port}`),
        ` (${cdnLabel}) — ${statusText}`,
        useBtn);
    });
    outEl.replaceChildren(...items);
  }

  if ($('et-scan-cdn')) {
    $('et-scan-cdn').addEventListener('click', () => {
      if (!editingTunnel) return;
      const t = editingTunnel;
      const e = t.edge, o = t.origin;
      const any = (e && e.info) || (o && o.info) || {};
      scanCDNPorts(
        e ? e.server_id : '',
        o ? o.server_id : '',
        any.mode || 'reverse',
        `PortBridge tunnel "${t.name}"`,
        $('et-ports-result'),
        $('et-linkport')
      );
    });
  }

  $('et-check').addEventListener('click', async () => {
    if (!editingTunnel) return;
    const t = editingTunnel;
    const e = t.edge, o = t.origin;
    const any = (e && e.info) || (o && o.info) || {};
    const mode = any.mode || 'reverse';
    const servicePorts = $('et-service').value.trim();
    const userPorts = $('et-users').value.trim() || servicePorts;
    const linkPort = Number($('et-linkport').value || 0);
    const out = $('et-ports-result');
    if (!portList.test(servicePorts) || !portList.test(userPorts) || !linkPort) {
      out.replaceChildren(h('li', { class: 'bad' }, 'Enter valid Inbound Port(s) and Tunnel Bridge Port first.'));
      return;
    }
    out.replaceChildren(h('li', null, 'Checking ports on servers...'));
    const relayPorts = userPorts + (mode === 'reverse' ? ',' + linkPort : '');
    const foreignPorts = servicePorts + (mode === 'direct' ? ',' + linkPort : '');
    const ownTag = `PortBridge tunnel "${t.name}"`;
    const fwdProto = radio('et-fwd-proto') || 'tcp';
    const hasRouteCfg = fwdProto === 'tcp' && !!(($('et-route-hosts') && $('et-route-hosts').value.trim()) || ($('et-route-default') && $('et-route-default').checked));
    const describe = async (half, list, role) => {
      if (!half) return [];
      const sName = half.server_name || half.server_id;
      try {
        const res = await api('POST', '/api/ports', { server: half.server_id, ports: list });
        return res.ports.map((p) => {
          let what = 'User listen port';
          if (p.port === linkPort && ((role === 'relay' && mode === 'reverse') || (role === 'foreign' && mode === 'direct'))) what = 'Tunnel bridge port';
          else if (role === 'foreign') what = 'Inbound port';
          const isSelf = portOwnedByTunnel(p, ownTag, what === 'User listen port');
          const by = p.by ? ` (${p.by.replace(/^PortBridge /, '')})` : '';
          let cls = 'good', text;
          if (what === 'Inbound port') {
            text = p.state === 'free' ? 'no service is listening on this port yet (is your X-UI / inbound running?)' : `active service listening${by} (ready)`;
            if (p.state === 'free') cls = 'warn';
            if (/^PortBridge tunnel/.test(p.by || '') && !isSelf) { cls = 'bad'; text = `already used by ${p.by.replace(/^PortBridge /, '')}`; }
          } else if (what === 'User listen port' && p.shared && !isSelf) {
            if (fwdProto !== 'tcp') {
              text = `shared SNI/Host port${by} — cannot share with UDP forwarding`;
              cls = 'bad';
            } else if (hasRouteCfg) {
              const hostsNote = p.shared_hosts && p.shared_hosts.length ? ` [routed: ${p.shared_hosts.join(', ')}]` : '';
              text = `sharable via SNI/Host router${by}${hostsNote}`;
              cls = 'good';
            } else {
              text = `shared SNI/Host port${by} — enter SNI / Host Routing Domain(s) above to share this port`;
              cls = 'warn';
            }
          } else if (isSelf || p.state === 'free') {
            text = isSelf ? `currently used by this tunnel "${t.name}" (will be kept)` : 'available (free)';
            cls = 'good';
          } else {
            text = `${p.state}${by}`;
            cls = 'bad';
          }
          return h('li', { class: cls }, `${sName} — ${what} ${p.port}: ${text}`);
        });
      } catch (err) {
        return [h('li', { class: 'warn' }, `${sName}: could not check ports (${err.message})`)];
      }
    };
    const [a, b] = await Promise.all([describe(e, relayPorts, 'relay'), describe(o, foreignPorts, 'foreign')]);
    out.replaceChildren(...a, ...b);
  });

  $('edit-tunnel-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!editingTunnel) return;
    const t = editingTunnel;
    const err = $('et-error');
    err.textContent = '';
    const fail = (msg, el) => { err.textContent = msg; if (el) el.focus(); };

    const servicePorts = $('et-service').value.trim();
    const userPorts = $('et-users').value.trim();
    const linkPort = Number($('et-linkport').value || 0);
    const isMux = radio('et-shared') === 'shared';
    const poolSize = Number($('et-pool').value || 0);
    const muxLinks = Number($('et-mux-links').value || 0);
    const maxConn = Number($('et-max-conn').value || 0);
    const maxPerIP = Number(($('et-max-per-ip') && $('et-max-per-ip').value) || 0);
    const ratePerIP = Number(($('et-rate-per-ip') && $('et-rate-per-ip').value) || 0);
    const proxyProto = radio('et-proxy') || 'off';
    const firewall = $('et-firewall').checked ? 'on' : 'off';
    const peerIP = $('et-peer-ip') ? $('et-peer-ip').value.trim() : '';
    const spareTTL = ($('et-spare-ttl') && !isMux) ? $('et-spare-ttl').value.trim() : '';
    const drain = $('et-drain') ? $('et-drain').value.trim() : '';

    if (!portList.test(servicePorts)) return fail('Enter the Foreign Inbound Port(s), separated by commas.', $('et-service'));
    if (userPorts && !portList.test(userPorts)) return fail('Enter the Relay User Listen Port(s) separated by commas, or leave empty to match Inbound Port(s).', $('et-users'));
    if (userPorts && userPorts.split(',').length !== servicePorts.split(',').length) {
      return fail('The number of User Listen Ports must match the number of Inbound Ports.', $('et-users'));
    }
    if (!(linkPort >= 1 && linkPort <= 65535)) return fail('Tunnel Bridge Port must be between 1 and 65535.', $('et-linkport'));
    if (!isMux && !(poolSize >= 1 && poolSize <= 10000)) return fail('Connection Pool Size must be between 1 and 10000.', $('et-pool'));
    if (isMux && !(muxLinks >= 1 && muxLinks <= 16)) return fail('Shared Mux Connections must be between 1 and 16.', $('et-mux-links'));
    if (!(maxConn >= 1 && maxConn <= 100000)) return fail('Max Concurrent User Sessions must be between 1 and 100000.', $('et-max-conn'));
    if (!(maxPerIP >= 0 && maxPerIP <= 100000)) return fail('Max Concurrent Sessions per Client IP must be between 0 and 100000.', $('et-max-per-ip'));
    if (!(ratePerIP >= 0 && ratePerIP <= 100000)) return fail('Max New Connections/sec per Client IP must be between 0 and 100000.', $('et-rate-per-ip'));

    const body = {
      name: t.name,
      edge: t.edge ? t.edge.server_id : '',
      origin: t.origin ? t.origin.server_id : '',
      service_ports: servicePorts,
      user_ports: userPorts || servicePorts,
      link_port: linkPort,
      forward_proto: radio('et-fwd-proto') || 'tcp',
      mux: isMux ? 'on' : 'off',
      pool: !isMux ? poolSize : 0,
      mux_links: isMux ? muxLinks : 0,
      max_conn: maxConn,
      spare_ttl: spareTTL,
      drain,
      peer_ip: peerIP,
      proxy_protocol: proxyProto,
      firewall,
    };
    if (t.edge && t.edge.server_id) {
      body.max_per_ip = Math.floor(maxPerIP);
      body.rate_per_ip = Math.floor(ratePerIP);
      if ($('et-blocked-ips')) {
        body.blocked_ips = $('et-blocked-ips').value.trim();
        body.update_blocked_ips = true;
      }
      if (body.forward_proto === 'tcp') {
        body.route_hosts = $('et-route-hosts') ? $('et-route-hosts').value.trim() : '';
        body.update_route_hosts = true;
        body.route_default = ($('et-route-default') && $('et-route-default').checked) ? 'on' : 'off';
      } else {
        body.route_hosts = '';
        body.update_route_hosts = true;
        body.route_default = 'off';
      }
    }
    if ($('et-clean-section') && !$('et-clean-section').hidden && $('et-cleanips')) {
      body.clean_ips = $('et-cleanips').value.trim();
      body.update_clean_ips = true;
    }

    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/tunnels/edit', body);
      followEditTunnelJob(res.job, t.name);
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
    }
  });

  function followEditTunnelJob(id, name) {
    if ($('edit-tunnel-dialog') && $('edit-tunnel-dialog').open) $('edit-tunnel-dialog').close();
    const gen = openActivityDock(`Updating Tunnel "${name}"`, 'Applying updated settings…');
    let curLines = [];
    const reopenEdit = () => {
      $('edit-tunnel-form').hidden = false;
      openDialog($('edit-tunnel-dialog'));
      $('et-service').focus();
    };
    const poll = async () => {
      if (gen !== activityState.gen) return;
      let job;
      try {
        job = await api('GET', '/api/jobs/' + encodeURIComponent(id));
        if (gen !== activityState.gen) return;
      } catch (e) {
        if (gen !== activityState.gen) return;
        if (e.status === 401) return;
        finishActivityDock(false, curLines, e.message, [
          { label: 'Edit Settings', primary: true, onClick: reopenEdit },
        ]);
        return;
      }
      curLines = job.lines || [];
      if (!job.done) {
        renderActivitySteps(curLines, 'running');
        setTimeout(poll, 1000);
        return;
      }
      if (job.error) {
        finishActivityDock(false, curLines, 'Could not update tunnel. ' + sentence(job.error), [
          { label: 'Edit Settings', primary: true, onClick: reopenEdit },
        ]);
      } else {
        finishActivityDock(true, curLines, `Tunnel "${name}" has been updated and restarted.`, []);
      }
      lastTunnels = lastServers = '';
      refresh();
    };
    poll();
  }

  // ------------------------------------------------------------- tunnel logs

  let activeLogsTarget = null;

  async function loadTunnelLogs() {
    if (!activeLogsTarget) return;
    const btn = $('logs-refresh');
    btn.disabled = true;
    $('logs-body').replaceChildren(h('p', { class: 'muted' }, 'Fetching recent service logs...'));
    try {
      const res = await api('POST', '/api/tunnels/logs', activeLogsTarget);
      const list = res.results || res.logs || [];
      const panes = list.map((entry) =>
        h('div', { class: 'log-pane' },
          h('div', { class: 'log-pane-head' },
            h('span', null, `${entry.server} (${entry.role})`),
            entry.ok ? h('span', { class: 'state ok' }, 'Loaded') : h('span', { class: 'state bad' }, 'Unavailable')),
          h('pre', { class: 'log-view' }, entry.ok ? (entry.logs || 'No log entries yet.') : sentence(entry.error))));
      $('logs-body').replaceChildren(...(panes.length ? panes : [h('p', { class: 'muted' }, 'No logs available.')]));
    } catch (e) {
      $('logs-body').replaceChildren(h('p', { class: 'error' }, e.message));
    } finally {
      btn.disabled = false;
    }
  }

  function openTunnelLogs(t, target) {
    activeLogsTarget = target;
    $('logs-title').textContent = `Logs: ${t.name}`;
    openDialog($('logs-dialog'));
    loadTunnelLogs();
    $('logs-close').focus();
  }

  $('logs-refresh').addEventListener('click', loadTunnelLogs);
  $('logs-close').addEventListener('click', () => $('logs-dialog').close());

  // ----------------------------------------- tunnel diagnostics & speed test

  let activeDiagTarget = null;
  let activeDiagTunnel = null;

  async function runTunnelChecks() {
    if (!activeDiagTarget) return;
    const btn = $('diag-refresh');
    btn.disabled = true;
    $('diag-checks').replaceChildren(h('p', { class: 'muted' }, 'Running live diagnostic checks on both servers...'));
    try {
      const res = await api('POST', '/api/tunnels/check', activeDiagTarget);
      const list = res.results || res.reports || [];
      const cols = list.map((rep) => {
        if (!rep.ok && rep.error && !(rep.checks && rep.checks.length)) {
          return h('div', { class: 'diag-col' },
            h('div', { class: 'diag-col-head' },
              h('span', null, `${rep.server} (${rep.role})`),
              h('span', { class: 'state bad' }, 'Error')),
            h('p', { class: 'error' }, sentence(rep.error)));
        }
        const rawChecks = rep.checks || [];
        const dialsOut = rawChecks.some((c) => c.label === 'Peer bridge port');
        const checks = rawChecks.filter((c) => !(dialsOut && c.label === 'Bridge port firewall'));
        const hasBad = checks.some((c) => c.status === 'bad');
        const hasWarn = checks.some((c) => c.status === 'warn');
        const headState = hasBad ? ['bad', 'Needs Attention'] : (hasWarn ? ['warn', 'Warning'] : ['ok', 'Healthy']);
        const items = checks.map((c) => {
          const isFwLocked = c.label === 'Bridge port firewall' && /^Enabled/i.test(c.detail || '');
          const effStatus = isFwLocked ? 'ok' : c.status;
          const st = effStatus === 'ok'
            ? ['ok', 'OK']
            : (effStatus === 'warn'
              ? ['warn', 'Warning']
              : (effStatus === 'note' ? ['note', 'Info'] : ['bad', 'Problem']));
          return h('li', { class: 'check-item ' + st[0] },
            h('div', { class: 'check-item-top' },
              h('span', null, c.label),
              h('span', { class: 'state ' + st[0] }, st[1])),
            c.detail ? h('div', { class: 'check-item-detail' }, c.detail) : null,
            c.note ? h('div', { class: 'check-item-detail muted' }, c.note) : null);
        });
        return h('div', { class: 'diag-col' },
          h('div', { class: 'diag-col-head' },
            h('span', null, `${rep.server} (${rep.role})`),
            h('span', { class: 'state ' + headState[0] }, headState[1])),
          h('ul', { class: 'check-list' }, items));
      });
      const blocked = list.some((rep) => (rep.checks || []).some((c) =>
        c.status === 'bad' && (c.label === 'End-to-end data flow' || c.label === 'Inter-server link' || c.label === 'Peer bridge port')));
      const children = cols.length ? cols.slice() : [h('p', { class: 'muted' }, 'No diagnostic data returned.')];
      if (blocked) {
        // The same advice the benchmark gives: a link that stays blocked is
        // usually the network refusing this mode, not a fault in the tunnel.
        children.push(h('div', { class: 'notice update diag-hint' },
          h('strong', null, 'The link between the servers is not carrying data. '),
          h('span', null, 'If both halves are running and this stays the same, this network may be blocking this tunnel mode. Open New Tunnel and use "Find Best Tunnel Mode" (and "Deep Scan" if few modes work) to find one that gets through.')));
      }
      $('diag-checks').replaceChildren(...children);
    } catch (e) {
      $('diag-checks').replaceChildren(h('p', { class: 'error' }, e.message));
    } finally {
      btn.disabled = false;
    }
  }

  function renderClientInspector(rep, syncInputs) {
    const statsEl = $('diag-clients-stats');
    const listEl = $('diag-clients-list');
    if (!statsEl || !listEl) return;
    if (!rep) {
      statsEl.replaceChildren();
      listEl.replaceChildren();
      return;
    }
    const blockedList = Array.isArray(rep.blocked_ips) ? rep.blocked_ips : [];
    const blockedSet = new Set(blockedList);
    if (syncInputs) {
      if ($('diag-max-per-ip')) $('diag-max-per-ip').value = String(rep.max_per_ip || 0);
      if ($('diag-rate-per-ip')) $('diag-rate-per-ip').value = String(rep.rate_per_ip || 0);
      if ($('diag-blocked-ips')) $('diag-blocked-ips').value = blockedList.join(', ');
    }
    const drops = Number(rep.abuse_drops) || 0;
    const chips = [
      h('span', { class: 'guard-stat-chip' },
        h('strong', null, String(rep.active_users || 0)), ' online ', rep.active_users === 1 ? 'IP' : 'IPs'),
      h('span', { class: 'guard-stat-chip' + (drops > 0 ? ' is-warn' : '') },
        h('strong', null, String(drops)), ' guard ', drops === 1 ? 'drop' : 'drops'),
      h('span', { class: 'guard-stat-chip' },
        'Max/IP: ', h('strong', null, rep.max_per_ip ? `${rep.max_per_ip} conns` : 'Unlimited')),
      h('span', { class: 'guard-stat-chip' },
        'Rate/IP: ', h('strong', null, rep.rate_per_ip ? `${rep.rate_per_ip}/s` : 'Unlimited')),
      h('span', { class: 'guard-stat-chip' + (blockedList.length ? ' is-blocked' : '') },
        'Blocked: ', h('strong', null, String(blockedList.length))),
    ];
    statsEl.replaceChildren(...chips);

    const seenIPs = new Set();
    const rowsData = [];
    for (const c of (rep.top_clients || [])) {
      if (!c || !c.ip) continue;
      seenIPs.add(c.ip);
      rowsData.push(c);
    }
    for (const b of blockedList) {
      if (!seenIPs.has(b)) {
        rowsData.push({
          ip: b,
          active: 0,
          total_conns: 0,
          rejected: 0,
          bytes_up: 0,
          bytes_down: 0,
          blocked: true,
          last_seen_sec: -1,
        });
      }
    }

    if (!rowsData.length) {
      listEl.replaceChildren(h('p', { class: 'muted small guard-empty-note' },
        rep.running
          ? 'No client connections or blocked IPs recorded yet on this Relay tunnel.'
          : 'Tunnel is currently stopped on the Relay server. Start it to inspect live client IPs.'));
      return;
    }

    const rowEls = rowsData.map((c) => {
      const isBlocked = !!(c.blocked || blockedSet.has(c.ip));
      const statePill = isBlocked
        ? h('span', { class: 'badge badge-guard is-blocked' }, 'Blocked')
        : (c.active > 0
            ? h('span', { class: 'badge badge-ok' }, `${c.active} active`)
            : h('span', { class: 'badge' }, 'Idle'));
      const seenText = c.active > 0
        ? 'connected now'
        : (typeof c.last_seen_sec === 'number' && c.last_seen_sec >= 0
            ? `${duration(c.last_seen_sec)} ago`
            : 'blocklist rule');

      const metaKids = [];
      if (c.total_conns > 0 || c.active > 0) {
        metaKids.push(h('span', { class: 'guard-meta-pill mono' }, `${c.total_conns || 0} conns`));
      }
      if (c.rejected > 0) {
        metaKids.push(h('span', { class: 'guard-meta-pill is-warn mono' }, `${c.rejected} rejected`));
      }
      if ((c.bytes_up || 0) > 0 || (c.bytes_down || 0) > 0) {
        metaKids.push(h('span', { class: 'guard-meta-pill mono' }, `↑ ${fmtTrafficBytes(c.bytes_up || 0)} · ↓ ${fmtTrafficBytes(c.bytes_down || 0)}`));
      }

      const actionBtn = isBlocked
        ? h('button', {
            type: 'button',
            class: 'guard-row-btn',
            onclick: (ev) => applyClientGuardUpdate({ unblock_ip: c.ip }, ev.currentTarget),
          }, 'Unblock')
        : h('button', {
            type: 'button',
            class: 'guard-row-btn danger-text',
            onclick: (ev) => applyClientGuardUpdate({ block_ip: c.ip }, ev.currentTarget),
          }, 'Block IP');

      return h('div', { class: 'guard-client-row' + (isBlocked ? ' is-blocked' : '') },
        h('div', { class: 'guard-client-left' },
          h('code', { class: 'mono guard-client-ip' }, c.ip),
          statePill,
          h('span', { class: 'muted small' }, seenText)),
        h('div', { class: 'guard-client-meta' }, ...metaKids, actionBtn));
    });
    listEl.replaceChildren(...rowEls);
  }

  async function loadTunnelClients(syncInputs) {
    if (!activeDiagTarget || !activeDiagTarget.edge) return;
    const btn = $('diag-clients-refresh-btn');
    if (btn) btn.disabled = true;
    try {
      const rep = await api('POST', '/api/tunnels/clients', activeDiagTarget);
      renderClientInspector(rep, !!syncInputs);
    } catch (e) {
      if ($('diag-clients-list')) {
        $('diag-clients-list').replaceChildren(h('p', { class: 'error small' }, e.message));
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function applyClientGuardUpdate(patch, btn) {
    if (!activeDiagTarget || !activeDiagTarget.edge) return;
    const msgEl = $('diag-guard-msg');
    if (msgEl) {
      msgEl.textContent = '';
      msgEl.className = 'small';
    }
    const origText = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.classList.add('is-loading');
    }
    try {
      const rep = await api('POST', '/api/tunnels/client-guard', {
        edge: activeDiagTarget.edge,
        name: activeDiagTarget.name,
        ...patch,
      });
      renderClientInspector(rep, true);
      if (msgEl) {
        msgEl.textContent = rep.message || 'Per-IP guard updated.';
        msgEl.className = 'small good';
      }
      if (activeDiagTunnel && activeDiagTunnel.edge && activeDiagTunnel.edge.info) {
        activeDiagTunnel.edge.info.max_per_ip = rep.max_per_ip || 0;
        activeDiagTunnel.edge.info.rate_per_ip = rep.rate_per_ip || 0;
        activeDiagTunnel.edge.info.blocked_ips = Array.isArray(rep.blocked_ips) ? rep.blocked_ips : [];
      }
      lastTunnels = '';
      refresh();
    } catch (e) {
      if (msgEl) {
        msgEl.textContent = e.message;
        msgEl.className = 'small bad';
      }
    } finally {
      if (btn) {
        btn.classList.remove('is-loading');
        if (origText) btn.textContent = origText;
        btn.disabled = false;
      }
    }
  }

  function openTunnelDiag(t, target, focusGuard) {
    activeDiagTarget = target;
    activeDiagTunnel = t;
    $('diag-title').textContent = `Diagnose & Speed Test: ${t.name}`;
    const where = [t.edge && t.edge.server_name, t.origin && t.origin.server_name].filter(Boolean).join(' ↔ ');
    if ($('diag-sub')) {
      $('diag-sub').textContent = where ? `Health verification, live client IP guard, and throughput testing across ${where}.` : 'Health verification and throughput testing.';
    }
    const ei = t.edge && t.edge.info ? t.edge.info : null;
    const hasEdge = !!(t.edge && t.edge.server_id);
    if ($('diag-guard-box')) {
      $('diag-guard-box').hidden = !hasEdge;
      if (hasEdge) {
        if ($('diag-max-per-ip')) $('diag-max-per-ip').value = String((ei && ei.max_per_ip) || 0);
        if ($('diag-rate-per-ip')) $('diag-rate-per-ip').value = String((ei && ei.rate_per_ip) || 0);
        if ($('diag-blocked-ips')) $('diag-blocked-ips').value = (ei && ei.blocked_ips ? ei.blocked_ips : []).join(', ');
        if ($('diag-guard-msg')) {
          $('diag-guard-msg').textContent = '';
          $('diag-guard-msg').className = 'small';
        }
        if ($('diag-clients-stats')) $('diag-clients-stats').replaceChildren();
        if ($('diag-clients-list')) {
          $('diag-clients-list').replaceChildren(h('p', { class: 'muted small' }, 'Loading live client IPs from Relay...'));
        }
      }
    }
    const canDiagCF = !!(ei && (ei.cdn || ei.alt_host) && t.edge && t.edge.server_id && t.origin && t.origin.server_id);
    if ($('diag-clean-box')) {
      $('diag-clean-box').hidden = !canDiagCF;
      if ($('diag-cleanips')) {
        $('diag-cleanips').value = (ei && ei.clean_ips ? ei.clean_ips : []).join(', ');
      }
      resetCleanIPScanUI('diag-cfscan-msg', 'diag-cfscan-results');
    }
    $('speedtest-out').hidden = true;
    $('speedtest-out').textContent = '';
    if ($('speedtest-error')) $('speedtest-error').textContent = '';
    openDialog($('diag-dialog'));
    runTunnelChecks();
    if (hasEdge) loadTunnelClients(true);
    if (focusGuard && hasEdge && $('diag-guard-box')) {
      if ($('diag-max-per-ip')) $('diag-max-per-ip').focus();
      $('diag-guard-box').scrollIntoView({ block: 'start' });
    } else {
      $('diag-close').focus();
    }
  }

  $('diag-refresh').addEventListener('click', () => {
    runTunnelChecks();
    if (activeDiagTarget && activeDiagTarget.edge) loadTunnelClients(false);
  });
  if ($('diag-guard-rec-btn')) {
    $('diag-guard-rec-btn').addEventListener('click', () => {
      if ($('diag-max-per-ip')) $('diag-max-per-ip').value = '128';
      if ($('diag-rate-per-ip')) $('diag-rate-per-ip').value = '30';
    });
  }
  if ($('diag-clients-refresh-btn')) {
    $('diag-clients-refresh-btn').addEventListener('click', () => loadTunnelClients(false));
  }
  if ($('diag-guard-save-btn')) {
    $('diag-guard-save-btn').addEventListener('click', () => {
      const maxPerIP = Number(($('diag-max-per-ip') && $('diag-max-per-ip').value) || 0);
      const ratePerIP = Number(($('diag-rate-per-ip') && $('diag-rate-per-ip').value) || 0);
      const msgEl = $('diag-guard-msg');
      if (!(maxPerIP >= 0 && maxPerIP <= 100000)) {
        if (msgEl) { msgEl.textContent = 'Max Sessions / Client IP must be between 0 and 100000.'; msgEl.className = 'small bad'; }
        if ($('diag-max-per-ip')) $('diag-max-per-ip').focus();
        return;
      }
      if (!(ratePerIP >= 0 && ratePerIP <= 100000)) {
        if (msgEl) { msgEl.textContent = 'Max New Conns/sec / Client IP must be between 0 and 100000.'; msgEl.className = 'small bad'; }
        if ($('diag-rate-per-ip')) $('diag-rate-per-ip').focus();
        return;
      }
      const blockedStr = $('diag-blocked-ips') ? $('diag-blocked-ips').value.trim() : '';
      applyClientGuardUpdate({
        max_per_ip: Math.floor(maxPerIP),
        rate_per_ip: Math.floor(ratePerIP),
        blocked_ips: blockedStr,
      }, $('diag-guard-save-btn'));
    });
  }
  $('diag-close').addEventListener('click', () => $('diag-dialog').close());

  function resetCleanIPScanUI(msgId, boxId) {
    const msgEl = $(msgId);
    if (msgEl) {
      msgEl.textContent = '';
      msgEl.className = 'small';
    }
    const boxEl = $(boxId);
    if (boxEl) {
      boxEl.hidden = true;
      boxEl.replaceChildren();
    }
  }

  async function runCloudflareCleanIPScan(opts) {
    const { btn, relay, foreign, tunnel, domain, port, transport, inputEl, mirrorInputEl, msgEl, boxEl, domainInputEl } = opts;
    if (!relay || !foreign) {
      if (msgEl) {
        msgEl.textContent = 'Select both the Relay (Iran) and Foreign servers first.';
        msgEl.className = 'small bad';
      }
      return;
    }
    if (!domain) {
      if (msgEl) {
        msgEl.textContent = 'Enter or select your Cloudflare-proxied subdomain first so PortBridge can verify Clean IPs end-to-end.';
        msgEl.className = 'small bad';
      }
      if (domainInputEl) domainInputEl.focus();
      return;
    }
    const origText = btn ? btn.textContent : 'Scan Clean CF IPs';
    if (btn) {
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Scanning 44 CF Subnets…';
    }
    if (msgEl) {
      msgEl.textContent = `Scanning 44 Cloudflare /24 subnets from your Iran Relay through ${domain} into your Foreign server (typically 8–18s)…`;
      msgEl.className = 'small muted';
    }
    if (boxEl) {
      boxEl.hidden = true;
      boxEl.replaceChildren();
    }
    try {
      const res = await api('POST', '/api/probe/cf-scan', {
        relay,
        foreign,
        tunnel: tunnel || '',
        domain,
        port: Number(port || 0),
        transport: transport || 'wss',
        max_select: 5,
      });
      const rep = res.report || {};
      const allResults = rep.results || [];
      const rec = rep.recommended || [];
      const selected = new Set(rec);
      const syncInput = () => {
        const val = Array.from(selected).join(', ');
        if (inputEl) inputEl.value = val;
        if (mirrorInputEl) mirrorInputEl.value = val;
      };
      if (selected.size > 0) {
        syncInput();
        if (msgEl) {
          msgEl.textContent = `Found ${rep.verified_count || selected.size} verified Clean Cloudflare IPs — top ${selected.size} subnet-diverse IPs selected below.`;
          msgEl.className = 'small good';
        }
      } else if (msgEl) {
        msgEl.textContent = (rep.notes && rep.notes[0]) || 'No Cloudflare edge IPs completed sustained transfer verification.';
        msgEl.className = 'small bad';
      }

      if (boxEl && allResults.length) {
        const primaryRows = allResults.filter((r) => r.status !== 'blocked');
        const blockedRows = allResults.filter((r) => r.status === 'blocked');
        const rowSyncFns = [];

        const buildRow = (r) => {
          const canCheck = r.status === 'ok' || r.status === 'stage1_ok';
          const isChecked = selected.has(r.ip);
          const rowEl = h('li', {
            class: 'cfscan-row' + (isChecked ? ' is-selected' : '') + (r.status === 'blocked' ? ' is-failed' : ''),
          });
          let cb = null;
          if (canCheck) {
            cb = h('input', { type: 'checkbox', checked: isChecked });
            cb.addEventListener('change', () => {
              if (cb.checked) {
                selected.add(r.ip);
                rowEl.classList.add('is-selected');
              } else {
                selected.delete(r.ip);
                rowEl.classList.remove('is-selected');
              }
              syncInput();
            });
            rowSyncFns.push(() => {
              const on = selected.has(r.ip);
              cb.checked = on;
              rowEl.classList.toggle('is-selected', on);
            });
          }
          const left = h('div', { class: 'cfscan-row-left' },
            cb,
            h('span', { class: 'cfscan-ip mono' }, r.ip),
            r.subnet ? h('span', { class: 'cfscan-subnet mono' }, r.subnet) : null);

          const metrics = h('div', { class: 'cfscan-row-metrics' });
          if (r.status === 'ok') {
            if (r.rtt_ms > 0) metrics.append(h('span', { class: 'cfscan-metric mono' }, `${Math.round(r.rtt_ms)} ms`));
            metrics.append(h('span', { class: 'cfscan-metric mono' }, `↓ ${r.down_mbps} / ↑ ${r.up_mbps} Mbps`));
            metrics.append(h('span', { class: 'cfscan-metric cfscan-score' }, `Score ${r.score}`));
          } else if (r.status === 'stage1_ok') {
            metrics.append(h('span', { class: 'cfscan-metric mono' }, `${Math.round(r.rtt_ms || r.handshake_ms || 0)} ms (handshake OK)`));
          } else if (r.status === 'throttled') {
            metrics.append(h('span', { class: 'state warn' }, 'Throttled mid-stream'));
          } else {
            metrics.append(h('span', { class: 'muted small' }, r.error || 'Blocked'));
          }
          rowEl.append(left, metrics);
          return rowEl;
        };

        const listEl = h('ul', { class: 'cfscan-list' });
        for (const r of primaryRows) listEl.append(buildRow(r));

        let moreBtn = null;
        if (blockedRows.length) {
          let showingBlocked = primaryRows.length === 0;
          const blockedNodes = blockedRows.slice(0, 16).map(buildRow);
          if (showingBlocked) {
            for (const n of blockedNodes) listEl.append(n);
          } else {
            moreBtn = h('button', {
              type: 'button',
              class: 'cfscan-toggle-more',
              onclick: () => {
                showingBlocked = !showingBlocked;
                if (showingBlocked) {
                  for (const n of blockedNodes) listEl.append(n);
                  moreBtn.textContent = 'Hide blocked subnets';
                } else {
                  for (const n of blockedNodes) n.remove();
                  moreBtn.textContent = `Show ${blockedNodes.length} blocked subnets`;
                }
              }
            }, `Show ${blockedNodes.length} blocked subnets`);
          }
        }

        const summaryBar = h('div', { class: 'cfscan-summary-bar' },
          h('span', null,
            h('strong', null, `${rep.verified_count || 0} verified clean`),
            ` · ${rep.passed_stage1 || 0}/${rep.scanned_count || allResults.length} handshakes (${String(rep.transport || 'wss').toUpperCase()} :${rep.port || port || 443})`),
          selected.size > 0
            ? h('button', {
                type: 'button',
                class: 'use-port-btn',
                onclick: () => {
                  selected.clear();
                  for (const ip of rec) selected.add(ip);
                  for (const fn of rowSyncFns) fn();
                  syncInput();
                }
              }, `Reset Top ${rec.length}`)
            : null);

        const boxKids = [summaryBar, listEl];
        if (moreBtn) boxKids.push(moreBtn);
        if (rep.notes && rep.notes.length && selected.size > 0) {
          boxKids.push(h('p', { class: 'cfscan-notes' }, rep.notes.join(' ')));
        }
        boxEl.replaceChildren(...boxKids);
        boxEl.hidden = false;
      }
    } catch (e) {
      if (msgEl) {
        msgEl.textContent = e.message;
        msgEl.className = 'small bad';
      }
    } finally {
      if (btn) {
        btn.classList.remove('is-loading');
        btn.textContent = origText;
        btn.disabled = false;
      }
    }
  }

  if ($('et-cfscan-btn')) {
    $('et-cfscan-btn').addEventListener('click', () => {
      if (!editingTunnel || !editingTunnel.edge || !editingTunnel.origin) return;
      const ei = editingTunnel.edge.info || {};
      const oi = editingTunnel.origin.info || {};
      const dom = ei.alt_host || (ei.cdn ? ei.server_name : '') || (editingTunnel.auto_heal && editingTunnel.auto_heal.cdn_domain) || '';
      runCloudflareCleanIPScan({
        btn: $('et-cfscan-btn'),
        relay: editingTunnel.edge.server_id,
        foreign: editingTunnel.origin.server_id,
        tunnel: editingTunnel.name,
        domain: dom,
        port: Number($('et-linkport').value || ei.link_port || oi.link_port || 2053),
        transport: ei.transport || oi.transport || 'wss',
        inputEl: $('et-cleanips'),
        msgEl: $('et-cfscan-msg'),
        boxEl: $('et-cfscan-results'),
      });
    });
  }

  if ($('diag-cfscan-btn')) {
    $('diag-cfscan-btn').addEventListener('click', () => {
      if (!activeDiagTarget || !activeDiagTunnel) return;
      const ei = (activeDiagTunnel.edge && activeDiagTunnel.edge.info) || {};
      const dom = ei.alt_host || (ei.cdn ? ei.server_name : '') || (activeDiagTunnel.auto_heal && activeDiagTunnel.auto_heal.cdn_domain) || '';
      runCloudflareCleanIPScan({
        btn: $('diag-cfscan-btn'),
        relay: activeDiagTarget.edge,
        foreign: activeDiagTarget.origin,
        tunnel: activeDiagTarget.name,
        domain: dom,
        port: ei.link_port || 2053,
        transport: ei.transport || 'wss',
        inputEl: $('diag-cleanips'),
        msgEl: $('diag-cfscan-msg'),
        boxEl: $('diag-cfscan-results'),
      });
    });
  }

  if ($('diag-cfscan-apply')) {
    $('diag-cfscan-apply').addEventListener('click', async () => {
      if (!activeDiagTarget || !activeDiagTarget.edge) return;
      const btn = $('diag-cfscan-apply');
      const msgEl = $('diag-cfscan-msg');
      const raw = $('diag-cleanips') ? $('diag-cleanips').value.trim() : '';
      btn.disabled = true;
      btn.classList.add('is-loading');
      const orig = btn.textContent;
      btn.textContent = 'Applying…';
      if (msgEl) {
        msgEl.textContent = 'Updating Clean Cloudflare IPs and restarting Relay service…';
        msgEl.className = 'small muted';
      }
      try {
        const res = await api('POST', '/api/tunnels/clean-ips', {
          name: activeDiagTarget.name,
          edge: activeDiagTarget.edge,
          clean_ips: raw,
        });
        const applied = res.clean_ips || [];
        if ($('diag-cleanips')) $('diag-cleanips').value = applied.join(', ');
        if (activeDiagTunnel && activeDiagTunnel.edge && activeDiagTunnel.edge.info) {
          activeDiagTunnel.edge.info.clean_ips = applied;
        }
        if (msgEl) {
          msgEl.textContent = applied.length
            ? `Applied ${applied.length} Clean Cloudflare ${applied.length === 1 ? 'IP' : 'IPs'} (${applied.join(', ')}) on the Iran Relay.`
            : 'Cleared Clean Cloudflare IPs (reverted to default Cloudflare DNS).';
          msgEl.className = 'small good';
        }
        lastTunnels = '';
        refresh();
        runTunnelChecks();
      } catch (e) {
        if (msgEl) {
          msgEl.textContent = e.message;
          msgEl.className = 'small bad';
        }
      } finally {
        btn.classList.remove('is-loading');
        btn.textContent = orig;
        btn.disabled = false;
      }
    });
  }

  $('speedtest-run').addEventListener('click', async () => {
    if (!activeDiagTarget) return;
    const btn = $('speedtest-run');
    const out = $('speedtest-out');
    const err = $('speedtest-error');
    btn.disabled = true;
    if (err) err.textContent = '';
    out.hidden = false;
    out.textContent = `Running latency, download & upload speed test through tunnel "${activeDiagTarget.name}"...\nPlease wait. This usually takes 15–30 seconds, and up to two minutes on a slow link...`;
    try {
      const res = await api('POST', '/api/tunnels/speedtest', activeDiagTarget);
      out.textContent = res.output || 'Speed test finished.';
    } catch (e) {
      out.hidden = true;
      if (err) err.textContent = e.message;
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------ server speed tuning (BBR)

  let tuningServer = null;

  function renderTuneDialog(info) {
    const banner = $('tune-banner');
    banner.hidden = false;
    const tunedByPB = !!(info.tuned_by_pb || info.tuned_by_portbridge);
    if (info.bbr_active) {
      banner.className = 'notice';
      banner.replaceChildren(
        h('strong', null, 'BBR TCP Acceleration is Active. '),
        h('span', null, tunedByPB
          ? 'This server is tuned by PortBridge with BBR congestion control and enlarged socket buffers.'
          : 'BBR congestion control is already enabled on this server by the operating system.'));
    } else {
      banner.className = 'notice update';
      banner.replaceChildren(
        h('strong', null, 'Standard TCP Congestion Control. '),
        h('span', null, 'Network tuning turns on BBR, enlarges the network buffers and sizes the connection table. It can significantly improve throughput and stability over long-distance or lossy links.'));
    }

    const rows = [];
    const row = (k, v) => rows.push(h('dt', null, k), h('dd', { class: 'mono' }, v || '—'));
    row('TCP Congestion Control', info.congestion_control || '—');
    row('Default Queue Discipline', info.qdisc || '—');
    row('Max Socket Buffer (rmem_max / wmem_max)', `${info.rmem_max || '—'} / ${info.wmem_max || '—'}`);
    if (info.mtu_probing !== undefined && info.mtu_probing !== '') {
      row('Path MTU Probing', info.mtu_probing === '0' ? 'Off (0)' : `Enabled (${info.mtu_probing})`);
    }
    if (info.conntrack_max) {
      row('Max Tracked Connections (nf_conntrack_max)', info.conntrack_max);
    }
    row('Managed by PortBridge', tunedByPB ? 'Yes (/etc/sysctl.d/99-portbridge-tuning.conf)' : 'No');
    $('tune-facts').replaceChildren(...rows);

    // A server tuned by an older release has smaller buffer limits than the
    // current tuning sets; it is offered the update rather than nothing.
    const upToDate = !!info.bbr_active && tunedByPB && Number(info.rmem_max) >= 33554432 && Number(info.wmem_max) >= 33554432;
    if (tunedByPB && !upToDate) {
      banner.className = 'notice update';
      banner.replaceChildren(
        h('strong', null, 'A newer tuning is available. '),
        h('span', null, 'This server was tuned by an older release. Updating raises the buffer limits (helps the UDP-based links), turns on path MTU probing and enlarges the connection table.'));
    }
    $('tune-enable').textContent = tunedByPB ? 'Update Tuning' : 'Enable Network Tuning';
    $('tune-enable').hidden = upToDate;
    $('tune-disable').hidden = !tunedByPB;
  }

  async function openServerTune(s) {
    tuningServer = s;
    $('tune-title').textContent = `Network Tuning: ${s.name || s.address}`;
    if ($('tune-sub')) {
      $('tune-sub').textContent = 'Google BBR congestion control, larger network buffers, path MTU probing and a bigger connection table for long-distance links.';
    }
    if ($('tune-error')) $('tune-error').textContent = '';
    $('tune-banner').hidden = true;
    $('tune-facts').replaceChildren(h('dt', null, 'Status'), h('dd', null, 'Reading kernel TCP settings...'));
    $('tune-enable').hidden = true;
    $('tune-disable').hidden = true;
    openDialog($('tune-dialog'));
    $('tune-close').focus();
    try {
      const info = await api('GET', '/api/servers/' + encodeURIComponent(s.id) + '/tune');
      renderTuneDialog(info);
    } catch (e) {
      $('tune-facts').replaceChildren();
      if ($('tune-error')) $('tune-error').textContent = e.message;
    }
  }

  async function applyServerTune(enable) {
    if (!tuningServer) return;
    const btn = enable ? $('tune-enable') : $('tune-disable');
    btn.disabled = true;
    if ($('tune-error')) $('tune-error').textContent = '';
    try {
      const info = await api('POST', '/api/servers/' + encodeURIComponent(tuningServer.id) + '/tune', { enable });
      renderTuneDialog(info);
      lastServers = '';
      refresh();
    } catch (e) {
      if ($('tune-error')) $('tune-error').textContent = e.message;
    } finally {
      btn.disabled = false;
    }
  }

  $('tune-enable').addEventListener('click', () => applyServerTune(true));
  $('tune-disable').addEventListener('click', () => applyServerTune(false));
  $('tune-close').addEventListener('click', () => $('tune-dialog').close());

  // ------------------------------------------------ server firewall manager

  let firewallServer = null;
  let firewallAbuseActive = false;

  function renderFirewallDialog(info) {
    firewallAbuseActive = !!(info && info.abuse_shield_active);
    if ($('fw-abuse-badge')) {
      if (firewallAbuseActive) {
        $('fw-abuse-badge').textContent = (info && info.abuse_block_torrent !== false)
          ? 'ACTIVE · Netscan + Torrent Blocked'
          : 'ACTIVE · Netscan Blocked';
        $('fw-abuse-badge').className = 'pill-tag tag-good';
      } else {
        $('fw-abuse-badge').textContent = 'OFF';
        $('fw-abuse-badge').className = 'pill-tag';
      }
    }
    if ($('fw-abuse-torrent')) {
      $('fw-abuse-torrent').checked = info ? info.abuse_block_torrent !== false : true;
    }
    if ($('fw-abuse-toggle')) {
      $('fw-abuse-toggle').textContent = firewallAbuseActive ? 'Disable Abuse Shield' : 'Enable Abuse Shield';
      $('fw-abuse-toggle').classList.toggle('primary', !firewallAbuseActive);
    }
    syncChoiceCards($('fw-dialog'));
    if ($('fw-status')) {
      $('fw-status').textContent = (info && info.status) || 'No firewall rules reported.';
    }
    if ($('fw-msg')) {
      if (info && info.output) {
        $('fw-msg').hidden = false;
        $('fw-msg').textContent = info.output;
      } else {
        $('fw-msg').hidden = true;
        $('fw-msg').textContent = '';
      }
    }
  }

  async function openServerFirewall(s) {
    firewallServer = s;
    firewallAbuseActive = !!(s.overview && s.overview.abuse_shield_active);
    $('fw-title').textContent = `Firewall & Abuse Shield: ${s.name || s.address}`;
    if ($('fw-error')) $('fw-error').textContent = '';
    if ($('fw-msg')) { $('fw-msg').hidden = true; $('fw-msg').textContent = ''; }
    if ($('fw-status')) $('fw-status').textContent = 'Reading firewall & abuse shield rules...';
    renderFirewallDialog(s.overview ? {
      abuse_shield_active: !!s.overview.abuse_shield_active,
      abuse_block_torrent: s.overview.abuse_block_torrent !== false,
      status: 'Reading firewall & abuse shield rules...',
    } : null);
    openDialog($('fw-dialog'));
    $('fw-close').focus();
    try {
      const info = await api('GET', '/api/servers/' + encodeURIComponent(s.id) + '/firewall');
      renderFirewallDialog(info);
    } catch (e) {
      if ($('fw-status')) $('fw-status').textContent = '';
      if ($('fw-error')) $('fw-error').textContent = e.message;
    }
  }

  async function applyServerFirewall(action, blockTorrent) {
    if (!firewallServer) return;
    const btns = [$('fw-sweep'), $('fw-on-all'), $('fw-off-all'), $('fw-abuse-toggle'), $('fw-abuse-torrent')].filter(Boolean);
    for (const b of btns) b.disabled = true;
    if ($('fw-error')) $('fw-error').textContent = '';
    try {
      const payload = { action };
      if (typeof blockTorrent === 'boolean') payload.block_torrent = blockTorrent;
      const info = await api('POST', '/api/servers/' + encodeURIComponent(firewallServer.id) + '/firewall', payload);
      renderFirewallDialog(info);
      lastServers = lastTunnels = '';
      refresh();
    } catch (e) {
      if ($('fw-error')) $('fw-error').textContent = e.message;
    } finally {
      for (const b of btns) b.disabled = false;
    }
  }

  if ($('fw-abuse-toggle')) {
    $('fw-abuse-toggle').addEventListener('click', () => {
      const bt = $('fw-abuse-torrent') ? $('fw-abuse-torrent').checked : true;
      applyServerFirewall(firewallAbuseActive ? 'abuse-off' : 'abuse-on', bt);
    });
  }
  if ($('fw-abuse-torrent')) {
    $('fw-abuse-torrent').addEventListener('change', () => {
      if (firewallAbuseActive) {
        applyServerFirewall('abuse-on', $('fw-abuse-torrent').checked);
      }
    });
  }
  if ($('fw-sweep')) $('fw-sweep').addEventListener('click', () => applyServerFirewall('sweep'));
  if ($('fw-on-all')) $('fw-on-all').addEventListener('click', () => applyServerFirewall('on-all'));
  if ($('fw-off-all')) $('fw-off-all').addEventListener('click', () => applyServerFirewall('off-all'));
  if ($('fw-close')) $('fw-close').addEventListener('click', () => $('fw-dialog').close());

  async function showCode(target) {
    try {
      const res = await api('POST', '/api/tunnels/code', target);
      $('code-title').textContent = 'Tunnel Pairing Code';
      if ($('code-desc')) {
        $('code-desc').textContent = 'To pair manually on the Foreign server, open portbridge-menu, select "Join a tunnel", and paste this code. Keep it private.';
      }
      $('code-copy').textContent = 'Copy Code';
      $('code-text').value = res.code;
      $('code-msg').textContent = '';
      openDialog($('code-dialog'));
      $('code-text').select();
    } catch (e) {
      setStatus(e.message, true);
    }
  }
  async function openShareServer(s) {
    const label = s.name || s.address || 'Server';
    try {
      const res = await api('POST', '/api/servers/' + encodeURIComponent(s.id) + '/share');
      $('code-title').textContent = `Share "${label}" to Another Panel`;
      if ($('code-desc')) {
        $('code-desc').textContent = 'In your other PortBridge panel, click "+ Add Server" -> "Link from Another Panel" and paste this code. No SSH password or key is needed, and both panels stay connected simultaneously. Keep this code private.';
      }
      $('code-copy').textContent = 'Copy Link Code';
      $('code-text').value = res.code || '';
      $('code-msg').textContent = '';
      openDialog($('code-dialog'));
      $('code-text').select();
    } catch (e) {
      setStatus(e.message, true);
    }
  }
  $('code-close').addEventListener('click', () => {
    $('code-text').value = '';
    $('code-dialog').close();
  });
  $('code-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('code-text').value);
      $('code-msg').textContent = 'Copied to clipboard.';
    } catch (e) {
      $('code-text').select();
      $('code-msg').textContent = 'Press Ctrl+C (or Cmd+C) to copy the selected code.';
    }
  });

  function confirmDeleteTunnel(t, target) {
    const where = [t.edge && t.edge.server_name, t.origin && t.origin.server_name].filter(Boolean).join(' and ');
    openConfirm(`Delete tunnel "${t.name}"?`,
      `This stops and deletes "${t.name}" from ${where}. Active user connections on this tunnel will be closed. This cannot be undone.`,
      'Delete Tunnel',
      async () => {
        const res = await api('POST', '/api/tunnels/delete', target);
        lastTunnels = lastServers = '';
        await refresh();
        const bad = (res.results || []).filter((r) => !r.ok);
        if (bad.length) {
          $('confirm-dialog').close();
          showResults(`${t.name} could not be removed everywhere`, res.results);
        } else {
          setStatus(`Tunnel "${t.name}" deleted from ${where}.`);
        }
      });
  }

  // --------------------------------------------------------------- settings

  let clearSavedTG = false;
  let clearSavedWH = false;

  function renderNotifyView(nv) {
    if (!nv || !$('notify-form')) return;
    clearSavedTG = false;
    clearSavedWH = false;
    $('notify-enabled').checked = !!nv.enabled;
    $('notify-tg-chat').value = nv.telegram_chat_id || '';
    $('notify-ev-server').checked = nv.enabled || nv.has_telegram_token || nv.has_webhook_url ? !!nv.on_server_offline : true;
    $('notify-ev-failover').checked = nv.enabled || nv.has_telegram_token || nv.has_webhook_url ? !!nv.on_tunnel_failover : true;
    $('notify-ev-quota').checked = nv.enabled || nv.has_telegram_token || nv.has_webhook_url ? !!nv.on_traffic_quota : true;

    const tgSaved = $('notify-tg-saved');
    const tgClear = $('notify-tg-clear');
    const tgInput = $('notify-tg-token');
    if (nv.has_telegram_token) {
      tgSaved.hidden = false;
      tgSaved.textContent = `Saved (${nv.telegram_hint || '••••'})`;
      tgClear.hidden = false;
      tgInput.placeholder = `Saved (${nv.telegram_hint || '••••'}) — leave empty to keep, or paste a new token`;
    } else {
      tgSaved.hidden = true;
      tgClear.hidden = true;
      tgInput.placeholder = 'e.g. 123456789:ABCdefGHIjklMNOpqrSTUvwxYZ (from @BotFather)';
    }

    const whSaved = $('notify-wh-saved');
    const whClear = $('notify-wh-clear');
    const whInput = $('notify-wh-url');
    if (nv.has_webhook_url) {
      whSaved.hidden = false;
      whSaved.textContent = `Saved (${nv.webhook_hint || '••••'})`;
      whClear.hidden = false;
      whInput.placeholder = `Saved (${nv.webhook_hint || '••••'}) — leave empty to keep, or paste a new URL`;
    } else {
      whSaved.hidden = true;
      whClear.hidden = true;
      whInput.placeholder = 'https://discord.com/api/webhooks/... or https://hooks.slack.com/...';
    }

    const lastInfo = $('notify-last-info');
    if (lastInfo) {
      const parts = [];
      if (nv.last_sent_at) parts.push(`Last delivered ${ago(nv.last_sent_at)}${nv.last_route ? ' via ' + nv.last_route : ''}`);
      if (nv.last_error) parts.push(`Last delivery error: ${nv.last_error}`);
      lastInfo.hidden = parts.length === 0;
      lastInfo.textContent = parts.join(' · ');
    }
    syncChoiceCards($('notify-form'));
  }

  async function loadNotifications() {
    if (!$('notify-form')) return;
    try {
      const nv = await api('GET', '/api/notifications');
      renderNotifyView(nv);
    } catch (e) {
      if (e.status === 401) throw e;
    }
  }

  if ($('notify-tg-clear')) {
    $('notify-tg-clear').addEventListener('click', () => {
      clearSavedTG = true;
      $('notify-tg-token').value = '';
      $('notify-tg-saved').hidden = true;
      $('notify-tg-clear').hidden = true;
      $('notify-tg-token').placeholder = 'Will clear saved token when you click Save Alert Settings';
    });
  }

  if ($('notify-wh-clear')) {
    $('notify-wh-clear').addEventListener('click', () => {
      clearSavedWH = true;
      $('notify-wh-url').value = '';
      $('notify-wh-saved').hidden = true;
      $('notify-wh-clear').hidden = true;
      $('notify-wh-url').placeholder = 'Will clear saved webhook when you click Save Alert Settings';
    });
  }

  if ($('notify-form')) {
    $('notify-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = $('notify-msg');
      const err = $('notify-err');
      msg.textContent = '';
      msg.className = '';
      err.textContent = '';
      const btn = $('notify-save-btn');
      btn.disabled = true;
      try {
        const res = await api('POST', '/api/notifications', {
          enabled: $('notify-enabled').checked,
          telegram_token: $('notify-tg-token').value.trim(),
          clear_telegram_token: clearSavedTG,
          telegram_chat_id: $('notify-tg-chat').value.trim(),
          webhook_url: $('notify-wh-url').value.trim(),
          clear_webhook_url: clearSavedWH,
          on_server_offline: $('notify-ev-server').checked,
          on_tunnel_failover: $('notify-ev-failover').checked,
          on_traffic_quota: $('notify-ev-quota').checked,
        });
        $('notify-tg-token').value = '';
        $('notify-wh-url').value = '';
        if (res && res.notify) renderNotifyView(res.notify);
        msg.className = 'good';
        msg.textContent = res.notify && res.notify.enabled
          ? 'Alert settings encrypted and saved. Automatic notifications are active.'
          : 'Alert settings saved (automatic notifications are currently turned off).';
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($('notify-test-btn')) {
    $('notify-test-btn').addEventListener('click', async () => {
      const msg = $('notify-msg');
      const err = $('notify-err');
      msg.textContent = '';
      msg.className = '';
      err.textContent = '';
      const btn = $('notify-test-btn');
      const orig = btn.textContent;
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Sending Test…';
      try {
        const res = await api('POST', '/api/notifications/test', {
          telegram_token: $('notify-tg-token').value.trim(),
          telegram_chat_id: $('notify-tg-chat').value.trim(),
          webhook_url: $('notify-wh-url').value.trim(),
        });
        if (res && res.notify) {
          const lastInfo = $('notify-last-info');
          if (lastInfo && res.notify.last_sent_at) {
            lastInfo.hidden = false;
            lastInfo.textContent = `Last delivered just now via ${res.route || res.notify.last_route || 'Direct'}`;
          }
        }
        msg.className = 'good';
        msg.textContent = `Test alert delivered (${res.route || 'Direct'}). Remember to click "Save Alert Settings" if you made changes.`;
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  }

  // ----------------------------------------- tunnel traffic & monthly quota

  let activeTrafficTunnel = null;

  function syncTrafficPresets() {
    const val = Number(($('tf-quota-gb') && $('tf-quota-gb').value) || 0);
    for (const btn of document.querySelectorAll('[data-tf-preset]')) {
      const p = Number(btn.dataset.tfPreset || 0);
      btn.classList.toggle('is-active', p === val);
    }
  }

  for (const btn of document.querySelectorAll('[data-tf-preset]')) {
    btn.addEventListener('click', () => {
      const p = Number(btn.dataset.tfPreset || 0);
      $('tf-quota-gb').value = p > 0 ? String(p) : '';
      if (p > 0 && !$('tf-autopause').checked) {
        $('tf-autopause').checked = true;
      }
      syncTrafficPresets();
      syncChoiceCards($('traffic-dialog'));
    });
  }
  if ($('tf-quota-gb')) {
    $('tf-quota-gb').addEventListener('input', syncTrafficPresets);
  }

  function openTunnelTraffic(t) {
    activeTrafficTunnel = t;
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const live = (ei && ei.live) || (oi && oi.live) || null;
    const tr = t.traffic || {};

    const upBps = Number(tr.up_bps) || (live ? (Number(live.up_bps) || 0) : 0);
    const downBps = Number(tr.down_bps) || (live ? (Number(live.down_bps) || 0) : 0);
    const totalUp = Number(tr.total_up) || (live ? (Number(live.bytes_up) || 0) : 0);
    const totalDown = Number(tr.total_down) || (live ? (Number(live.bytes_down) || 0) : 0);
    const monthUp = tr.month_up !== undefined ? (Number(tr.month_up) || 0) : totalUp;
    const monthDown = tr.month_down !== undefined ? (Number(tr.month_down) || 0) : totalDown;
    const monthUsed = monthUp + monthDown;
    const totalUsed = totalUp + totalDown;
    const quotaGB = Number(tr.quota_gb) || 0;

    $('tf-title').textContent = `Traffic & Monthly Quota: ${t.name}`;
    const rateStr = fmtDualRate(upBps, downBps);
    $('tf-live-rate').textContent = rateStr || 'Idle (0 Kbps)';
    $('tf-live-sub').textContent = `↑ ${fmtSingleRate(upBps)} upload · ↓ ${fmtSingleRate(downBps)} download`;

    $('tf-month-label').textContent = tr.month_key ? `This Month (${tr.month_key} UTC)` : 'This Month (UTC)';
    $('tf-month-total').textContent = fmtTrafficBytes(monthUsed);
    $('tf-month-sub').textContent = `↑ ${fmtTrafficBytes(monthUp)} · ↓ ${fmtTrafficBytes(monthDown)}`;

    $('tf-all-total').textContent = fmtTrafficBytes(totalUsed);
    $('tf-all-sub').textContent = `↑ ${fmtTrafficBytes(totalUp)} · ↓ ${fmtTrafficBytes(totalDown)}`;

    const meterWrap = $('tf-meter-wrap');
    if (quotaGB > 0) {
      meterWrap.hidden = false;
      const quotaBytes = quotaGB * 1024 * 1024 * 1024;
      const pct = quotaBytes > 0 ? Math.min(999, Math.round((monthUsed / quotaBytes) * 100)) : 0;
      $('tf-meter-text').textContent = `${fmtTrafficBytes(monthUsed)} of ${fmtQuotaCap(quotaGB)} monthly cap${tr.paused_by_quota ? ' — Paused by quota' : ''}`;
      $('tf-meter-pct').textContent = `${pct}%`;
      const bar = $('tf-meter-bar');
      bar.value = Math.min(100, Math.max(0, pct));
      bar.className = 'tf-progress' + ((tr.paused_by_quota || pct >= 100) ? ' is-over' : (pct >= 80 ? ' is-warn' : ''));
    } else {
      meterWrap.hidden = true;
    }

    $('tf-quota-gb').value = quotaGB > 0 ? String(quotaGB) : '';
    $('tf-autopause').checked = !!tr.auto_pause;
    $('tf-error').textContent = '';
    syncTrafficPresets();
    openDialog($('traffic-dialog'));
    $('tf-quota-gb').focus();
  }

  if ($('tf-cancel')) {
    $('tf-cancel').addEventListener('click', () => $('traffic-dialog').close());
  }

  if ($('traffic-form')) {
    $('traffic-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!activeTrafficTunnel) return;
      const t = activeTrafficTunnel;
      const err = $('tf-error');
      err.textContent = '';
      const rawCap = $('tf-quota-gb').value.trim();
      const quotaGB = rawCap === '' ? 0 : Number(rawCap);
      if (Number.isNaN(quotaGB) || quotaGB < 0 || quotaGB > 1000000) {
        err.textContent = 'Enter a monthly cap between 0 (unlimited) and 1,000,000 GB.';
        $('tf-quota-gb').focus();
        return;
      }
      const btn = $('tf-save');
      btn.disabled = true;
      try {
        await api('POST', '/api/tunnels/traffic', {
          name: t.name,
          edge: t.edge ? t.edge.server_id : '',
          origin: t.origin ? t.origin.server_id : '',
          action: 'set_quota',
          quota_gb: quotaGB,
          auto_pause: $('tf-autopause').checked,
        });
        $('traffic-dialog').close();
        lastTunnels = '';
        await refresh();
        setStatus(quotaGB > 0
          ? `${t.name}: monthly traffic cap set to ${fmtQuotaCap(quotaGB)}${$('tf-autopause').checked ? ' (Auto-Pause ON)' : ''}.`
          : `${t.name}: monthly traffic cap removed (Unlimited).`);
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($('tf-reset-btn')) {
    $('tf-reset-btn').addEventListener('click', () => {
      if (!activeTrafficTunnel) return;
      const t = activeTrafficTunnel;
      $('traffic-dialog').close();
      openConfirm(
        `Reset traffic counters for "${t.name}"?`,
        `This resets both the monthly and lifetime bandwidth counters for "${t.name}" back to 0 MB (and resumes the tunnel if it was paused by quota).`,
        'Reset Counters',
        async () => {
          await api('POST', '/api/tunnels/traffic', {
            name: t.name,
            edge: t.edge ? t.edge.server_id : '',
            origin: t.origin ? t.origin.server_id : '',
            action: 'reset',
            scope: 'all',
          });
          lastTunnels = lastServers = '';
          await refresh();
          setStatus(`Traffic counters reset for "${t.name}".`);
        }
      );
    });
  }

  let panelInfoCache = null;
  let panelAccessDirty = false;
  let panelAccessLoaded = false;
  const paccPollTimers = [];

  function clearPaccPollTimers() {
    while (paccPollTimers.length) {
      clearTimeout(paccPollTimers.pop());
    }
  }

  function scheduleSSLStatusPoll() {
    clearPaccPollTimers();
    for (const ms of [4000, 9000, 16000]) {
      paccPollTimers.push(setTimeout(async () => {
        if (currentTab !== 'settings' || !csrf) return;
        try {
          const info = await api('GET', '/api/panel');
          renderPanelInfo(info, false);
          if (info.certificate && info.certificate.real) {
            clearPaccPollTimers();
          }
        } catch (_) {}
      }, ms));
    }
  }

  function cleanSlugPreview(raw) {
    const s = String(raw || '').trim().replace(/^\/+|\/+$/g, '');
    if (!s || /^(off|none)$/i.test(s)) return '';
    return '/' + s + '/';
  }

  function updatePanelURLPreview() {
    const previewEl = $('pacc-url-preview');
    if (!previewEl) return;
    const domInput = $('pacc-domain') ? $('pacc-domain').value.trim().toLowerCase().replace(/\.$/, '') : '';
    const dom = (domInput && !/^(off|none)$/i.test(domInput)) ? domInput : '';
    const slugInput = $('pacc-basepath') ? $('pacc-basepath').value : '';
    const pathPart = cleanSlugPreview(slugInput) || '/';
    const port = (panelInfoCache && panelInfoCache.port)
      ? String(panelInfoCache.port)
      : (window.location.port || '');
    const portSuffix = (port && port !== '443') ? `:${port}` : '';
    if (dom) {
      previewEl.textContent = `https://${dom}${portSuffix}${pathPart}`;
    } else {
      previewEl.textContent = `${window.location.origin}${pathPart}`;
    }
  }

  function randomClientSlug(len = 10) {
    const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
    const bytes = new Uint8Array(len);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < len; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    let out = '';
    for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
    return out;
  }

  function renderPanelInfo(info, forcePopulate) {
    panelInfoCache = info || {};
    const rows = [];
    const row = (k, v) => rows.push(h('dt', null, k), h('dd', null, v));
    row('Panel Version', info.version || '');
    row('Panel URL(s)', (info.addresses || []).length
      ? h('span', { class: 'mono' }, ...info.addresses.map((a, i) => [i ? h('br') : null, a])) : '—');
    row('Secret Login Path', info.base_path
      ? h('span', null, h('code', null, `${info.base_path}/`), ' (root ', h('code', null, '/'), ' returns 404 Not Found)')
      : 'None (served at /)');
    const c = info.certificate || {};
    if (c.real) {
      const until = c.until ? new Date(c.until).toLocaleDateString() : '';
      row('SSL Certificate', `Valid certificate for ${c.domain} (${c.issuer || 'Let\'s Encrypt'}), expires ${until}. Auto-renews.`);
    } else {
      row('SSL Certificate', c.domain
        ? `Self-signed for now. Certificate for ${c.domain}: ${sentence(c.note)}`
        : 'Self-signed IP certificate. Add a domain or subdomain in the card on the left for an automatic Let\'s Encrypt SSL certificate.');
    }
    row('Cert Fingerprint', h('span', { class: 'mono' }, info.fingerprint || ''));
    row('Agent Callback URL', info.public_url || 'Auto-detected');
    $('panel-info').replaceChildren(...rows);

    // Update the Panel Domain, Auto-SSL & Secret Login Path card
    const badge = $('pacc-ssl-badge');
    const box = $('pacc-ssl-box');
    const sslText = $('pacc-ssl-text');
    const retryBtn = $('pacc-retry-ssl');
    if (badge && box && sslText) {
      if (c.real) {
        const until = c.until ? new Date(c.until).toLocaleDateString() : '';
        badge.className = 'pill-tag tag-good';
        badge.textContent = 'SSL Active · Let\'s Encrypt';
        box.className = 'pacc-ssl-box is-ok';
        sslText.textContent = `Trusted HTTPS certificate active for ${c.domain} (${c.issuer || 'Let\'s Encrypt'})${until ? `, valid until ${until}` : ''}. Renews automatically.`;
        if (retryBtn) retryBtn.hidden = true;
      } else if (c.domain || info.domain) {
        const domName = c.domain || info.domain;
        badge.className = 'pill-tag tag-warn';
        badge.textContent = 'Issuing SSL…';
        box.className = 'pacc-ssl-box is-warn';
        sslText.textContent = `Domain ${domName} saved — ${sentence(c.note || 'requesting Let\'s Encrypt certificate now')} (IP login continues using self-signed certificate meanwhile.)`;
        if (retryBtn) retryBtn.hidden = false;
      } else {
        badge.className = 'pill-tag';
        badge.textContent = 'Self-Signed (IP Mode)';
        box.className = 'pacc-ssl-box';
        sslText.textContent = 'Using self-signed certificate (browsers show a warning on IP logins). Enter a domain or subdomain below to get a trusted Let\'s Encrypt certificate.';
        if (retryBtn) retryBtn.hidden = true;
      }
    }

    if (forcePopulate || (!panelAccessLoaded || !panelAccessDirty)) {
      if ($('pacc-domain')) $('pacc-domain').value = info.domain || '';
      if ($('pacc-email')) $('pacc-email').value = info.email || '';
      if ($('pacc-basepath')) $('pacc-basepath').value = (info.base_path || '').replace(/^\/+|\/+$/g, '');
      panelAccessLoaded = true;
      panelAccessDirty = false;
      updatePanelURLPreview();
    }
  }

  async function loadSettings() {
    const [info] = await Promise.all([api('GET', '/api/panel'), loadUpdates(), loadNotifications()]);
    renderPanelInfo(info, false);
    if (!$('acc-user').value) $('acc-user').value = currentUser;
    try {
      const flash = sessionStorage.getItem('pb-access-flash');
      if (flash && $('pacc-msg')) {
        sessionStorage.removeItem('pb-access-flash');
        $('pacc-msg').className = 'okay';
        $('pacc-msg').textContent = flash;
        if (info.domain && !(info.certificate && info.certificate.real)) {
          scheduleSSLStatusPoll();
        }
      }
    } catch (_) {}
  }

  for (const id of ['pacc-domain', 'pacc-email', 'pacc-basepath']) {
    if ($(id)) {
      $(id).addEventListener('input', () => {
        panelAccessDirty = true;
        updatePanelURLPreview();
      });
    }
  }

  if ($('pacc-rand-btn')) {
    $('pacc-rand-btn').addEventListener('click', () => {
      if (!$('pacc-basepath')) return;
      $('pacc-basepath').value = randomClientSlug(10);
      panelAccessDirty = true;
      updatePanelURLPreview();
      if ($('pacc-msg')) {
        $('pacc-msg').className = 'muted small';
        $('pacc-msg').textContent = 'Random secret path generated — click "Save Domain & Secret Path" below to activate it.';
      }
    });
  }

  if ($('pacc-clear-path-btn')) {
    $('pacc-clear-path-btn').addEventListener('click', () => {
      if (!$('pacc-basepath')) return;
      $('pacc-basepath').value = '';
      panelAccessDirty = true;
      updatePanelURLPreview();
    });
  }

  if ($('pacc-copy-url')) {
    $('pacc-copy-url').addEventListener('click', () => {
      const txt = $('pacc-url-preview') ? $('pacc-url-preview').textContent.trim() : '';
      if (txt && txt !== '—') {
        copyTextWithButton(txt, $('pacc-copy-url'), 'Copy URL');
      }
    });
  }

  if ($('pacc-retry-ssl')) {
    $('pacc-retry-ssl').addEventListener('click', async () => {
      const btn = $('pacc-retry-ssl');
      btn.disabled = true;
      if ($('pacc-err')) $('pacc-err').textContent = '';
      if ($('pacc-msg')) {
        $('pacc-msg').className = 'muted small';
        $('pacc-msg').textContent = 'Triggering immediate Let\'s Encrypt certificate check…';
      }
      try {
        const res = await api('POST', '/api/panel/access', { retry_cert: true });
        renderPanelInfo(res, false);
        if ($('pacc-msg')) {
          $('pacc-msg').className = 'okay';
          $('pacc-msg').textContent = 'Let\'s Encrypt verification triggered — checking status over the next few seconds…';
        }
        scheduleSSLStatusPoll();
      } catch (e) {
        if ($('pacc-msg')) $('pacc-msg').textContent = '';
        if ($('pacc-err')) $('pacc-err').textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($('panel-access-form')) {
    $('panel-access-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const msg = $('pacc-msg');
      const errEl = $('pacc-err');
      msg.className = '';
      msg.textContent = '';
      errEl.textContent = '';

      const domain = $('pacc-domain').value.trim();
      const email = $('pacc-email').value.trim();
      const rawPath = $('pacc-basepath').value.trim().replace(/^\/+|\/+$/g, '');
      const btn = $('pacc-save-btn');
      btn.disabled = true;
      try {
        const prevPrefix = panelBasePrefix();
        const res = await api('POST', '/api/panel/access', {
          domain: domain || 'off',
          email: email || 'off',
          base_path: rawPath || 'off',
          retry_cert: true,
        });
        const nextPrefix = res.base_path || '';
        if (nextPrefix !== prevPrefix) {
          try {
            sessionStorage.setItem('pb-open-tab', 'settings');
            sessionStorage.setItem('pb-access-flash', nextPrefix
              ? `Secret login path active at ${nextPrefix}/! Bookmark your new Panel URL above.`
              : 'Secret login path removed — panel is now served at /.');
          } catch (_) {}
          window.location.assign(`${window.location.origin}${nextPrefix}/`);
          return;
        }
        renderPanelInfo(res, true);
        msg.className = 'okay';
        msg.textContent = res.domain
          ? `Saved! Domain set to ${res.domain}${res.base_path ? ` with secret path ${res.base_path}/` : ''}.`
          : `Saved!${res.base_path ? ` Secret path active at ${res.base_path}/.` : ' Panel is in IP mode at /.'}`;
        if (res.domain && !(res.certificate && res.certificate.real)) {
          scheduleSSLStatusPoll();
        }
      } catch (e) {
        errEl.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  $('account-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const msg = $('acc-msg');
    msg.className = '';
    msg.textContent = '';
    const current = $('acc-current').value;
    const user = $('acc-user').value.trim();
    const pw = $('acc-new').value;
    const again = $('acc-again').value;
    const fail = (text, el) => {
      msg.className = 'error';
      msg.textContent = text;
      if (el) el.focus();
    };
    if (!current) return fail('Enter your current password.', $('acc-current'));
    if (!user) return fail('Username cannot be empty.', $('acc-user'));
    if (pw && pw.length < 10) return fail('New password must be at least 10 characters.', $('acc-new'));
    if (pw !== again) return fail('The two new passwords do not match.', $('acc-again'));
    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/account', { current_password: current, new_user: user, new_password: pw });
      csrf = res.csrf;
      currentUser = res.user;
      $('acc-current').value = $('acc-new').value = $('acc-again').value = '';
      msg.className = 'okay';
      msg.textContent = 'Credentials updated. Use the new login next time you sign in.';
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------------------- new tunnel

  const radio = (name) => {
    const c = document.querySelector(`input[name="${name}"]:checked`);
    return c ? c.value : '';
  };
  const setRadio = (name, value) => {
    for (const r of document.querySelectorAll(`input[name="${name}"]`)) r.checked = r.value === value;
  };
  let sharingTouched = false;

  function serverOption(s) {
    return h('option', { value: s.id }, `${s.name || s.address}${s.address ? ' (' + s.address + ')' : ''}${s.online ? '' : ' — offline'}`);
  }

  function serverById(id) {
    return serversCache.find((s) => s.id === id);
  }

  function hasIPv6(s) {
    const ov = s && s.overview;
    return !!(ov && ov.ipv6 && ov.ipv6.length);
  }

  // ------------------------------------------------------- cloudflare dns

  let cfAccounts = [];
  let cfZones = [];
  let cfRecords = [];
  let editingCFRecord = null;

  function makeCloudIcon() {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'cf-proxy-cloud');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(svgNS, 'path');
    path.setAttribute('d', 'M18.42 9.22A7 7 0 0 0 5.06 11a4.5 4.5 0 0 0 .44 8.98h12.5a4.5 4.5 0 0 0 .42-8.98z');
    svg.append(path);
    return svg;
  }

  function currentCFZone() {
    const sel = $('cf-zone-select');
    const id = sel ? sel.value : '';
    return cfZones.find((z) => z.id === id) || cfZones[0] || null;
  }

  function serverMatchingIP(ip) {
    if (!ip) return null;
    const clean = String(ip).trim().toLowerCase();
    for (const s of serversCache) {
      if (s.address && s.address.toLowerCase() === clean) return s;
      const ov = s.overview;
      if (ov) {
        if ((ov.ipv4 || []).some((v) => String(v).toLowerCase() === clean)) return s;
        if ((ov.ipv6 || []).some((v) => String(v).toLowerCase() === clean)) return s;
      }
    }
    return null;
  }

  function renderCFAccountsBar() {
    const bar = $('cf-accounts-bar');
    if (!bar) return;
    if (!cfAccounts.length) {
      bar.hidden = true;
      bar.replaceChildren();
      return;
    }
    bar.hidden = false;
    const pills = cfAccounts.map((a) => h('div', { class: 'cf-account-pill' },
      h('span', { class: 'cf-dot', 'aria-hidden': 'true' }),
      h('strong', null, a.name || 'Cloudflare'),
      h('span', { class: 'cf-hint' }, a.hint || '••••'),
      h('button', {
        type: 'button',
        class: 'cf-del-acct danger-text',
        title: 'Remove this Cloudflare API token',
        onclick: () => openConfirm(
          `Remove "${a.name || 'Cloudflare'}" API token?`,
          'This removes the encrypted Cloudflare API token from the panel. Your DNS records on Cloudflare are not touched.',
          'Remove Token',
          async () => {
            await api('DELETE', '/api/cf/accounts/' + encodeURIComponent(a.id));
            cfLoadedOnce = false;
            await loadCloudflare(true);
            setStatus('Cloudflare API token removed.');
          }
        )
      }, 'Remove')));
    bar.replaceChildren(...pills);
  }

  async function loadCloudflare(force) {
    if (!force && cfLoadedOnce) return;
    if ($('cf-error')) $('cf-error').textContent = '';
    const acctData = await api('GET', '/api/cf/accounts');
    cfAccounts = acctData.accounts || [];
    renderCFAccountsBar();

    const cz = $('count-zones');
    if (!cfAccounts.length) {
      cfZones = [];
      cfRecords = [];
      if (cz) cz.hidden = true;
      if ($('cf-empty')) $('cf-empty').hidden = false;
      if ($('cf-workspace')) $('cf-workspace').hidden = true;
      if ($('cf-refresh')) $('cf-refresh').hidden = true;
      if ($('cf-add-record')) $('cf-add-record').hidden = true;
      cfLoadedOnce = true;
      return;
    }

    if ($('cf-empty')) $('cf-empty').hidden = true;
    if ($('cf-workspace')) $('cf-workspace').hidden = false;
    if ($('cf-refresh')) $('cf-refresh').hidden = false;
    if ($('cf-add-record')) $('cf-add-record').hidden = false;

    try {
      const zdata = await api('GET', '/api/cf/zones');
      cfZones = zdata.zones || [];
    } catch (e) {
      cfZones = [];
      if ($('cf-error')) $('cf-error').textContent = e.message;
    }

    if (cz) {
      cz.textContent = String(cfZones.length);
      cz.hidden = cfZones.length === 0;
    }

    const sel = $('cf-zone-select');
    const prev = sel ? sel.value : '';
    if (sel) {
      sel.replaceChildren(...cfZones.map((z) => h('option', { value: z.id },
        `${z.name}${z.status && z.status !== 'active' ? ' (' + z.status + ')' : ''}${cfAccounts.length > 1 ? ' — ' + z.account_name : ''}`)));
      if (prev && cfZones.some((z) => z.id === prev)) sel.value = prev;
    }

    await loadCFRecordsForCurrentZone();
    cfLoadedOnce = true;
  }

  async function loadCFRecordsForCurrentZone() {
    const wrap = $('cf-records-wrap');
    if (!wrap) return;
    const z = currentCFZone();
    if (!z) {
      cfRecords = [];
      wrap.replaceChildren(h('p', { class: 'empty' }, 'No domains (zones) found under your Cloudflare API token. Ensure your token has Zone:Read permission.'));
      return;
    }
    if ($('cf-error')) $('cf-error').textContent = '';
    wrap.replaceChildren(h('p', { class: 'muted' }, `Loading DNS records for ${z.name}...`));
    try {
      const data = await api('GET', `/api/cf/zones/${encodeURIComponent(z.id)}/records?account_id=${encodeURIComponent(z.account_id)}`);
      cfRecords = data.records || [];
      renderCFRecords();
    } catch (e) {
      wrap.replaceChildren();
      if ($('cf-error')) $('cf-error').textContent = e.message;
    }
  }

  function formatTTL(ttl, proxied) {
    if (proxied || !ttl || ttl === 1) return 'Auto';
    if (ttl < 60) return `${ttl}s`;
    if (ttl < 3600) return `${Math.round(ttl / 60)} min`;
    if (ttl < 86400) return `${Math.round(ttl / 3600)} hr`;
    return `${Math.round(ttl / 86400)} d`;
  }

  function renderCFRecords() {
    const wrap = $('cf-records-wrap');
    if (!wrap) return;
    const z = currentCFZone();
    if (!z) return;
    const typeFilter = ($('cf-type-filter') && $('cf-type-filter').value) || '';
    const q = (($('cf-search') && $('cf-search').value) || '').trim().toLowerCase();

    const list = cfRecords.filter((r) => {
      if (typeFilter && r.type !== typeFilter) return false;
      if (q) {
        const hay = `${r.name || ''} ${r.content || ''} ${r.comment || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!list.length) {
      wrap.replaceChildren(h('p', { class: 'empty' },
        cfRecords.length
          ? 'No DNS records match your current filter.'
          : `No DNS records found in ${z.name}. Click "+ Add Record" to create a subdomain.`));
      return;
    }

    const rows = list.map((r) => {
      const canProxy = r.proxiable || ['A', 'AAAA', 'CNAME'].includes(r.type);
      const matchedSrv = serverMatchingIP(r.content);
      const proxyCell = canProxy
        ? h('button', {
            type: 'button',
            class: 'cf-proxy-btn ' + (r.proxied ? 'is-proxied' : 'is-dns-only'),
            title: r.proxied
              ? 'Proxied through Cloudflare CDN (Orange Cloud) — click to switch to DNS Only'
              : 'DNS Only (Grey Cloud) — click to enable Cloudflare Proxy',
            onclick: async (ev) => {
              const btn = ev.currentTarget;
              btn.disabled = true;
              try {
                const updated = await api('PATCH', `/api/cf/zones/${encodeURIComponent(z.id)}/records/${encodeURIComponent(r.id)}`, {
                  account_id: z.account_id,
                  proxied: !r.proxied,
                });
                r.proxied = updated.proxied;
                r.ttl = updated.ttl || r.ttl;
                renderCFRecords();
                setStatus(`${r.name}: Cloudflare Proxy ${r.proxied ? 'enabled (Proxied)' : 'disabled (DNS Only)'}.`);
              } catch (e) {
                setStatus(e.message, true);
                btn.disabled = false;
              }
            }
          }, makeCloudIcon(), r.proxied ? 'Proxied' : 'DNS Only')
        : h('span', { class: 'muted small' }, 'DNS Only');

      const useInTunnelBtn = ['A', 'AAAA', 'CNAME'].includes(r.type)
        ? h('button', {
            type: 'button',
            title: 'Create a CDN tunnel with this subdomain',
            onclick: async () => {
              const foreignID = matchedSrv && matchedSrv.group === 'foreign' ? matchedSrv.id : '';
              await openNewTunnel('', foreignID);
              setRadio('tn-link', 'cdn');
              $('tn-domain').value = r.name;
              if ($('tn-probe-cdn')) $('tn-probe-cdn').value = r.name;
              showTunnelOptions();
              $('tn-name').focus();
            }
          }, '+ Tunnel')
        : null;

      return h('div', { class: 'cf-record-row' },
        h('span', { class: 'cf-type-badge cf-type-' + r.type }, r.type),
        h('div', { class: 'cf-rec-main' },
          h('span', { class: 'cf-rec-fqdn' }, r.name),
          r.comment ? h('span', { class: 'cf-rec-note' }, r.comment) : null),
        h('div', { class: 'cf-rec-target' },
          h('span', { class: 'cf-rec-ip' }, r.content),
          matchedSrv
            ? h('span', { class: 'cf-srv-match' }, `${matchedSrv.name || matchedSrv.address} (${matchedSrv.group === 'foreign' ? 'Foreign' : 'Relay'})`)
            : null),
        h('div', null, proxyCell),
        h('div', { class: 'cf-rec-ttl-cell' }, formatTTL(r.ttl, r.proxied)),
        h('div', { class: 'cf-rec-actions' },
          useInTunnelBtn,
          h('button', { type: 'button', onclick: () => openCFRecordModal(r) }, 'Edit'),
          h('button', {
            type: 'button',
            class: 'danger-text',
            onclick: () => openConfirm(
              `Delete DNS record "${r.name}"?`,
              `This permanently deletes the ${r.type} record "${r.name}" → "${r.content}" from ${z.name} in Cloudflare.`,
              'Delete Record',
              async () => {
                await api('DELETE', `/api/cf/zones/${encodeURIComponent(z.id)}/records/${encodeURIComponent(r.id)}?account_id=${encodeURIComponent(z.account_id)}`);
                await loadCFRecordsForCurrentZone();
                setStatus(`Deleted DNS record ${r.name}.`);
              }
            )
          }, 'Delete')));
    });

    wrap.replaceChildren(...rows);
  }

  async function saveCFToken(name, token, errEl, btnEl, closeDlg) {
    if (!token) {
      if (errEl) errEl.textContent = 'Paste your Cloudflare API token.';
      return false;
    }
    if (errEl) errEl.textContent = '';
    if (btnEl) btnEl.disabled = true;
    try {
      await api('POST', '/api/cf/accounts', { name, token });
      if (closeDlg) closeDlg.close();
      cfLoadedOnce = false;
      await loadCloudflare(true);
      setStatus('Cloudflare API token verified and encrypted.');
      return true;
    } catch (e) {
      if (errEl) errEl.textContent = e.message;
      return false;
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  if ($('cf-inline-token-form')) {
    $('cf-inline-token-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const saved = await saveCFToken(
        $('cf-inline-name').value.trim(),
        $('cf-inline-token').value.trim(),
        $('cf-inline-error'),
        $('cf-inline-submit'),
        null
      );
      // Kept on a failure, so a typo in the name does not mean pasting it again.
      if (saved) $('cf-inline-token').value = '';
    });
  }

  if ($('cf-open-tokens')) {
    $('cf-open-tokens').addEventListener('click', () => {
      $('cf-token-name').value = '';
      $('cf-token-val').value = '';
      $('cf-token-error').textContent = '';
      openDialog($('cf-token-dialog'));
      $('cf-token-val').focus();
    });
  }
  if ($('cf-token-cancel')) $('cf-token-cancel').addEventListener('click', () => $('cf-token-dialog').close());
  if ($('cf-token-form')) {
    $('cf-token-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      await saveCFToken(
        $('cf-token-name').value.trim(),
        $('cf-token-val').value.trim(),
        $('cf-token-error'),
        $('cf-token-submit'),
        $('cf-token-dialog')
      );
    });
  }

  if ($('cf-refresh')) {
    $('cf-refresh').addEventListener('click', () => {
      cfLoadedOnce = false;
      loadCloudflare(true);
    });
  }
  if ($('cf-zone-select')) {
    $('cf-zone-select').addEventListener('change', () => loadCFRecordsForCurrentZone());
  }
  if ($('cf-type-filter')) {
    $('cf-type-filter').addEventListener('change', renderCFRecords);
  }
  if ($('cf-search')) {
    $('cf-search').addEventListener('input', renderCFRecords);
  }

  function syncCFRecordFormType() {
    const t = $('cf-rec-type').value;
    const canProxy = ['A', 'AAAA', 'CNAME'].includes(t);
    $('cf-rec-proxy-row').hidden = !canProxy;
    const lbl = $('cf-rec-content-label');
    const inp = $('cf-rec-content');
    if (t === 'A') {
      lbl.textContent = 'IPv4 Address';
      inp.placeholder = 'e.g. 203.0.113.5';
    } else if (t === 'AAAA') {
      lbl.textContent = 'IPv6 Address';
      inp.placeholder = 'e.g. 2001:db8::1';
    } else if (t === 'CNAME') {
      lbl.textContent = 'Target Domain';
      inp.placeholder = 'e.g. target.example.com';
    } else {
      lbl.textContent = 'Record Content';
      inp.placeholder = 'Enter record value';
    }
    syncChoiceCards($('cf-record-dialog'));
  }

  function populateCFServerPick() {
    const pick = $('cf-rec-server-pick');
    if (!pick) return;
    const opts = [h('option', { value: '' }, 'Fill IP from Foreign / Relay server…')];
    const sorted = [...serversCache].sort((a, b) => (a.group === 'foreign' ? -1 : 1) - (b.group === 'foreign' ? -1 : 1));
    for (const s of sorted) {
      const role = s.group === 'foreign' ? 'Foreign' : 'Relay';
      const v4 = (s.overview && s.overview.ipv4 && s.overview.ipv4[0]) || s.address || '';
      if (v4) {
        opts.push(h('option', { value: `A:${v4}` }, `${s.name || v4} (${role} IPv4: ${v4})`));
      }
      const v6 = s.overview && s.overview.ipv6 && s.overview.ipv6[0];
      if (v6) {
        opts.push(h('option', { value: `AAAA:${v6}` }, `${s.name || v6} (${role} IPv6: ${v6})`));
      }
    }
    pick.replaceChildren(...opts);
    pick.value = '';
  }

  if ($('cf-rec-type')) {
    $('cf-rec-type').addEventListener('change', syncCFRecordFormType);
  }
  if ($('cf-rec-server-pick')) {
    $('cf-rec-server-pick').addEventListener('change', (ev) => {
      const val = ev.target.value;
      if (!val) return;
      const idx = val.indexOf(':');
      const rtype = val.slice(0, idx);
      const ip = val.slice(idx + 1);
      $('cf-rec-type').value = rtype;
      $('cf-rec-content').value = ip;
      syncCFRecordFormType();
      ev.target.value = '';
    });
  }

  function openCFRecordModal(rec) {
    const z = currentCFZone();
    if (!z) return;
    editingCFRecord = rec || null;
    $('cf-rec-title').textContent = rec ? `Edit DNS Record (${z.name})` : `Add DNS Record (${z.name})`;
    $('cf-rec-zone-hint').textContent = `(use @ for ${z.name}, or a subdomain like edge1)`;
    populateCFServerPick();

    $('cf-rec-type').value = (rec && rec.type) || 'A';
    $('cf-rec-ttl').value = String((rec && rec.ttl) || 1);
    $('cf-rec-name').value = (rec && rec.name) || '';
    $('cf-rec-content').value = (rec && rec.content) || '';
    $('cf-rec-proxied').checked = rec ? !!rec.proxied : true;
    $('cf-rec-comment').value = (rec && rec.comment) || '';
    $('cf-rec-error').textContent = '';

    syncCFRecordFormType();
    openDialog($('cf-record-dialog'));
    $('cf-rec-name').focus();
  }

  if ($('cf-add-record')) {
    $('cf-add-record').addEventListener('click', () => openCFRecordModal(null));
  }
  if ($('cf-rec-cancel')) {
    $('cf-rec-cancel').addEventListener('click', () => $('cf-record-dialog').close());
  }
  if ($('cf-record-form')) {
    $('cf-record-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const z = currentCFZone();
      if (!z) return;
      const btn = $('cf-rec-submit');
      const err = $('cf-rec-error');
      err.textContent = '';
      btn.disabled = true;
      const body = {
        account_id: z.account_id,
        type: $('cf-rec-type').value,
        name: $('cf-rec-name').value.trim(),
        content: $('cf-rec-content').value.trim(),
        ttl: Number($('cf-rec-ttl').value || 1),
        proxied: $('cf-rec-proxied').checked,
        comment: $('cf-rec-comment').value.trim(),
      };
      try {
        if (editingCFRecord) {
          await api('PUT', `/api/cf/zones/${encodeURIComponent(z.id)}/records/${encodeURIComponent(editingCFRecord.id)}`, body);
          setStatus(`Updated DNS record ${body.name}.`);
        } else {
          await api('POST', `/api/cf/zones/${encodeURIComponent(z.id)}/records`, body);
          setStatus(`Created DNS record ${body.name}.`);
        }
        $('cf-record-dialog').close();
        await loadCFRecordsForCurrentZone();
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Cloudflare helper inside + New Tunnel modal
  async function ensureTunnelCFHelper() {
    const box = $('tn-cf-helper');
    if (!box) return;
    if (!cfZones.length) {
      try {
        const acctData = await api('GET', '/api/cf/accounts');
        cfAccounts = acctData.accounts || [];
        if (cfAccounts.length) {
          const zdata = await api('GET', '/api/cf/zones');
          cfZones = zdata.zones || [];
        }
      } catch (e) {
        // Ignore if Cloudflare is not configured.
      }
    }
    if (!cfZones.length) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const zSel = $('tn-cf-zone');
    const prev = zSel.value;
    zSel.replaceChildren(...cfZones.map((z) => h('option', { value: z.id }, z.name)));
    if (prev && cfZones.some((z) => z.id === prev)) zSel.value = prev;
    await loadTunnelCFRecords();
  }

  async function loadTunnelCFRecords() {
    const zSel = $('tn-cf-zone');
    const pick = $('tn-cf-pick');
    if (!zSel || !pick) return;
    const z = cfZones.find((x) => x.id === zSel.value) || cfZones[0];
    if (!z) return;
    try {
      const data = await api('GET', `/api/cf/zones/${encodeURIComponent(z.id)}/records?account_id=${encodeURIComponent(z.account_id)}`);
      const recs = (data.records || []).filter((r) => ['A', 'AAAA', 'CNAME'].includes(r.type));
      pick.replaceChildren(
        h('option', { value: '' }, `— Pick from ${z.name} (${recs.length}) —`),
        ...recs.map((r) => h('option', { value: r.name }, `${r.name} → ${r.content} (${r.proxied ? 'Proxied' : 'DNS Only'})`))
      );
    } catch (e) {
      pick.replaceChildren(h('option', { value: '' }, '— Could not load records —'));
    }
  }

  if ($('tn-cf-zone')) {
    $('tn-cf-zone').addEventListener('change', loadTunnelCFRecords);
  }
  if ($('tn-cf-pick')) {
    $('tn-cf-pick').addEventListener('change', (ev) => {
      if (ev.target.value) {
        $('tn-domain').value = ev.target.value;
        if ($('tn-probe-cdn')) $('tn-probe-cdn').value = ev.target.value;
      }
    });
  }
  if ($('tn-cf-create-btn')) {
    $('tn-cf-create-btn').addEventListener('click', async () => {
      const msg = $('tn-cf-msg');
      const sub = $('tn-cf-sub').value.trim();
      const z = cfZones.find((x) => x.id === $('tn-cf-zone').value) || cfZones[0];
      if (!z) return;
      if (!sub) {
        msg.className = 'small error';
        msg.textContent = 'Enter a subdomain name (e.g. edge1).';
        $('tn-cf-sub').focus();
        return;
      }
      const fSrv = serverById($('tn-foreign').value);
      const ip = (fSrv && fSrv.overview && fSrv.overview.ipv4 && fSrv.overview.ipv4[0]) || (fSrv && fSrv.address) || '';
      if (!ip) {
        msg.className = 'small error';
        msg.textContent = 'Select a Foreign server with a valid IPv4 address first.';
        return;
      }
      const btn = $('tn-cf-create-btn');
      btn.disabled = true;
      msg.className = 'small muted';
      msg.textContent = 'Creating Cloudflare A record with Proxy enabled...';
      try {
        const created = await api('POST', `/api/cf/zones/${encodeURIComponent(z.id)}/records`, {
          account_id: z.account_id,
          type: 'A',
          name: sub,
          content: ip,
          ttl: 1,
          proxied: true,
          comment: 'PortBridge CDN tunnel',
        });
        $('tn-domain').value = created.name;
        if ($('tn-probe-cdn')) $('tn-probe-cdn').value = created.name;
        $('tn-cf-sub').value = '';
        msg.className = 'small okay';
        msg.textContent = `Created ${created.name} → ${ip} (Proxied ON) and filled above.`;
        cfLoadedOnce = false;
        await loadTunnelCFRecords();
      } catch (e) {
        msg.className = 'small error';
        msg.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  function currentCreateLinkKey() {
    if ($('tn-gre') && $('tn-gre').checked) return 'gre';
    return radio('tn-link') || 'website';
  }

  function applyCreateLoadPreset(preset) {
    const rec = recommendCapacityFor(currentCreateLinkKey(), preset);
    setRadio('tn-shared', rec.shared ? 'shared' : 'one');
    if ($('tn-pool')) $('tn-pool').value = String(rec.pool);
    if ($('tn-links-n')) $('tn-links-n').value = String(rec.muxLinks);
    if ($('tn-max-conn')) $('tn-max-conn').value = String(rec.maxConn);
  }

  function showTunnelOptions() {
    const mode = radio('tn-mode');
    const gre = $('tn-gre').checked;
    const isWBModal = !!(tunnelModalMode && tunnelModalMode.websiteBridge);
    $('tn-links').hidden = gre;
    if ($('tn-sni-route-wrap')) {
      $('tn-sni-route-wrap').hidden = isWBModal || (radio('tn-fwd-proto') || 'tcp') !== 'tcp';
    }
    const backup = $('tn-backup-choice');
    backup.hidden = mode !== 'direct';
    if ($('tn-asym-choice')) $('tn-asym-choice').hidden = mode !== 'direct';
    if ($('tn-asym-cdn-choice')) $('tn-asym-cdn-choice').hidden = mode !== 'direct';
    if (mode !== 'direct' && ['website-cdn-backup', 'asymmetric', 'asymmetric-cdn'].includes(radio('tn-link'))) {
      setRadio('tn-link', 'website');
    }
    const link = gre ? 'plain' : radio('tn-link');
    $('tn-opt-webheader').hidden = gre || link !== 'plain';
    $('tn-webhost').disabled = !$('tn-webheader').checked;
    $('tn-opt-claim').hidden = !['website', 'split', 'sit', 'website-cdn-backup', 'xhttp', 'h3', 'asymmetric', 'grpc'].includes(link);
    const needDomain = ['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(link);
    $('tn-opt-domain').hidden = !needDomain;
    if (needDomain) ensureTunnelCFHelper();
    $('tn-opt-clean').hidden = !['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(link);
    $('tn-opt-stealth').hidden = !['website', 'split', 'sit', 'sni-spoof', 'xhttp', 'grpc'].includes(link);
    if ($('tn-opt-snispoof')) {
      $('tn-opt-snispoof').hidden = gre || ['kcp', 'kcp-hop', 'webrtc', 'twin', 'h3', 'h3-cdn', 'asymmetric', 'asymmetric-cdn', 'icmp', 'faketcp', 'sit'].includes(link);
      if (link === 'ip-spoof' || link === 'sni-spoof') {
        $('tn-snispoof').checked = true;
        $('tn-snispoof').disabled = true;
        $('tn-snispoof-fields').hidden = false;
      } else {
        $('tn-snispoof').disabled = false;
        $('tn-snispoof-fields').hidden = !$('tn-snispoof').checked;
      }
    }
    if ($('tn-opt-ipspoof')) {
      $('tn-opt-ipspoof').hidden = gre || link !== 'ip-spoof';
    }
    if (['grpc', 'h3'].includes(link) && $('tn-claim').value === 'www.bing.com') $('tn-claim').value = 'www.google.com';
    if (!['grpc', 'h3'].includes(link) && $('tn-claim').value === 'www.google.com') $('tn-claim').value = 'www.bing.com';
    const v6ok = !gre && ['plain', 'website', 'split', 'sni-spoof', 'xhttp', 'h3', 'grpc', 'kcp', 'kcp-hop', 'webrtc', 'twin'].includes(link) &&
      hasIPv6(serverById($('tn-relay').value)) && hasIPv6(serverById($('tn-foreign').value));
    $('tn-ipv6-row').hidden = !v6ok;
    if (!v6ok) $('tn-ipv6').checked = false;

    const loadPreset = radio('tn-load') || 'light';
    if (!isWBModal && !sharingTouched && loadPreset !== 'custom') {
      applyCreateLoadPreset(loadPreset);
    }
    if (isWBModal || ['asymmetric', 'asymmetric-cdn', 'webrtc', 'twin'].includes(link)) {
      setRadio('tn-shared', 'shared');
    }
    if (isWBModal && $('tn-links-n')) {
      const isRawWB = !gre && ['icmp', 'faketcp', 'ip-spoof'].includes(link);
      const curWBLinks = Number($('tn-links-n').value || 8);
      if (isRawWB && curWBLinks > 2) $('tn-links-n').value = '2';
      else if (!isRawWB && curWBLinks <= 2) $('tn-links-n').value = '8';
    }
    const isShared = radio('tn-shared') === 'shared';
    if ($('tn-pool-wrap')) $('tn-pool-wrap').hidden = isShared;
    $('tn-opt-links').hidden = !isShared;
    if ($('tn-capacity-hint')) {
      const poolSize = Number(($('tn-pool') && $('tn-pool').value) || 30);
      const muxLinks = Number(($('tn-links-n') && $('tn-links-n').value) || 4);
      const maxConn = Number(($('tn-max-conn') && $('tn-max-conn').value) || 2000);
      $('tn-capacity-hint').textContent = describeCapacityAdvice(currentCreateLinkKey(), isShared, poolSize, muxLinks, maxConn);
    }
    if ($('tn-selected-mode-pill')) {
      if (gre) {
        $('tn-selected-mode-pill').textContent = 'Selected: Private GRE Layer-3 Tunnel';
      } else {
        const checked = document.querySelector('#tunnel-form input[name="tn-link"]:checked');
        const cardTitle = checked && checked.closest('.choice-card') && checked.closest('.choice-card').querySelector('.choice-top strong');
        $('tn-selected-mode-pill').textContent = 'Selected: ' + (cardTitle ? cardTitle.textContent.trim() : link);
      }
    }
    syncChoiceCards($('tunnel-dialog'));
  }

  for (const el of document.querySelectorAll('#tunnel-form input[name="tn-mode"], #tunnel-form input[name="tn-link"], #tunnel-form input[name="tn-fwd-proto"], #tn-gre, #tn-webheader, #tn-snispoof, #tn-relay, #tn-foreign')) {
    el.addEventListener('change', showTunnelOptions);
  }
  for (const el of document.querySelectorAll('input[name="tn-load"]')) {
    el.addEventListener('change', () => {
      const preset = radio('tn-load');
      if (preset && preset !== 'custom') {
        sharingTouched = false;
        applyCreateLoadPreset(preset);
      } else {
        sharingTouched = true;
      }
      showTunnelOptions();
    });
  }
  for (const el of document.querySelectorAll('input[name="tn-shared"]')) {
    el.addEventListener('change', () => {
      sharingTouched = true;
      setRadio('tn-load', 'custom');
      showTunnelOptions();
    });
  }
  for (const id of ['tn-pool', 'tn-links-n', 'tn-max-conn']) {
    if ($(id)) {
      $(id).addEventListener('input', () => {
        sharingTouched = true;
        setRadio('tn-load', 'custom');
        showTunnelOptions();
      });
    }
  }

  if ($('tn-spoofsni-preset')) {
    $('tn-spoofsni-preset').addEventListener('change', (ev) => {
      if (ev.target.value && $('tn-spoofsni')) {
        $('tn-spoofsni').value = ev.target.value;
        ev.target.value = '';
      }
    });
  }
  if ($('tn-spoofip-preset')) {
    $('tn-spoofip-preset').addEventListener('change', (ev) => {
      if (ev.target.value && $('tn-spoofip')) {
        $('tn-spoofip').value = ev.target.value;
        ev.target.value = '';
      }
    });
  }

  if ($('tn-test-snispoof-btn')) {
    $('tn-test-snispoof-btn').addEventListener('click', async () => {
      const btn = $('tn-test-snispoof-btn');
      const out = $('tn-sni-scan-results');
      const relay = $('tn-relay').value;
      const foreign = $('tn-foreign').value;
      const spoofSNI = ($('tn-spoofsni') && $('tn-spoofsni').value.trim()) || 'challenges.cloudflare.com';
      if (!relay || !foreign) {
        out.replaceChildren(h('li', { class: 'bad' }, 'Select both a Relay (Iran) server and a Foreign server first.'));
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Testing Decoy SNI Tunnel…';
      out.replaceChildren(h('li', null, `Testing Decoy Whitelisted SNI ("${spoofSNI}") tunnel between Relay and Foreign in both Direct and Reverse directions…`));
      try {
        const rep = await api('POST', '/api/probe/sni-test', { relay, foreign, spoof_sni: spoofSNI });
        const rName = rep.relay_name || 'Relay';
        const fName = rep.foreign_name || 'Foreign';
        const items = [];
        const renderDir = (title, modeKey, res) => {
          if (!res) return;
          const ok = res.status === 'ok' || res.status === 'degraded';
          const v6Tag = res.ipv6 ? ' (over IPv6)' : '';
          const useBtn = ok
            ? h('button', {
                type: 'button',
                class: 'use-port-btn',
                onclick: () => {
                  setRadio('tn-mode', modeKey);
                  if (res.ipv6 && $('tn-ipv6')) $('tn-ipv6').checked = true;
                  showTunnelOptions();
                }
              }, `Use ${modeKey === 'reverse' ? 'Reverse' : 'Direct'} Mode`)
            : null;
          items.push(h('li', { class: ok ? 'good' : 'bad' },
            h('strong', null, `${title}${v6Tag}: `),
            ok
              ? `✓ Working! Connected & verified — ${(res.avg_mbps || 0).toFixed(1)} Mbps avg, ${Math.round(res.rtt_ms || 0)} ms ping using decoy SNI "${spoofSNI}".`
              : `Blocked / Unreachable (${res.error || 'connection failed'}).`,
            useBtn));
        };
        renderDir(`Direct (${rName} → ${fName})`, 'direct', rep.direct);
        renderDir(`Reverse (${fName} → ${rName})`, 'reverse', rep.reverse);
        if (rep.summary) {
          const anyOK = (rep.direct && (rep.direct.status === 'ok' || rep.direct.status === 'degraded')) ||
                        (rep.reverse && (rep.reverse.status === 'ok' || rep.reverse.status === 'degraded'));
          items.push(h('li', { class: anyOK ? 'good' : 'warn' },
            h('strong', null, anyOK ? '✓ Result: ' : 'Note: '),
            rep.summary));
        }
        out.replaceChildren(...items);
      } catch (e) {
        out.replaceChildren(h('li', { class: 'bad' }, e.message));
      } finally {
        btn.disabled = false;
        btn.textContent = 'Test Decoy SNI Tunnel (Relay ↔ Foreign)';
      }
    });
  }

  if ($('tn-scan-sni-btn')) {
    $('tn-scan-sni-btn').addEventListener('click', async () => {
      const btn = $('tn-scan-sni-btn');
      const out = $('tn-sni-scan-results');
      const relay = $('tn-relay').value;
      if (!relay) {
        out.replaceChildren(h('li', { class: 'bad' }, 'Select a Relay (Iran) server first.'));
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Scanning Whitelisted SNIs…';
      out.replaceChildren(h('li', null, 'Probing whitelisted SNIs (challenges.cloudflare.com, www.recaptcha.net, security.vercel.com, etc.) from Relay server…'));
      try {
        const rep = await api('POST', '/api/probe/sni-scan', { relay });
        const list = Array.isArray(rep) ? rep : (rep.results || []);
        const best = (!Array.isArray(rep) && rep.best_sni) || (list.find((x) => x.reachable) || {}).sni || '';
        if (best && $('tn-spoofsni')) {
          $('tn-spoofsni').value = best;
        }
        const items = list.map((item) => {
          const ok = !!item.reachable;
          const useBtn = ok
            ? h('button', {
                type: 'button',
                class: 'use-port-btn',
                onclick: () => {
                  $('tn-spoofsni').value = item.sni;
                  $('tn-spoofsni').focus();
                }
              }, `Use ${item.sni}`)
            : null;
          return h('li', { class: ok ? 'good' : 'bad' },
            h('strong', { class: 'mono' }, item.sni),
            ok
              ? ` — ✓ Reachable · ${Math.round(item.rtt_ms || 0)} ms`
              : ` — Blocked (${item.error || 'timeout'})`,
            useBtn);
        });
        out.replaceChildren(...(items.length ? items : [h('li', { class: 'warn' }, 'No SNI scan results returned.')]));
      } catch (e) {
        out.replaceChildren(h('li', { class: 'bad' }, e.message));
      } finally {
        btn.disabled = false;
        btn.textContent = 'Scan Best Whitelisted SNIs';
      }
    });
  }

  if ($('tn-test-spoof-btn')) {
    $('tn-test-spoof-btn').addEventListener('click', async () => {
      const btn = $('tn-test-spoof-btn');
      const out = $('tn-spoof-test-results');
      const relay = $('tn-relay').value;
      const foreign = $('tn-foreign').value;
      const spoofIP = ($('tn-spoofip') && $('tn-spoofip').value.trim()) || '104.18.4.130';
      if (!relay || !foreign) {
        out.replaceChildren(h('li', { class: 'bad' }, 'Select both a Relay server and a Foreign server first.'));
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Testing Raw IP Spoofing…';
      out.replaceChildren(h('li', null, `Testing whether either server can send raw UDP packets with forged Source IP ${spoofIP}…`));
      try {
        const rep = await api('POST', '/api/probe/spoof-test', { relay, foreign, spoof_ip: spoofIP });
        const rName = rep.relay_name || 'Relay (Iran)';
        const fName = rep.foreign_name || 'Foreign';
        const f2rSpoof = !!(rep.foreign_to_relay_spoof_ok || rep.foreign_can_spoof);
        const f2rNorm = !!(rep.foreign_to_relay_normal_ok || (rep.foreign_to_relay && rep.foreign_to_relay.normal_received > 0));
        const r2fSpoof = !!(rep.relay_to_foreign_spoof_ok || rep.relay_can_spoof);
        const r2fNorm = !!(rep.relay_to_foreign_normal_ok || (rep.relay_to_foreign && rep.relay_to_foreign.normal_received > 0));
        const items = [];

        items.push(h('li', { class: r2fSpoof ? 'good' : (r2fNorm ? 'warn' : 'bad') },
          h('strong', null, `${rName} → ${fName} (Relay → Foreign): `),
          r2fSpoof
            ? `✓ Supported! Spoofed UDP packets pretending to be ${spoofIP} sent from ${rName} arrived at ${fName}.`
            : (r2fNorm
                ? `Filtered by datacenter — ${rName}'s provider drops forged source IPs, but normal UDP works (automatic fallback active).`
                : `UDP test packets from ${rName} did not reach ${fName} over IPv4.`)));

        items.push(h('li', { class: f2rSpoof ? 'good' : (f2rNorm ? 'warn' : 'bad') },
          h('strong', null, `${fName} → ${rName} (Foreign → Relay): `),
          f2rSpoof
            ? `✓ Supported! Spoofed UDP packets pretending to be ${spoofIP} sent from ${fName} arrived at ${rName}.`
            : (f2rNorm
                ? `Filtered by datacenter — ${fName}'s provider drops forged source IPs, but normal UDP works (automatic fallback active).`
                : `Filtered in transit — UDP packets from ${fName} did not reach ${rName} over IPv4 (return traffic uses automatic fallback).`)));

        if (rep.summary) {
          items.push(h('li', { class: (f2rSpoof || r2fSpoof) ? 'good' : 'warn' },
            h('strong', null, (f2rSpoof || r2fSpoof) ? '✓ Ready to Use: ' : 'Recommendation: '),
            rep.summary));
        }
        out.replaceChildren(...items);
      } catch (e) {
        out.replaceChildren(h('li', { class: 'bad' }, e.message));
      } finally {
        btn.disabled = false;
        btn.textContent = 'Test VPS IP-Spoof Capability on Both Servers';
      }
    });
  }

  // ------------------------------------------------------------ deep scan

  const exploreStates = {
    data: ['ok', '✓ works'],
    open: ['warn', 'opens'],
    stalled: ['bad', '✗ cut after connect'],
    blocked: ['bad', '✗ blocked'],
    closed: ['none', 'no listener'],
    untested: ['none', '—'],
  };

  function shortText(s, n) {
    s = String(s || '');
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  function renderExplore(rep) {
    const box = $('tn-explore-results');
    if (!box) return;
    box.hidden = false;
    const kids = [];

    kids.push(h('ul', { class: 'ports-result', 'aria-live': 'polite' },
      ...(rep.notes || []).map((n) => h('li', { class: n.level === 'note' ? '' : n.level }, n.text))));

    if (rep.best_port || rep.best_name || rep.ipv6_works) {
      const recParts = [];
      if (rep.best_port) recParts.push(`port ${rep.best_port}`);
      if (rep.best_name) recParts.push(`SNI ${rep.best_name}`);
      if (rep.ipv6_works && !rep.tcp_works) recParts.push('IPv6');
      if (recParts.length) {
        kids.push(h('div', { class: 'actions left' },
          h('button', {
            type: 'button',
            class: 'primary',
            onclick: () => {
              const applied = [];
              if (rep.best_port && $('tn-linkport')) {
                $('tn-linkport').value = String(rep.best_port);
                if ($('tn-probe-linkport')) $('tn-probe-linkport').value = String(rep.best_port);
                applied.push(`bridge port ${rep.best_port}`);
              }
              if (rep.best_name) {
                if ($('tn-claim')) $('tn-claim').value = rep.best_name;
                if ($('tn-spoofsni')) $('tn-spoofsni').value = rep.best_name;
                applied.push(`SNI "${rep.best_name}"`);
              }
              if (rep.ipv6_works && !rep.tcp_works && $('tn-ipv6')) {
                $('tn-ipv6').checked = true;
                applied.push('IPv6');
              }
              showTunnelOptions();
              setStatus(`Applied recommended ${applied.join(' & ')} from Deep Scan.`);
            }
          }, `Use Recommended (${recParts.join(', ')})`)));
      }
    }

    const ports = (rep.ports || []).map((p) => {
      const t = exploreStates[p.tcp] || exploreStates.untested;
      const u = exploreStates[p.udp] || exploreStates.untested;
      const useBtn = p.tcp === 'data'
        ? h('button', {
            type: 'button',
            class: 'use-port-btn',
            onclick: () => {
              if ($('tn-linkport')) $('tn-linkport').value = String(p.port);
              if ($('tn-probe-linkport')) $('tn-probe-linkport').value = String(p.port);
              setStatus(`Tunnel bridge port set to ${p.port}.`);
            }
          }, 'Use')
        : null;
      return h('div', { class: 'explore-port' },
        h('strong', null, String(p.port)),
        h('span', { class: t[0], title: 'TCP' }, 'TCP ' + t[1]),
        h('span', { class: u[0], title: 'UDP' }, 'UDP ' + u[1]),
        useBtn);
    });
    if (ports.length) {
      kids.push(h('div', null,
        h('h4', null, `Ports to ${rep.foreign_name || 'the Foreign server'}`),
        h('div', { class: 'explore-ports' }, ...ports)));
    }

    if ((rep.names || []).length) {
      const items = rep.names.map((n) => h('li', { class: n.reachable ? 'good' : 'bad' },
        h('strong', { class: 'mono' }, n.sni),
        n.reachable
          ? ` — ✓ got through · ${Math.round(n.rtt_ms || 0)} ms`
          : ` — blocked (${shortText(n.error || 'cut', 60)})`,
        n.reachable
          ? h('button', {
              type: 'button',
              class: 'use-port-btn',
              onclick: () => {
                if ($('tn-claim')) $('tn-claim').value = n.sni;
                if ($('tn-spoofsni')) $('tn-spoofsni').value = n.sni;
                setStatus(`Using "${n.sni}" as the name the link claims.`);
              }
            }, 'Use')
          : null));
      kids.push(h('div', null,
        h('h4', null, `Domain names (tested on port ${rep.names_port})`),
        h('ul', { class: 'ports-result' }, ...items)));
    }

    if ((rep.reach || []).length) {
      const order = [];
      const groups = {};
      for (const r of rep.reach) {
        if (!groups[r.group]) {
          groups[r.group] = [];
          order.push(r.group);
        }
        groups[r.group].push(r);
      }
      const total = rep.reach.length;
      const okCount = rep.reach.filter((r) => r.ok).length;
      kids.push(h('details', { class: 'explore-reach' },
        h('summary', null, `Well-known providers reachable from ${rep.relay_name || 'the Relay'}: ${okCount} of ${total}`),
        ...order.map((g) => h('p', { class: 'explore-reach-group' },
          h('strong', null, g + ': '),
          ...groups[g].map((r, i) => h('span', {
            class: r.ok ? 'ok' : 'bad',
            title: r.ok ? `${r.ms} ms` : (r.error || ''),
          }, (i ? ' · ' : '') + (r.ok ? '✓ ' : '✗ ') + r.name))))));
    }
    box.replaceChildren(...kids);
  }

  async function runDeepScan() {
    const btn = $('tn-explore-btn');
    const err = $('tn-explore-error');
    const live = $('tn-explore-live');
    const res = $('tn-explore-results');
    if (!btn) return;
    const relay = $('tn-relay').value;
    const foreign = $('tn-foreign').value;
    err.textContent = '';
    res.hidden = true;
    res.replaceChildren();
    if (!relay || !foreign) {
      err.textContent = 'Select both a Relay (Iran) server and a Foreign server first.';
      return;
    }
    btn.disabled = true;
    btn.textContent = 'Scanning…';
    live.hidden = false;
    $('tn-explore-status').textContent = 'Checking what reaches the Foreign server from the Relay: ports, protocols, domain names and well-known providers. This takes about a minute.';
    if (live.scrollIntoView) live.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    try {
      const rep = await api('POST', '/api/tunnels/explore', { relay, foreign });
      live.hidden = true;
      renderExplore(rep);
    } catch (e) {
      live.hidden = true;
      err.textContent = e.message;
    } finally {
      btn.disabled = false;
      btn.textContent = 'Run Deep Scan';
    }
  }

  if ($('tn-explore-btn')) $('tn-explore-btn').addEventListener('click', runDeepScan);

  // After the normal search, a short pointer to the deep scan when little worked.
  function showExploreHint(rep) {
    const el = $('tn-explore-hint');
    if (!el) return;
    const ok = (rep.results || []).filter((r) => r.status === 'ok').length;
    if (ok > 2) {
      el.hidden = true;
      return;
    }
    el.replaceChildren(
      (ok === 0 ? 'Nothing worked in the search above. ' : 'Only a few modes worked. ') +
      'A deep scan can show what this route does let through.',
      h('button', { type: 'button', onclick: runDeepScan }, 'Run Deep Scan'));
    el.hidden = false;
  }

  // ----------------------------------------- smart route & transport probe

  async function populateCFPickSelect(wrap, pick) {
    if (!wrap || !pick) return;
    if (!cfZones.length) {
      try {
        const acctData = await api('GET', '/api/cf/accounts');
        cfAccounts = acctData.accounts || [];
        if (cfAccounts.length) {
          const zdata = await api('GET', '/api/cf/zones');
          cfZones = zdata.zones || [];
        }
      } catch (e) {
        // Ignore if Cloudflare is not configured.
      }
    }
    if (!cfZones.length) {
      wrap.hidden = true;
      return;
    }
    try {
      const z = cfZones[0];
      const data = await api('GET', `/api/cf/zones/${encodeURIComponent(z.id)}/records?account_id=${encodeURIComponent(z.account_id)}`);
      const recs = (data.records || []).filter((r) => ['A', 'AAAA', 'CNAME'].includes(r.type));
      if (!recs.length) {
        wrap.hidden = true;
        return;
      }
      wrap.hidden = false;
      pick.replaceChildren(
        h('option', { value: '' }, `— Pick from ${z.name} —`),
        ...recs.map((r) => h('option', { value: r.name }, `${r.name} → ${r.content}${r.proxied ? ' (Proxied)' : ''}`))
      );
    } catch (e) {
      wrap.hidden = true;
    }
  }

  function populateProbeCFPick() {
    return populateCFPickSelect($('tn-probe-cf-wrap'), $('tn-probe-cf-pick'));
  }

  if ($('tn-probe-cf-pick')) {
    $('tn-probe-cf-pick').addEventListener('change', (ev) => {
      if (ev.target.value) {
        if ($('tn-probe-cdn')) $('tn-probe-cdn').value = ev.target.value;
        if ($('tn-domain')) $('tn-domain').value = ev.target.value;
      }
    });
  }

  if ($('tn-probe-cdn') && $('tn-domain')) {
    $('tn-probe-cdn').addEventListener('input', () => {
      $('tn-domain').value = $('tn-probe-cdn').value;
    });
    $('tn-domain').addEventListener('input', () => {
      $('tn-probe-cdn').value = $('tn-domain').value;
    });
  }

  if ($('tn-probe-cleanips') && $('tn-cleanips')) {
    $('tn-probe-cleanips').addEventListener('input', () => {
      $('tn-cleanips').value = $('tn-probe-cleanips').value;
    });
    $('tn-cleanips').addEventListener('input', () => {
      $('tn-probe-cleanips').value = $('tn-cleanips').value;
    });
  }

  if ($('tn-probe-service') && $('tn-service')) {
    $('tn-probe-service').addEventListener('input', () => {
      $('tn-service').value = $('tn-probe-service').value;
    });
    $('tn-service').addEventListener('input', () => {
      $('tn-probe-service').value = $('tn-service').value;
    });
  }
  if ($('tn-probe-linkport') && $('tn-linkport')) {
    $('tn-probe-linkport').addEventListener('input', () => {
      $('tn-linkport').value = $('tn-probe-linkport').value;
    });
    $('tn-linkport').addEventListener('input', () => {
      $('tn-probe-linkport').value = $('tn-linkport').value;
    });
  }

  let tunnelModalMode = { kind: 'create' };
  let lastProbeReport = null;
  let appliedProbeID = '';
  let appliedProbeText = '';
  let appliedProbeWarn = false;

  function currentModalOwnTunnelTag() {
    return tunnelModalMode.kind === 'switch' && tunnelModalMode.tunnel
      ? `PortBridge tunnel "${tunnelModalMode.tunnel.name}"`
      : '';
  }

  function tunnelSubmitLabel() {
    return tunnelModalMode.kind === 'switch' ? 'Apply & Switch Tunnel Mode' : 'Create Tunnel';
  }

  function applyProbeCandidate(cand) {
    if (!cand) return;
    if ($('tn-probe-service') && $('tn-service') && $('tn-probe-service').value.trim()) {
      $('tn-service').value = $('tn-probe-service').value.trim();
    }
    $('tn-gre').checked = false;
    setRadio('tn-mode', cand.mode === 'reverse' ? 'reverse' : 'direct');
    const resolvedLink = cand.asymmetric
      ? (cand.cdn ? 'asymmetric-cdn' : 'asymmetric')
      : (cand.transport === 'webrtc'
          ? 'webrtc'
          : (cand.twin_path || cand.link === 'twin'
              ? 'twin'
              : (cand.ip_spoof ? 'ip-spoof' : (cand.port_hop ? 'kcp-hop' : (cand.anti_freeze ? 'split' : (cand.sni_spoof ? 'sni-spoof' : (cand.link || 'website')))))));
    setRadio('tn-link', resolvedLink);
    $('tn-stealth').checked = !!cand.stealth;
    $('tn-webheader').checked = !!cand.web_header;
    $('tn-ipv6').checked = !!cand.ipv6;
    if ($('tn-snispoof')) {
      $('tn-snispoof').checked = !!(cand.sni_spoof || cand.ip_spoof);
    }
    if (cand.spoof_sni && $('tn-spoofsni')) {
      $('tn-spoofsni').value = cand.spoof_sni;
    }
    if (cand.spoof_ip && $('tn-spoofip')) {
      $('tn-spoofip').value = cand.spoof_ip;
    }
    if (cand.server_name && ['website', 'split', 'sit', 'website-cdn-backup', 'xhttp', 'h3', 'asymmetric', 'grpc'].includes(resolvedLink)) {
      $('tn-claim').value = cand.server_name;
    }
    if (cand.domain) {
      $('tn-domain').value = cand.domain;
      if ($('tn-probe-cdn')) $('tn-probe-cdn').value = cand.domain;
    }
    if (Array.isArray(cand.clean_ips) && cand.clean_ips.length) {
      const joinedClean = cand.clean_ips.join(', ');
      if ($('tn-cleanips')) $('tn-cleanips').value = joinedClean;
      if ($('tn-probe-cleanips')) $('tn-probe-cleanips').value = joinedClean;
    }
    const preset = radio('tn-load') || 'light';
    const isWBModal = !!(tunnelModalMode && tunnelModalMode.websiteBridge);
    if (isWBModal) {
      sharingTouched = true;
      setRadio('tn-load', 'custom');
      setRadio('tn-shared', 'shared');
      if ($('tn-links-n')) {
        const isRawKCP = cand.link === 'icmp' || cand.link === 'faketcp' || cand.ip_spoof;
        $('tn-links-n').value = isRawKCP ? '2' : '8';
      }
    } else if (cand.gaming && ['plain', 'website', 'sni-spoof'].includes(cand.link)) {
      // Gaming over a TCP link: one connection per user (no shared mux), so a
      // big download on one stream never holds up another player's packets.
      // The pool and connection limits come from the chosen load preset.
      if (preset !== 'custom') applyCreateLoadPreset(preset);
      setRadio('tn-load', 'custom');
      sharingTouched = true;
      setRadio('tn-shared', 'one');
    } else if (preset === 'custom') {
      sharingTouched = true;
      setRadio('tn-shared', cand.shared ? 'shared' : 'one');
      if (cand.shared && $('tn-links-n')) {
        const isRawKCP = cand.link === 'icmp' || cand.link === 'faketcp' || cand.ip_spoof;
        $('tn-links-n').value = isRawKCP ? '2' : '4';
      }
    } else {
      sharingTouched = false;
      applyCreateLoadPreset(preset);
    }
    showTunnelOptions();
    const svc = $('tn-service') ? $('tn-service').value.trim() : '';
    const bport = cand.port || Number(($('tn-linkport') && $('tn-linkport').value) || 0);
    const submitLabel = tunnelSubmitLabel();
    appliedProbeID = cand.id || cand.label || '';
    appliedProbeWarn = false;
    if (svc) {
      appliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100) — Inbound Port(s): ${svc}${bport ? ` · Tunnel Bridge Port: ${bport}` : ''}. Click "${submitLabel}" below when ready.`;
      setStatus(appliedProbeText);
    } else {
      appliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100)${bport ? ` — Tunnel Bridge Port: ${bport}` : ''}. Enter your Inbound Port(s) above, then click "${submitLabel}".`;
      setStatus(appliedProbeText);
      if ($('tn-probe-service')) $('tn-probe-service').focus();
      else if ($('tn-service')) $('tn-service').focus();
    }
    if (lastProbeReport) renderProbeResults(lastProbeReport, false, -1);
    applyProbePort(cand);
  }

  // The benchmark's result holds for the port it tested on: a network can
  // treat ports differently. That port is used for the tunnel's bridge when
  // the server that listens on it (Foreign in Direct mode, Relay in Reverse)
  // can give it to a tunnel; when something there has it now, the form's
  // port is kept and the person is told the result may not carry over.
  async function applyProbePort(cand) {
    const field = $('tn-linkport');
    if (!cand || !cand.port || !field) return;
    const cur = Number(field.value || 0);
    const svc = $('tn-service') ? $('tn-service').value.trim() : '';
    const listenSrv = cand.mode === 'reverse' ? $('tn-relay').value : $('tn-foreign').value;
    const listenName = (serverById(listenSrv) || {}).name || (cand.mode === 'reverse' ? 'the Relay server' : 'the Foreign server');
    const base = `Applied "${cand.label}" (Score ${cand.score}/100).`;
    const ownTag = currentModalOwnTunnelTag();
    const submitLabel = tunnelSubmitLabel();
    if (listenSrv) {
      try {
        const checkList = (cand.twin_path && !cand.port_hop && cand.port < 65535)
          ? `${cand.port},${cand.port + 1}`
          : String(cand.port);
        const res = await api('POST', '/api/ports', { server: listenSrv, ports: checkList });
        const st = (res.ports || []).find((p) => p.state !== 'free' && !portOwnedByTunnel(p, ownTag, false));
        if (st && st.state !== 'free') {
          const who = st.by ? ` by ${st.by}` : '';
          const msg = `${base} The benchmark tested on port ${cand.port}, but port ${st.port} is now used on ${listenName}${who}, so the Tunnel Bridge Port was left at ${cur}. The result may differ on another port; "Deep Scan" can check which ports get through.`;
          appliedProbeWarn = true;
          appliedProbeText = msg;
          setStatus(msg, true);
          if (lastProbeReport) renderProbeResults(lastProbeReport, false, -1);
          return;
        }
      } catch (e) {
        // Not able to ask: the port is still the one that was tested, and
        // creating the tunnel checks it again.
      }
    }
    field.value = String(cand.port);
    if ($('tn-probe-linkport')) $('tn-probe-linkport').value = String(cand.port);
    appliedProbeWarn = false;
    if (svc) {
      appliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100) — Inbound Port(s): ${svc} · Tunnel Bridge Port: ${cand.port} (tested port). Click "${submitLabel}" below when ready.`;
      setStatus(`${base} Inbound Port(s) set to ${svc} and Tunnel Bridge Port set to ${cand.port} (tested port). Click "${submitLabel}" when ready.`);
    } else {
      appliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100) — Tunnel Bridge Port: ${cand.port} (tested port). Enter your Inbound Port(s) above, then click "${submitLabel}".`;
      setStatus(`${base} Tunnel Bridge Port set to ${cand.port}, the port the benchmark tested on. Enter your Inbound Port(s) in Step 2 and click "${submitLabel}".`);
    }
    if (lastProbeReport) renderProbeResults(lastProbeReport, false, -1);
  }

  function renderProbeRow(r, isLive, isActive, onApply, activeAppliedID) {
    if (isActive) {
      return h('div', { class: 'probe-row active' },
        h('div', { class: 'probe-row-label' }, r.label,
          h('span', { class: 'probe-row-sub' }, r.gaming
            ? 'Running 20 rapid game-tick pings & 64 KB anti-freeze check...'
            : 'Running handshake, ping & download/upload burst...')),
        h('span', { class: 'state note' }, 'Testing…'),
        h('span', { class: 'probe-metric' }, '…'),
        h('span', { class: 'probe-metric' }, '…'),
        h('span', { class: 'muted small' }, '—'),
        h('span', { class: 'muted small' }, '—'));
    }
    if (!r.status) {
      return h('div', { class: 'probe-row' },
        h('div', { class: 'probe-row-label' }, r.label),
        h('span', { class: 'state' }, 'Queued'),
        h('span', { class: 'probe-metric' }, '—'),
        h('span', { class: 'probe-metric' }, '—'),
        h('span', { class: 'muted small' }, '—'),
        h('span', { class: 'muted small' }, '—'));
    }
    const stMap = {
      ok: ['ok', 'Healthy'],
      throttled: ['warn', 'Throttled'],
      degraded: ['warn', 'Degraded'],
      blocked: ['bad', 'Blocked'],
    };
    const st = stMap[r.status] || ['bad', r.status || 'Blocked'];
    const scoreCls = r.score >= 75 ? '' : (r.score >= 45 ? ' warn' : ' bad');
    const canUse = !isLive && (r.status === 'ok' || r.status === 'degraded');
    const chosenID = activeAppliedID !== undefined ? activeAppliedID : appliedProbeID;
    const applyFn = onApply || applyProbeCandidate;
    const isApplied = !isLive && chosenID && (r.id === chosenID || r.label === chosenID);
    let speedNode = '—';
    if (r.successes > 0 && r.gaming) {
      // Gaming mode only runs a 64 KB anti-freeze check; its Mbps reflects
      // TCP slow start, not the link's speed, so it is not shown as a speed.
      speedNode = r.status === 'throttled'
        ? 'Frozen'
        : h('span', { title: 'Gaming mode sends only 64 KB each way to catch DPI freezes. Run the General benchmark to measure real speed.' },
            'Passed',
            h('span', { class: 'probe-row-sub' }, '64 KB check'));
    } else if (r.successes > 0) {
      if (r.status === 'throttled' && !(r.avg_mbps > 0)) {
        speedNode = 'Frozen';
      } else if (r.down_mbps > 0 || r.up_mbps > 0) {
        speedNode = h('span', { title: `Download: ${(r.down_mbps || 0).toFixed(1)} Mbps · Upload: ${(r.up_mbps || 0).toFixed(1)} Mbps` },
          `${r.avg_mbps.toFixed(1)} Mbps`,
          h('span', { class: 'probe-row-sub' }, `↓${(r.down_mbps || 0).toFixed(1)} · ↑${(r.up_mbps || 0).toFixed(1)}`));
      } else {
        speedNode = `${r.avg_mbps.toFixed(1)} Mbps`;
      }
    }
    let rttNode = '—';
    if (r.successes > 0) {
      rttNode = h('span', { title: `Ping: ${Math.round(r.rtt_ms)} ms · Jitter: ±${(r.jitter_ms || 0).toFixed(1)} ms · Handshake: ${Math.round(r.handshake_ms || 0)} ms` },
        `${Math.round(r.rtt_ms)} ms`,
        h('span', { class: 'probe-row-sub' }, `±${(r.jitter_ms || 0).toFixed(1)} ms`));
    }
    return h('div', { class: 'probe-row' + (isApplied ? ' is-applied' : '') },
      h('div', { class: 'probe-row-label' },
        r.label,
        r.error && r.status !== 'ok' ? h('span', { class: 'probe-row-sub' }, r.error) : null,
        r.retested ? h('span', { class: 'probe-row-sub', title: 'The first result looked like a bad moment on the route, so this mode was tested a second time and both runs were taken into account.' }, 'Checked twice') : null),
      h('span', { class: 'state ' + st[0] }, st[1]),
      h('span', { class: 'probe-metric' }, rttNode),
      h('span', { class: 'probe-metric' }, speedNode),
      isLive
        ? h('span', { class: 'muted small' }, r.status === 'ok' ? 'Done' : (r.status === 'throttled' ? 'Capped' : '—'))
        : h('span', { class: 'probe-score-pill' + scoreCls }, `${r.score}/100`),
      canUse
        ? h('button', {
            type: 'button',
            class: 'probe-use-btn' + (isApplied ? ' is-applied' : ''),
            onclick: () => applyFn(r)
          }, isApplied ? '✓ Applied' : 'Use')
        : h('span', { class: 'muted small' }, '—'));
  }

  function renderProbeResults(rep, isLive, activeIdx) {
    const box = $('tn-probe-results');
    if (!box) return;
    box.hidden = false;
    if (!isLive) lastProbeReport = rep;

    const kids = [];
    if (!isLive && rep.recommended) {
      const rec = rep.recommended;
      const recApplied = appliedProbeID && (rec.id === appliedProbeID || rec.label === appliedProbeID);
      kids.push(h('div', { class: 'probe-rec-card' },
        h('div', { class: 'probe-rec-main' },
          h('div', { class: 'probe-rec-top' },
            h('span', { class: 'probe-score-pill' }, `${rec.gaming ? '★ Best for Gaming' : '★ Recommended'} · ${rec.score}/100`),
            h('strong', null, rec.label)),
          h('p', { class: 'probe-rec-summary' }, rec.summary || '')),
        h('button', {
          type: 'button',
          class: 'primary' + (recApplied ? ' is-applied' : ''),
          onclick: () => applyProbeCandidate(rec)
        }, recApplied ? '✓ Applied' : 'Apply Recommended')));
    }
    if (!isLive && appliedProbeText) {
      kids.push(h('p', {
        id: 'tn-probe-applied',
        class: 'probe-applied-banner' + (appliedProbeWarn ? ' warn' : ''),
        role: 'status',
      }, appliedProbeText));
    }

    const rows = (rep.results || []).map((r, idx) => renderProbeRow(r, !!isLive, isLive && idx === activeIdx));
    if (rows.length) {
      kids.push(h('div', { class: 'probe-list' }, ...rows));
    }
    for (const note of rep.notes || []) {
      kids.push(h('p', { class: 'muted small' }, note));
    }
    box.replaceChildren(...kids);
  }

  function setProbeProgress(text, pct) {
    const live = $('tn-probe-live');
    const st = $('tn-probe-status');
    const pctEl = $('tn-probe-pct');
    const bar = $('tn-probe-progress');
    if (live) live.hidden = false;
    if (st) st.textContent = text;
    const clamped = Math.max(0, Math.min(100, Math.round(pct)));
    if (pctEl) pctEl.textContent = `${clamped}%`;
    if (bar) bar.value = clamped;
  }

  if ($('tn-probe-btn')) {
    $('tn-probe-btn').addEventListener('click', async () => {
      const btn = $('tn-probe-btn');
      const live = $('tn-probe-live');
      const err = $('tn-probe-error');
      const resBox = $('tn-probe-results');
      const relay = $('tn-relay').value;
      const foreign = $('tn-foreign').value;
      const cdn = ($('tn-probe-cdn') && $('tn-probe-cdn').value.trim()) || ($('tn-domain') && $('tn-domain').value.trim()) || '';
      const cleanIPs = ($('tn-probe-cleanips') && $('tn-probe-cleanips').value.trim()) || ($('tn-cleanips') && $('tn-cleanips').value.trim()) || '';
      const servicePorts = ($('tn-probe-service') && $('tn-probe-service').value.trim()) || ($('tn-service') && $('tn-service').value.trim()) || '';
      const userPorts = ($('tn-users') && $('tn-users').value.trim()) || '';
      const linkPort = Number(($('tn-probe-linkport') && $('tn-probe-linkport').value) || ($('tn-linkport') && $('tn-linkport').value) || 0);
      if (cdn && $('tn-domain')) $('tn-domain').value = cdn;
      if (cleanIPs && $('tn-cleanips')) $('tn-cleanips').value = cleanIPs;
      if (servicePorts && $('tn-service')) $('tn-service').value = servicePorts;
      if (linkPort > 0 && $('tn-linkport')) $('tn-linkport').value = String(linkPort);

      err.textContent = '';
      lastProbeReport = null;
      appliedProbeID = '';
      appliedProbeText = '';
      appliedProbeWarn = false;
      resBox.hidden = true;
      resBox.replaceChildren();
      if ($('tn-explore-hint')) $('tn-explore-hint').hidden = true;
      btn.disabled = true;
      btn.textContent = 'Starting…';
      setProbeProgress('Preparing temporary benchmark listeners on both servers…', 4);
      if (live && live.scrollIntoView) {
        live.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }

      let sess = null;
      const doneResults = [];
      const retests = [];
      try {
        sess = await api('POST', '/api/tunnels/probe', {
          action: 'start',
          relay,
          foreign,
          cdn_domain: cdn,
          clean_ips: cleanIPs,
          service_ports: servicePorts,
          user_ports: userPorts,
          link_port: linkPort,
        });
        const isGaming = radio('tn-probe-goal') === 'gaming';
        const cands = (sess.candidates || []).map((c) => Object.assign({}, c, { gaming: isGaming }));
        if (!cands.length) {
          throw new Error('No benchmark candidates could be prepared for these two servers.');
        }

        const liveState = cands.map((c) => Object.assign({}, c));
        const deadTCP = {};

        for (let i = 0; i < cands.length; i++) {
          const spec = cands[i];
          const pct = Math.round(((i + 0.2) / cands.length) * 84) + 4;
          btn.textContent = `Testing (${i + 1}/${cands.length})…`;
          setProbeProgress(`Step ${i + 1} of ${cands.length}: ${spec.label}…`, pct);
          renderProbeResults({ results: liveState, notes: sess.notes }, true, i);

          const isTCPDirect = !spec.cdn && !spec.asymmetric && !['kcp', 'webrtc', 'h3', 'icmp', 'faketcp'].includes(spec.transport) && spec.target_addr;
          if (isTCPDirect && (deadTCP[spec.target_addr] || 0) >= 2) {
            const skipped = Object.assign({}, spec, {
              status: 'blocked',
              attempts: 1,
              successes: 0,
              error: 'TCP port unreachable (connection timed out)',
              summary: 'Blocked / Unreachable — TCP port unreachable',
            });
            liveState[i] = skipped;
            doneResults.push(skipped);
            continue;
          }

          const dialerID = spec.mode === 'reverse' ? sess.foreign_id : sess.relay_id;
          const secret = spec.mode === 'reverse' ? sess.reverse_secret : sess.direct_secret;
          const stepRes = await api('POST', '/api/tunnels/probe', {
            action: 'step',
            dialer_id: dialerID,
            secret,
            spec,
          });
          if (isTCPDirect && stepRes.successes === 0 && (stepRes.error === 'TCP port unreachable (connection timed out)' || stepRes.error === 'connection refused')) {
            deadTCP[spec.target_addr] = (deadTCP[spec.target_addr] || 0) + 1;
          }
          liveState[i] = stepRes;
          doneResults.push(stepRes);
          renderProbeResults({ results: liveState, notes: sess.notes }, true, -1);
        }

        // One test of a few seconds can catch a bad moment on the route: a
        // working link reading a fraction of its speed, or shown as frozen.
        // The results that look like that are tested once more, and the
        // panel keeps what the two runs say together.
        let retestIDs = [];
        try {
          retestIDs = (await api('POST', '/api/tunnels/probe', { action: 'retest', results: doneResults })).ids || [];
        } catch (e) {
          retestIDs = [];
        }
        for (let j = 0; j < retestIDs.length; j++) {
          const idx = cands.findIndex((c) => c.id === retestIDs[j]);
          if (idx < 0) continue;
          const spec = cands[idx];
          btn.textContent = `Re-checking (${j + 1}/${retestIDs.length})…`;
          setProbeProgress(`Re-checking a result that looked like a bad moment: ${spec.label}…`, 88 + Math.round((j / retestIDs.length) * 9));
          renderProbeResults({ results: liveState, notes: sess.notes }, true, idx);
          const dialerID = spec.mode === 'reverse' ? sess.foreign_id : sess.relay_id;
          const secret = spec.mode === 'reverse' ? sess.reverse_secret : sess.direct_secret;
          try {
            const again = await api('POST', '/api/tunnels/probe', { action: 'step', dialer_id: dialerID, secret, spec });
            retests.push(again);
            if (again && (again.status === 'ok' || (liveState[idx] && liveState[idx].status !== 'ok'))) {
              liveState[idx] = Object.assign({}, again, { retested: true });
            } else if (liveState[idx]) {
              liveState[idx] = Object.assign({}, liveState[idx], { retested: true });
            }
          } catch (e) {
            // The first result stands.
          }
          renderProbeResults({ results: liveState, notes: sess.notes }, true, -1);
        }

        setProbeProgress('Calculating final scores and best tunnel recommendation…', 98);
        const finalRep = await api('POST', '/api/tunnels/probe', {
          action: 'finish',
          session: sess,
          results: doneResults,
          retests,
        });
        sess = null;
        if (live) live.hidden = true;
        renderProbeResults(finalRep, false, -1);
        showExploreHint(finalRep);
      } catch (e) {
        if (live) live.hidden = true;
        err.textContent = e.message;
      } finally {
        if (sess) {
          api('POST', '/api/tunnels/probe', { action: 'finish', session: sess, results: doneResults }).catch(() => {});
        }
        btn.disabled = false;
        btn.textContent = 'Find Best Tunnel Mode';
      }
    });
  }

  function resetTunnelDialogProbeState() {
    $('tn-error').textContent = '';
    $('tn-ports-result').replaceChildren();
    if ($('tn-sni-scan-results')) $('tn-sni-scan-results').replaceChildren();
    if ($('tn-spoof-test-results')) $('tn-spoof-test-results').replaceChildren();
    if ($('tn-probe-error')) $('tn-probe-error').textContent = '';
    if ($('tn-probe-live')) $('tn-probe-live').hidden = true;
    if ($('tn-explore-error')) $('tn-explore-error').textContent = '';
    if ($('tn-explore-live')) $('tn-explore-live').hidden = true;
    if ($('tn-explore-hint')) $('tn-explore-hint').hidden = true;
    if ($('tn-explore-results')) {
      $('tn-explore-results').hidden = true;
      $('tn-explore-results').replaceChildren();
    }
    lastProbeReport = null;
    appliedProbeID = '';
    appliedProbeText = '';
    appliedProbeWarn = false;
    if ($('tn-probe-results')) {
      $('tn-probe-results').hidden = true;
      $('tn-probe-results').replaceChildren();
    }
    resetCleanIPScanUI('tn-cfscan-msg', 'tn-cfscan-results');
    resetCleanIPScanUI('tn-probe-cfscan-msg', 'tn-probe-cfscan-results');
  }

  async function openNewTunnel(relayID, foreignID) {
    if (!serversCache.length) {
      try { serversCache = (await api('GET', '/api/servers')).servers || []; } catch (e) { setStatus(e.message, true); return; }
    }
    const relays = serversCache.filter((s) => s.group === 'relay');
    const foreigns = serversCache.filter((s) => s.group === 'foreign');
    if (!relays.length || !foreigns.length) {
      setStatus('A tunnel connects a Relay (Iran) server and a Foreign server. Please add at least one of each first.', true);
      return;
    }
    tunnelModalMode = { kind: 'create' };
    const oneSharedRadio = document.querySelector('#tunnel-form input[name="tn-shared"][value="one"]');
    if (oneSharedRadio) oneSharedRadio.disabled = false;
    $('tn-title').textContent = 'Create New Tunnel';
    if ($('tn-intro')) {
      $('tn-intro').textContent = 'Link a Relay (Iran) server with a Foreign server and configure transport disguise, pooling, and port forwarding.';
    }
    if ($('tn-submit')) $('tn-submit').textContent = 'Create Tunnel';
    $('tn-relay').disabled = false;
    $('tn-foreign').disabled = false;
    $('tn-name').disabled = false;
    $('tn-relay').replaceChildren(...relays.map(serverOption));
    $('tn-foreign').replaceChildren(...foreigns.map(serverOption));
    if (relayID) $('tn-relay').value = relayID;
    if (foreignID) $('tn-foreign').value = foreignID;
    resetTunnelDialogProbeState();
    if ($('tn-cleanips')) $('tn-cleanips').value = '';
    if ($('tn-probe-cleanips')) $('tn-probe-cleanips').value = '';
    if ($('tn-route-hosts')) $('tn-route-hosts').value = '';
    if ($('tn-route-default')) $('tn-route-default').checked = false;
    if ($('tn-max-per-ip')) $('tn-max-per-ip').value = '0';
    if ($('tn-rate-per-ip')) $('tn-rate-per-ip').value = '0';
    if ($('tn-probe-service') && $('tn-service')) {
      $('tn-probe-service').value = $('tn-service').value;
    }
    if ($('tn-probe-linkport') && $('tn-linkport')) {
      $('tn-probe-linkport').value = $('tn-linkport').value;
    }
    populateProbeCFPick();
    $('tunnel-form').hidden = false;
    sharingTouched = false;
    setRadio('tn-fwd-proto', 'tcp');
    setRadio('tn-load', 'light');
    showTunnelOptions();
    openDialog($('tunnel-dialog'));
    $('tn-name').focus();
  }

  async function openSwitchTunnel(t) {
    if (!t || !t.edge || !t.origin || !t.edge.server_id || !t.origin.server_id) {
      setStatus('Both the Relay and Foreign servers must be managed in this panel to switch transport mode.', true);
      return;
    }
    if (!serversCache.length) {
      try { serversCache = (await api('GET', '/api/servers')).servers || []; } catch (e) { setStatus(e.message, true); return; }
    }
    const e = t.edge, o = t.origin;
    const ei = e.info || {}, oi = o.info || {};
    const any = e.info ? e.info : oi;
    const isWB = !!(ei.website_bridge || oi.website_bridge);
    const relays = serversCache.filter((s) => s.group === 'relay' || s.id === e.server_id);
    const foreigns = serversCache.filter((s) => s.group === 'foreign' || s.id === o.server_id);

    tunnelModalMode = { kind: 'switch', tunnel: t, websiteBridge: isWB };
    const oneSharedRadio = document.querySelector('#tunnel-form input[name="tn-shared"][value="one"]');
    if (oneSharedRadio) oneSharedRadio.disabled = isWB;
    $('tn-title').textContent = isWB ? `Switch Mode & Benchmark: ${t.name} (Website Bridge)` : `Switch Mode & Benchmark: ${t.name}`;
    if ($('tn-intro')) {
      const rName = e.server_name || e.address || 'Relay';
      const fName = o.server_name || o.address || 'Foreign';
      $('tn-intro').textContent = isWB
        ? `Benchmark all 20+ routes (including Cloudflare CDN) or switch transport & Direct ↔ Reverse direction between ${rName} and ${fName}. Website domains, Smart Outbound Proxy, and pairing secret stay intact.`
        : `Benchmark live routes or switch transport & Direct ↔ Reverse direction between ${rName} and ${fName}. Both servers update atomically while keeping this tunnel's pairing secret and name intact.`;
    }
    if ($('tn-submit')) $('tn-submit').textContent = 'Apply & Switch Tunnel Mode';

    $('tn-relay').replaceChildren(...(relays.length ? relays.map(serverOption) : [h('option', { value: e.server_id }, e.server_name || e.server_id)]));
    $('tn-foreign').replaceChildren(...(foreigns.length ? foreigns.map(serverOption) : [h('option', { value: o.server_id }, o.server_name || o.server_id)]));
    $('tn-relay').value = e.server_id;
    $('tn-foreign').value = o.server_id;
    $('tn-name').value = t.name;
    $('tn-relay').disabled = true;
    $('tn-foreign').disabled = true;
    $('tn-name').disabled = true;

    const servicePorts = (oi.service_ports && oi.service_ports.length) ? oi.service_ports : (ei.service_ports || []);
    const userPorts = (ei.user_ports && ei.user_ports.length) ? ei.user_ports : servicePorts;
    const linkPort = ei.link_port || oi.link_port || 443;
    const relayBridgeIP = ei.local_ip || oi.peer_ip || '';
    const foreignBridgeIP = ei.peer_ip || oi.local_ip || '';
    const isIPv6 = relayBridgeIP.includes(':') || foreignBridgeIP.includes(':');
    const linkKey = editTunnelLinkKey(any);
    const rawLink = String(any.link || oi.link || '');
    const hostMatch = rawLink.match(/\(([^(),]+)\)/);
    const hostInLink = hostMatch ? hostMatch[1].trim() : '';
    const ah = t.auto_heal || {};
    const cdnDom = (any.cdn ? (any.server_name || hostInLink) : (any.alt_host || '')) || ah.cdn_domain || '';

    $('tn-service').value = servicePorts.join(',');
    if ($('tn-probe-service')) $('tn-probe-service').value = servicePorts.join(',');
    $('tn-users').value = userPorts.join(',') === servicePorts.join(',') ? '' : userPorts.join(',');
    $('tn-linkport').value = String(linkPort);
    if ($('tn-probe-linkport')) $('tn-probe-linkport').value = String(linkPort);
    const curFwdProto = ei.forward_proto || oi.forward_proto || 'tcp';
    setRadio('tn-fwd-proto', ['tcp', 'udp', 'both'].includes(curFwdProto) ? curFwdProto : 'tcp');
    if ($('tn-route-hosts')) $('tn-route-hosts').value = ei.route_hosts || '';
    if ($('tn-route-default')) $('tn-route-default').checked = !!ei.route_default;

    $('tn-gre').checked = !!any.gre;
    setRadio('tn-mode', any.mode === 'reverse' ? 'reverse' : 'direct');
    setRadio('tn-link', linkKey === 'gre' ? 'website' : linkKey);

    $('tn-domain').value = cdnDom;
    if ($('tn-probe-cdn')) $('tn-probe-cdn').value = cdnDom;
    const isWebHdr = /website header|opening like web traffic to/i.test(rawLink);
    const webHdrMatch = rawLink.match(/opening like web traffic to\s+([^\s(]+)/i);
    $('tn-claim').value = (!any.cdn && hostInLink && !isWebHdr)
      ? hostInLink
      : (['grpc', 'h3'].includes(linkKey) ? 'www.google.com' : 'www.bing.com');
    const existingClean = ((ei && ei.clean_ips) || (any && any.clean_ips) || []).join(', ');
    $('tn-cleanips').value = existingClean;
    if ($('tn-probe-cleanips')) $('tn-probe-cleanips').value = existingClean;
    $('tn-webheader').checked = isWebHdr;
    $('tn-webhost').value = (webHdrMatch && webHdrMatch[1]) || (isWebHdr && hostInLink) || 'www.bing.com';
    $('tn-realsite').checked = any.real_site !== false;
    $('tn-stealth').checked = /fragmented|browser TLS/i.test(rawLink);
    if ($('tn-snispoof')) $('tn-snispoof').checked = !!any.sni_spoof;
    if ($('tn-spoofsni')) $('tn-spoofsni').value = any.spoof_sni || 'challenges.cloudflare.com';
    if ($('tn-spoofip')) $('tn-spoofip').value = any.spoof_ip || '104.18.4.130';
    $('tn-ipv6').checked = isIPv6;

    const isMux = isWB || !!any.mux;
    const poolVal = ei.pool_size || oi.pool_size || 30;
    const muxVal = ei.mux_links || oi.mux_links || (isWB ? 8 : 4);
    const maxConnVal = ei.max_conn || oi.max_conn || (isWB ? 4000 : 2000);
    setRadio('tn-shared', isMux ? 'shared' : 'one');
    if ($('tn-pool')) $('tn-pool').value = String(poolVal);
    if ($('tn-links-n')) $('tn-links-n').value = String(muxVal);
    if ($('tn-max-conn')) $('tn-max-conn').value = String(maxConnVal);
    if ($('tn-max-per-ip')) $('tn-max-per-ip').value = String(ei.max_per_ip || 0);
    if ($('tn-rate-per-ip')) $('tn-rate-per-ip').value = String(ei.rate_per_ip || 0);
    setRadio('tn-load', isWB ? 'custom' : detectCapacityPreset(linkKey, isMux, Number(poolVal), Number(muxVal), Number(maxConnVal)));
    sharingTouched = true;

    const pp = ei.proxy_protocol || oi.proxy_protocol || 'off';
    setRadio('tn-proxy', ['off', 'v1', 'v2'].includes(pp) ? pp : 'off');
    if ($('tn-autoheal')) $('tn-autoheal').checked = !!ah.enabled;
    if ($('tn-relayip')) $('tn-relayip').value = '';

    resetTunnelDialogProbeState();
    populateProbeCFPick();
    $('tunnel-form').hidden = false;
    showTunnelOptions();
    openDialog($('tunnel-dialog'));
    if ($('tn-probe-btn')) $('tn-probe-btn').focus();
  }

  for (const b of document.querySelectorAll('.new-tunnel')) b.addEventListener('click', () => openNewTunnel('', ''));
  if ($('tn-guard-rec-btn')) {
    $('tn-guard-rec-btn').addEventListener('click', () => {
      if ($('tn-max-per-ip')) $('tn-max-per-ip').value = '128';
      if ($('tn-rate-per-ip')) $('tn-rate-per-ip').value = '30';
    });
  }
  if ($('tn-probe-cfscan-btn')) {
    $('tn-probe-cfscan-btn').addEventListener('click', () => {
      const dom = ($('tn-probe-cdn') && $('tn-probe-cdn').value.trim()) || ($('tn-domain') && $('tn-domain').value.trim()) || '';
      if (dom) {
        if ($('tn-probe-cdn')) $('tn-probe-cdn').value = dom;
        if ($('tn-domain')) $('tn-domain').value = dom;
      }
      const curLink = radio('tn-link') || '';
      const isCDNLink = ['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(curLink);
      runCloudflareCleanIPScan({
        btn: $('tn-probe-cfscan-btn'),
        relay: $('tn-relay').value,
        foreign: $('tn-foreign').value,
        tunnel: (tunnelModalMode && tunnelModalMode.kind === 'switch' && tunnelModalMode.tunnel) ? tunnelModalMode.tunnel.name : '',
        domain: dom,
        port: Number(($('tn-probe-linkport') && $('tn-probe-linkport').value) || ($('tn-linkport') && $('tn-linkport').value) || 0),
        transport: isCDNLink ? curLink : 'cdn',
        inputEl: $('tn-probe-cleanips'),
        mirrorInputEl: $('tn-cleanips'),
        msgEl: $('tn-probe-cfscan-msg'),
        boxEl: $('tn-probe-cfscan-results'),
        domainInputEl: $('tn-probe-cdn'),
      });
    });
  }
  if ($('tn-cfscan-btn')) {
    $('tn-cfscan-btn').addEventListener('click', () => {
      const dom = ($('tn-domain') && $('tn-domain').value.trim()) || ($('tn-probe-cdn') && $('tn-probe-cdn').value.trim()) || '';
      if (dom) {
        if ($('tn-domain')) $('tn-domain').value = dom;
        if ($('tn-probe-cdn')) $('tn-probe-cdn').value = dom;
      }
      runCloudflareCleanIPScan({
        btn: $('tn-cfscan-btn'),
        relay: $('tn-relay').value,
        foreign: $('tn-foreign').value,
        tunnel: (tunnelModalMode && tunnelModalMode.kind === 'switch' && tunnelModalMode.tunnel) ? tunnelModalMode.tunnel.name : '',
        domain: dom,
        port: Number($('tn-linkport').value || 0),
        transport: radio('tn-link') || 'cdn',
        inputEl: $('tn-cleanips'),
        mirrorInputEl: $('tn-probe-cleanips'),
        msgEl: $('tn-cfscan-msg'),
        boxEl: $('tn-cfscan-results'),
        domainInputEl: $('tn-domain'),
      });
    });
  }
  $('tn-cancel').addEventListener('click', () => $('tunnel-dialog').close());

  function tunnelRequest() {
    const gre = $('tn-gre').checked;
    const link = gre ? 'plain' : radio('tn-link');
    const isWBSwitch = !!(tunnelModalMode && tunnelModalMode.kind === 'switch' && tunnelModalMode.websiteBridge && tunnelModalMode.tunnel);
    const wbEdge = isWBSwitch && tunnelModalMode.tunnel.edge && tunnelModalMode.tunnel.edge.info ? tunnelModalMode.tunnel.edge.info : {};
    const wbOrig = isWBSwitch && tunnelModalMode.tunnel.origin && tunnelModalMode.tunnel.origin.info ? tunnelModalMode.tunnel.origin.info : {};
    const asymmetric = !gre && (link === 'asymmetric' || link === 'asymmetric-cdn');
    const twinPath = !gre && link === 'twin';
    const isWebRTC = !gre && link === 'webrtc';
    const shared = isWBSwitch || asymmetric || twinPath || isWebRTC || radio('tn-shared') === 'shared';
    const ipSpoof = !gre && link === 'ip-spoof';
    const sit = !gre && link === 'sit';
    const antiFreeze = !gre && link === 'split';
    const portHop = !gre && link === 'kcp-hop';
    const isH3 = !gre && (link === 'h3' || link === 'h3-cdn');
    const sniSpoof = !gre && !sit && !portHop && !twinPath && !isWebRTC && !asymmetric && !isH3 && (ipSpoof || link === 'sni-spoof' || ($('tn-snispoof') && !$('tn-opt-snispoof').hidden && $('tn-snispoof').checked));
    const req = {
      name: $('tn-name').value.trim(),
      relay: $('tn-relay').value,
      foreign: $('tn-foreign').value,
      mode: radio('tn-mode'),
      link,
      server_name: $('tn-claim').value.trim(),
      domain: $('tn-domain').value.trim(),
      clean_ips: (($('tn-cleanips') && $('tn-cleanips').value) || ($('tn-probe-cleanips') && $('tn-probe-cleanips').value) || '').replace(/\s+/g, ''),
      stealth: ['sni-spoof', 'split', 'asymmetric'].includes(link) || $('tn-stealth').checked,
      web_header: !gre && $('tn-webheader').checked,
      web_host: $('tn-webhost').value.trim(),
      real_site: !asymmetric && !isH3 && !isWebRTC && !twinPath && $('tn-realsite').checked,
      sni_spoof: sniSpoof,
      spoof_sni: $('tn-spoofsni') ? $('tn-spoofsni').value.trim() : '',
      ip_spoof: ipSpoof,
      spoof_ip: $('tn-spoofip') ? $('tn-spoofip').value.trim() : '',
      gre,
      sit,
      anti_freeze: antiFreeze,
      port_hop: portHop,
      twin_path: twinPath,
      asymmetric,
      ipv6: $('tn-ipv6').checked,
      shared,
      shared_links: shared ? Number($('tn-links-n').value || (isWBSwitch ? 8 : 4)) : 0,
      pool: !shared ? Number(($('tn-pool') && $('tn-pool').value) || 30) : 0,
      max_conn: Number(($('tn-max-conn') && $('tn-max-conn').value) || 2000),
      max_per_ip: Math.floor(Number(($('tn-max-per-ip') && $('tn-max-per-ip').value) || 0)),
      rate_per_ip: Math.floor(Number(($('tn-rate-per-ip') && $('tn-rate-per-ip').value) || 0)),
      blocked_ips: (tunnelModalMode && tunnelModalMode.kind === 'switch' && tunnelModalMode.tunnel && tunnelModalMode.tunnel.edge && tunnelModalMode.tunnel.edge.info && Array.isArray(tunnelModalMode.tunnel.edge.info.blocked_ips))
        ? tunnelModalMode.tunnel.edge.info.blocked_ips.join(', ')
        : '',
      service_ports: $('tn-service').value.trim(),
      user_ports: $('tn-users').value.trim(),
      link_port: Number($('tn-linkport').value || 0),
      forward_proto: isWBSwitch ? 'tcp' : (radio('tn-fwd-proto') || 'tcp'),
      route_hosts: !isWBSwitch && (radio('tn-fwd-proto') || 'tcp') === 'tcp' && $('tn-route-hosts') ? $('tn-route-hosts').value.trim() : '',
      route_default: !isWBSwitch && (radio('tn-fwd-proto') || 'tcp') === 'tcp' && !!($('tn-route-default') && $('tn-route-default').checked),
      proxy_protocol: radio('tn-proxy'),
      relay_ip: $('tn-relayip').value.trim(),
      auto_heal: $('tn-autoheal') ? $('tn-autoheal').checked : true,
    };
    if (isWBSwitch) {
      req.website_bridge = true;
      req.website_domains = wbEdge.website_domains || wbOrig.website_domains || '';
      req.outbound_proxy = !!(wbEdge.outbound_proxy || wbOrig.outbound_proxy);
      req.outbound_proxy_port = wbOrig.outbound_proxy_port || wbEdge.outbound_proxy_port || 18080;
      req.outbound_proxy_mode = wbOrig.outbound_proxy_mode || wbEdge.outbound_proxy_mode || 'split';
      req.outbound_iran_domains = wbOrig.outbound_iran_domains || wbEdge.outbound_iran_domains || '';
      req.outbound_bypass_domains = wbOrig.outbound_bypass_domains || wbEdge.outbound_bypass_domains || '';
    }
    return req;
  }

  // ------------------------------------------------ auto-heal & smart failover

  let autoHealTunnel = null;

  function renderAutoHealModal(t) {
    const ah = (t && t.auto_heal) || {};
    $('ah-title').textContent = `Auto-Heal & Smart Failover: ${t.name}`;
    $('ah-enabled').checked = !!ah.enabled;
    $('ah-cdn').value = ah.cdn_domain || '';
    $('ah-msg').textContent = '';
    $('ah-msg').className = '';
    $('ah-error').textContent = '';

    const standbySel = $('ah-standby-foreign');
    if (standbySel) {
      const primaryID = ah.primary_foreign_id || (!ah.on_standby && t && t.origin && t.origin.server_id) || '';
      const edgeID = (t && t.edge && t.edge.server_id) || '';
      const foreignList = (serversCache || []).filter((s) => s.group === 'foreign' && s.id !== primaryID && s.id !== edgeID);
      const opts = [h('option', { value: '' }, '— None (Same Foreign Server Only) —')];
      for (const s of foreignList) {
        opts.push(h('option', { value: s.id }, `${s.name || s.address} (${s.address}${s.online ? ' · Online' : ' · Offline'})`));
      }
      if (ah.standby_foreign_id && !foreignList.some((s) => s.id === ah.standby_foreign_id)) {
        opts.push(h('option', { value: ah.standby_foreign_id }, ah.standby_foreign_name || ah.standby_foreign_id));
      }
      standbySel.replaceChildren(...opts);
      standbySel.value = ah.standby_foreign_id || '';
    }

    const banner = $('ah-status-banner');
    if (banner) {
      let stateText = ah.enabled
        ? 'Active — Monitoring tunnel health every 20 seconds.'
        : 'Disabled — Enable below so PortBridge automatically benchmarks and switches modes if this tunnel gets blocked.';
      if (ah.on_standby) {
        const sbName = ah.standby_foreign_name || ah.standby_foreign_id || 'Backup Foreign';
        const prName = ah.primary_foreign_name || ah.primary_foreign_id || 'Primary Foreign';
        stateText = `HA Failover Active — Currently running on Backup Foreign "${sbName}" and watching Primary "${prName}" for automatic failback.`;
      } else if (ah.standby_foreign_id) {
        stateText += ` Server-Level HA Backup: ${ah.standby_foreign_name || ah.standby_foreign_id}.`;
      }
      if (ah.last_note) {
        stateText += ` Latest status: ${ah.last_note}`;
      }
      if (ah.last_heal) {
        stateText += ` (Last failover: ${ago(ah.last_heal)})`;
      }
      banner.textContent = stateText;
    }

    const histBox = $('ah-history');
    const history = ah.history || [];
    if (!history.length) {
      histBox.replaceChildren(h('p', { class: 'muted small' }, 'No automatic or manual mode switches recorded for this tunnel yet.'));
    } else {
      histBox.replaceChildren(...history.map((ev) => {
        const cls = ev.success ? 'ok' : 'bad';
        const title = ev.success
          ? `Switched: ${ev.from_desc || 'Previous'} → ${ev.to_desc || ev.candidate}`
          : `Failover attempt failed (${ev.from_desc || 'Tunnel'})`;
        const sub = ev.success
          ? `Score ${ev.score}/100 · Reason: ${ev.reason || 'blocked'} · ${ago(ev.at)}`
          : `${ev.error || 'Could not switch'} · Reason: ${ev.reason || 'blocked'} · ${ago(ev.at)}`;
        return h('div', { class: 'diag-card' },
          h('div', { class: 'diag-card-head' },
            h('span', { class: 'state ' + cls }, ev.success ? 'Switched' : 'Failed'),
            h('strong', null, title)),
          h('p', { class: 'muted small' }, sub));
      }));
    }
  }

  function openTunnelAutoHeal(t) {
    autoHealTunnel = t;
    renderAutoHealModal(t);
    openDialog($('autoheal-dialog'));
    $('ah-enabled').focus();
  }

  if ($('ah-close')) {
    $('ah-close').addEventListener('click', () => $('autoheal-dialog').close());
  }

  if ($('autoheal-form')) {
    $('autoheal-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!autoHealTunnel) return;
      const btn = $('ah-save');
      btn.disabled = true;
      $('ah-error').textContent = '';
      $('ah-msg').textContent = '';
      try {
        const enabled = $('ah-enabled').checked;
        const cdnDomain = $('ah-cdn').value.trim();
        const standbyForeign = $('ah-standby-foreign') ? $('ah-standby-foreign').value : '';
        await api('POST', '/api/tunnels/autoheal', {
          name: autoHealTunnel.name,
          edge: autoHealTunnel.edge ? autoHealTunnel.edge.server_id : '',
          enabled,
          cdn_domain: cdnDomain,
          standby_foreign_id: standbyForeign,
        });
        const okMsg = enabled
          ? (standbyForeign
              ? 'Auto-Heal & Server-Level HA enabled. This tunnel will automatically switch modes or fail over to your Backup Foreign server if needed.'
              : 'Auto-Heal enabled. This tunnel will now automatically benchmark and switch modes if it gets blocked.')
          : 'Auto-Heal disabled for this tunnel.';
        $('ah-msg').className = 'good';
        $('ah-msg').textContent = okMsg;
        lastTunnels = '';
        await refresh();
        const wantEdge = autoHealTunnel.edge ? autoHealTunnel.edge.server_id : '';
        const updated = tunnelsCache.find((x) => x.name === autoHealTunnel.name &&
          (x.edge ? x.edge.server_id : '') === wantEdge);
        if (updated) {
          autoHealTunnel = updated;
          renderAutoHealModal(updated);
          $('ah-msg').className = 'good';
          $('ah-msg').textContent = okMsg;
        }
      } catch (e) {
        $('ah-error').textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($('ah-trigger-btn')) {
    $('ah-trigger-btn').addEventListener('click', async () => {
      if (!autoHealTunnel) return;
      const t = autoHealTunnel;
      const edge = t.edge ? t.edge.server_id : '';
      const origin = t.origin ? t.origin.server_id : '';
      const cdnDomain = $('ah-cdn').value.trim();
      const btn = $('ah-trigger-btn');
      btn.disabled = true;
      $('ah-error').textContent = '';
      try {
        const standbyForeign = $('ah-standby-foreign') ? $('ah-standby-foreign').value : '';
        if ($('ah-enabled').checked || cdnDomain || standbyForeign) {
          await api('POST', '/api/tunnels/autoheal', {
            name: t.name,
            edge,
            enabled: $('ah-enabled').checked,
            cdn_domain: cdnDomain,
            standby_foreign_id: standbyForeign,
          });
        }
        const res = await api('POST', '/api/tunnels/autoheal/trigger', {
          name: t.name,
          edge,
          origin,
          cdn_domain: cdnDomain,
        });
        $('autoheal-dialog').close();
        followJob(
          res.job,
          `Smart Failover: ${t.name}`,
          `Tunnel "${t.name}" has been switched to the best working mode.`,
          `Could not switch tunnel "${t.name}":`
        );
      } catch (e) {
        $('ah-error').textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    });
  }

  const portList = /^\s*\d{1,5}(\s*,\s*\d{1,5})*\s*$/;

  if ($('tn-scan-cdn')) {
    $('tn-scan-cdn').addEventListener('click', () => {
      const r = tunnelRequest();
      scanCDNPorts(r.relay, r.foreign, r.mode || 'reverse', currentModalOwnTunnelTag(), $('tn-ports-result'), $('tn-linkport'));
    });
  }

  $('tn-check').addEventListener('click', async () => {
    const r = tunnelRequest();
    const out = $('tn-ports-result');
    const users = r.user_ports || r.service_ports;
    if (!portList.test(r.service_ports) || !portList.test(users) || !r.link_port) {
      out.replaceChildren(h('li', { class: 'bad' }, 'Enter the Inbound Port(s) and Tunnel Bridge Port first.'));
      return;
    }
    out.replaceChildren(h('li', null, 'Checking ports on both servers...'));
    const bridgePorts = (r.twin_path && !r.port_hop && r.link_port < 65535)
      ? `${r.link_port},${r.link_port + 1}`
      : String(r.link_port);
    const relayPorts = users + ((r.mode === 'reverse' || r.asymmetric) ? ',' + bridgePorts : '');
    const foreignPorts = r.service_ports + (r.mode === 'direct' ? ',' + bridgePorts : '');
    const isBridgePort = (port) => port === r.link_port || (r.twin_path && !r.port_hop && port === r.link_port + 1);
    const ownTag = currentModalOwnTunnelTag();
    const hasRouteCfg = r.forward_proto === 'tcp' && !!(r.route_hosts || r.route_default);
    const describe = async (server, list, role) => {
      const s = serverById(server);
      try {
        const res = await api('POST', '/api/ports', { server, ports: list });
        return res.ports.map((p) => {
          let what = 'User listen port';
          if (isBridgePort(p.port) && ((role === 'relay' && (r.mode === 'reverse' || r.asymmetric)) || (role === 'foreign' && r.mode === 'direct'))) what = 'Tunnel bridge port';
          else if (role === 'foreign') what = 'Inbound port';
          const isSelf = portOwnedByTunnel(p, ownTag, what === 'User listen port');
          const by = p.by ? ` (${p.by.replace(/^PortBridge /, '')})` : '';
          let cls = 'good', text;
          if (what === 'Inbound port') {
            text = p.state === 'free' ? 'no service is listening on this port yet (is your X-UI / inbound running?)' : `active service listening${by} (ready)`;
            if (p.state === 'free') cls = 'warn';
            if (/^PortBridge tunnel/.test(p.by || '') && !isSelf) { cls = 'bad'; text = `already used by ${p.by.replace(/^PortBridge /, '')}`; }
          } else if (what === 'User listen port' && p.shared && !isSelf) {
            if (r.forward_proto !== 'tcp') {
              text = `shared SNI/Host port${by} — cannot share with UDP forwarding`;
              cls = 'bad';
            } else if (hasRouteCfg) {
              const hostsNote = p.shared_hosts && p.shared_hosts.length ? ` [routed: ${p.shared_hosts.join(', ')}]` : '';
              text = `sharable via SNI/Host router${by}${hostsNote}`;
              cls = 'good';
            } else {
              text = `shared SNI/Host port${by} — enter SNI / Host Routing Domain(s) above to share this port`;
              cls = 'warn';
            }
          } else if (isSelf || p.state === 'free') {
            text = isSelf ? `currently used by this tunnel "${r.name}" (will be kept)` : 'available (free)';
            cls = 'good';
          } else {
            text = `${p.state}${by}`;
            cls = 'bad';
          }
          return h('li', { class: cls }, `${s ? s.name : server} — ${what} ${p.port}: ${text}`);
        });
      } catch (e) {
        return [h('li', { class: 'warn' }, `${s ? s.name : server}: could not check ports (${e.message})`)];
      }
    };
    const [a, b] = await Promise.all([describe(r.relay, relayPorts, 'relay'), describe(r.foreign, foreignPorts, 'foreign')]);
    out.replaceChildren(...a, ...b);
  });

  $('tunnel-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const err = $('tn-error');
    err.textContent = '';
    const r = tunnelRequest();
    const isSwitch = tunnelModalMode.kind === 'switch';
    const fail = (msg, el) => { err.textContent = msg; if (el && !el.disabled) el.focus(); };
    if (!/^[A-Za-z0-9_-]{1,40}$/.test(r.name)) return fail('Enter a valid tunnel name (letters, numbers, dash or underscore, up to 40 characters).', $('tn-name'));
    if (!r.relay || !r.foreign) return fail('Select both a Relay server and a Foreign server.', $('tn-relay'));
    if (!portList.test(r.service_ports)) return fail('Enter the Foreign Inbound Port(s), separated by commas.', $('tn-service'));
    if (r.user_ports && !portList.test(r.user_ports)) return fail('Enter the Relay User Listen Port(s) separated by commas, or leave empty to match Inbound Port(s).', $('tn-users'));
    if (r.user_ports && r.user_ports.split(',').length !== r.service_ports.split(',').length) {
      return fail('The number of User Listen Ports must match the number of Inbound Ports.', $('tn-users'));
    }
    if (!(r.link_port >= 1 && r.link_port <= 65535)) return fail('Tunnel Bridge Port must be between 1 and 65535.', $('tn-linkport'));
    if (['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'asymmetric-cdn', 'grpc-cdn'].includes(r.link) && !r.domain) return fail('Enter your CDN domain.', $('tn-domain'));
    if (!r.shared && !(r.pool >= 1 && r.pool <= 10000)) return fail('Connection Pool Size must be between 1 and 10000.', $('tn-pool'));
    if (r.shared && !(r.shared_links >= 1 && r.shared_links <= 16)) return fail('Number of shared Mux connections must be between 1 and 16.', $('tn-links-n'));
    if (!(r.max_conn >= 1 && r.max_conn <= 100000)) return fail('Max Concurrent User Sessions must be between 1 and 100000.', $('tn-max-conn'));
    if (!(r.max_per_ip >= 0 && r.max_per_ip <= 100000)) return fail('Max Concurrent Sessions per Client IP must be between 0 and 100000.', $('tn-max-per-ip'));
    if (!(r.rate_per_ip >= 0 && r.rate_per_ip <= 100000)) return fail('Max New Connections/sec per Client IP must be between 0 and 100000.', $('tn-rate-per-ip'));
    const btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const endpoint = isSwitch ? '/api/tunnels/switch' : '/api/tunnels';
      const res = await api('POST', endpoint, r);
      followTunnelJob(res.job, r.name, isSwitch);
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
    }
  });

  function followTunnelJob(id, name, isSwitch) {
    if ($('tunnel-dialog') && $('tunnel-dialog').open) $('tunnel-dialog').close();
    const title = isSwitch ? `Switching Mode: ${name}` : `Creating Tunnel "${name}"`;
    const sub = isSwitch ? 'Switching tunnel mode atomically…' : 'Configuring tunnel on both servers…';
    const gen = openActivityDock(title, sub);
    let curLines = [];
    const reopenTunnelForm = () => {
      $('tunnel-form').hidden = false;
      openDialog($('tunnel-dialog'));
      if (isSwitch && $('tn-probe-btn')) $('tn-probe-btn').focus();
      else $('tn-name').focus();
    };
    const poll = async () => {
      if (gen !== activityState.gen) return;
      let job;
      try {
        job = await api('GET', '/api/jobs/' + encodeURIComponent(id));
        if (gen !== activityState.gen) return;
      } catch (e) {
        if (gen !== activityState.gen) return;
        if (e.status === 401) return;
        finishActivityDock(false, curLines, e.message, [
          { label: 'Edit Tunnel Settings', primary: true, onClick: reopenTunnelForm },
        ]);
        return;
      }
      curLines = job.lines || [];
      if (!job.done) {
        renderActivitySteps(curLines, 'running');
        setTimeout(poll, 1000);
        return;
      }
      if (job.error) {
        const prefix = isSwitch ? 'Could not switch tunnel mode. ' : 'Tunnel creation failed. ';
        finishActivityDock(false, curLines, prefix + sentence(job.error), [
          { label: 'Edit Tunnel Settings', primary: true, onClick: reopenTunnelForm },
        ]);
      } else {
        const okMsg = isSwitch
          ? `Tunnel "${name}" switched to the new mode and is running on both servers.`
          : `Tunnel "${name}" is active on both servers.`;
        finishActivityDock(true, curLines, okMsg, []);
        if (!isSwitch) $('tn-name').value = '';
      }
      lastTunnels = lastServers = '';
      refresh();
    };
    poll();
  }

  // ---------------------------------------------------------------- updates

  async function loadUpdates() {
    try {
      updatesCache = await api('GET', '/api/updates');
    } catch (e) {
      if (e.status === 401) throw e;
      return;
    }
    renderUpdates();
  }

  function renderUpdates() {
    const u = updatesCache;
    if (!u) return;
    let text = '';
    if (u.panel_older) {
      text = `PortBridge ${u.latest} is available (this panel is on ${u.panel}`;
      text += u.older ? `, and ${plural(u.older, 'server is', 'servers are')} on an older release).` : ').';
    } else if (u.older) {
      text = `${plural(u.older, 'server is', 'servers are')} running an older PortBridge version than this panel (${u.panel}).`;
    }
    if (u.note) text = sentence(u.note) + (text ? ' ' + text : '');
    $('update-banner').hidden = !text && !u.running;
    $('update-text').textContent = u.running ? 'A software update is currently in progress.' : text;
    for (const b of document.querySelectorAll('.update-all')) b.hidden = u.running || (!u.panel_older && !u.older);
    for (const b of document.querySelectorAll('.update-progress')) b.hidden = !u.job;

    const rows = [];
    const row = (k, v) => rows.push(h('dt', null, k), h('dd', null, v));
    row('Panel Version', u.panel);
    row('Latest Release', u.latest ? u.latest + (u.checked ? ` (checked ${ago(u.checked)})` : '') : (u.check_error ? sentence(u.check_error) : 'Not checked yet'));
    for (const s of u.servers || []) {
      const words = { current: 'Up to date', older: 'Update available', newer: 'Newer than panel', unknown: 'Unknown' }[s.state] || s.state;
      row(s.name, `${s.version || '—'} — ${words}${s.needs_ssh ? ' (needs one-time SSH upgrade)' : ''}`);
    }
    $('update-info').replaceChildren(...rows);
  }

  for (const b of document.querySelectorAll('.update-all')) {
    b.addEventListener('click', () => {
      const u = updatesCache || {};
      const self = u.panel_older
        ? ` After the other servers are updated, this panel host will also update to ${u.latest} and restart briefly without logging you out.`
        : '';
      openConfirm('Update all servers?',
        `Each server will be updated one by one while you stay in the panel, and its tunnels will restart for a few seconds.${self}`,
        'Update All Servers',
        async () => {
          const res = await api('POST', '/api/updates');
          $('confirm-dialog').close();
          followJob(res.job, 'Updating Servers', 'Done: all servers are up to date.', 'Some servers could not be updated.');
        });
    });
  }
  for (const b of document.querySelectorAll('.update-progress')) {
    b.addEventListener('click', () => {
      if (updatesCache && updatesCache.job) followJob(updatesCache.job, 'Updating Servers', 'Done: all servers are up to date.', 'Some servers could not be updated.');
    });
  }
  $('update-check').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {
      updatesCache = await api('POST', '/api/updates/check');
      renderUpdates();
    } catch (e) {
      setStatus(e.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------------- backup & restore

  let pendingBackupJSON = '';

  async function downloadBackup(ev) {
    const btn = ev ? ev.currentTarget : $('backup-download-btn');
    const origLabel = btn ? btn.textContent : 'Download Full Backup (.json)';
    if (btn) {
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Creating Backup…';
    }
    if ($('backup-loading-wrap')) $('backup-loading-wrap').hidden = false;
    if ($('backup-msg')) {
      $('backup-msg').textContent = '';
      $('backup-msg').className = '';
    }
    if ($('backup-err')) $('backup-err').textContent = '';
    try {
      const passphrase = $('backup-pass') ? $('backup-pass').value.trim() : '';
      let allowUnencrypted = false;
      if (!passphrase) {
        allowUnencrypted = confirm(
          'Download an UNENCRYPTED backup?\n\n' +
          'It will contain every server\'s access token, your Cloudflare API ' +
          'tokens and the panel\'s private key in plain text. Anyone who gets ' +
          'the file can control your servers.\n\n' +
          'Set a backup password to encrypt it instead, or press OK to download ' +
          'it unencrypted anyway.');
        if (!allowUnencrypted) {
          throw new Error('Backup cancelled. Set a password to encrypt it, or confirm the unencrypted download.');
        }
      }
      const res = await api('POST', '/api/backup/create', { passphrase, allow_unencrypted: allowUnencrypted });
      const text = JSON.stringify(res.backup, null, 2) + '\n';
      const blob = new Blob([text], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename || 'portbridge-backup.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      const note = passphrase
        ? `Encrypted backup downloaded (${res.filename}). Keep your backup password safe.`
        : `Full panel backup downloaded (${res.filename}).`;
      if ($('backup-msg')) {
        $('backup-msg').textContent = note;
        $('backup-msg').className = 'good';
      }
      setStatus(note);
    } catch (e) {
      if ($('backup-err')) $('backup-err').textContent = e.message;
      setStatus(e.message, true);
    } finally {
      if ($('backup-loading-wrap')) $('backup-loading-wrap').hidden = true;
      if (btn) {
        btn.classList.remove('is-loading');
        btn.disabled = false;
        btn.textContent = origLabel;
      }
    }
  }

  if ($('backup-download-btn')) $('backup-download-btn').addEventListener('click', downloadBackup);

  function openRestoreDialog() {
    pendingBackupJSON = '';
    if ($('restore-file')) $('restore-file').value = '';
    if ($('restore-pass')) $('restore-pass').value = '';
    if ($('restore-pass-wrap')) $('restore-pass-wrap').hidden = true;
    if ($('restore-preview-wrap')) $('restore-preview-wrap').hidden = true;
    if ($('restore-loading-wrap')) $('restore-loading-wrap').hidden = true;
    if ($('restore-result-wrap')) {
      $('restore-result-wrap').hidden = true;
      $('restore-result-wrap').replaceChildren();
    }
    if ($('restore-error')) $('restore-error').textContent = '';
    if ($('restore-submit')) {
      $('restore-submit').classList.remove('is-loading');
      $('restore-submit').disabled = true;
      $('restore-submit').hidden = false;
      $('restore-submit').textContent = 'Restore Backup Now';
    }
    if ($('restore-close')) $('restore-close').disabled = false;
    setRadio('restore-mode', 'merge');
    if ($('restore-redeploy-remote')) $('restore-redeploy-remote').checked = true;
    if ($('restore-panel-identity')) $('restore-panel-identity').checked = true;
    if ($('restore-credentials')) $('restore-credentials').checked = false;
    syncChoiceCards($('restore-dialog'));
    $('restore-dialog').showModal();
  }

  if ($('backup-open-restore-btn')) $('backup-open-restore-btn').addEventListener('click', openRestoreDialog);
  if ($('restore-close')) $('restore-close').addEventListener('click', () => $('restore-dialog').close());

  async function inspectCurrentBackup() {
    if (!pendingBackupJSON) return;
    if ($('restore-error')) $('restore-error').textContent = '';
    if ($('restore-result-wrap')) $('restore-result-wrap').hidden = true;
    if ($('restore-loading-text')) $('restore-loading-text').textContent = 'Reading and inspecting backup file…';
    if ($('restore-loading-wrap')) $('restore-loading-wrap').hidden = false;
    const unlockBtn = $('restore-unlock-btn');
    if (unlockBtn) {
      unlockBtn.disabled = true;
      unlockBtn.classList.add('is-loading');
    }
    const passphrase = $('restore-pass') ? $('restore-pass').value.trim() : '';
    try {
      const rep = await api('POST', '/api/backup/inspect', {
        backup_json: pendingBackupJSON,
        passphrase,
      });
      if (rep.needs_passphrase) {
        $('restore-pass-wrap').hidden = false;
        $('restore-preview-wrap').hidden = true;
        $('restore-submit').disabled = true;
        $('restore-pass').focus();
        return;
      }
      $('restore-pass-wrap').hidden = !rep.encrypted;
      renderRestorePreview(rep);
    } catch (e) {
      $('restore-preview-wrap').hidden = true;
      $('restore-submit').disabled = true;
      $('restore-error').textContent = e.message;
    } finally {
      if ($('restore-loading-wrap')) $('restore-loading-wrap').hidden = true;
      if (unlockBtn) {
        unlockBtn.classList.remove('is-loading');
        unlockBtn.disabled = false;
      }
    }
  }

  function renderRestorePreview(rep) {
    const sum = $('restore-summary');
    sum.replaceChildren();

    const hostBadge = rep.same_server
      ? h('span', { class: 'state ok' }, 'Same Server')
      : h('span', { class: 'state warn' }, 'Different Server (Migration)');
    const srcIPs = (rep.source_ipv4 || []).concat(rep.source_ipv6 || []).join(', ') || '—';
    const curIPs = (rep.current_ipv4 || []).concat(rep.current_ipv6 || []).join(', ') || '—';

    sum.append(
      h('div', { class: 'diag-item' },
        h('div', { class: 'diag-top' }, h('strong', null, 'Backup Source Panel'), hostBadge),
        h('p', { class: 'muted small' }, `Source: ${rep.source_name || 'Panel'} (${srcIPs})${rep.source_group ? ' · Role: ' + rep.source_group.toUpperCase() : ''}`),
        h('p', { class: 'muted small' }, `This server: ${curIPs} · Created: ${rep.created_at ? rep.created_at.replace('T', ' ').replace('Z', ' UTC') : '—'}`)),
      h('div', { class: 'diag-item' },
        h('div', { class: 'diag-top' },
          h('strong', null, 'Servers & Tunnels in Backup'),
          h('span', { class: 'state ok' }, `${rep.server_count} server(s) · ${rep.paired_tunnel_count} tunnel(s)`)),
        h('p', { class: 'muted small' }, rep.server_names && rep.server_names.length
          ? `Managed servers: ${rep.server_names.join(', ')}`
          : 'No remote servers in backup (only this panel server).'),
        h('p', { class: 'muted small' }, rep.paired_tunnel_names && rep.paired_tunnel_names.length
          ? `Tunnels: ${rep.paired_tunnel_names.join(', ')} (${rep.local_tunnel_count} hosted locally on panel server)`
          : 'No tunnels recorded in backup.'),
        h('p', { class: 'muted small' }, `Cloudflare tokens: ${rep.cf_account_count} · Auto-Heal rules: ${rep.auto_heal_count}`))
    );

    const notesBox = $('restore-notes');
    notesBox.replaceChildren();
    if (rep.migration_notes && rep.migration_notes.length) {
      notesBox.hidden = false;
      const ul = h('ul', { class: 'mig-notes-list' });
      for (const n of rep.migration_notes) {
        ul.append(h('li', null, n));
      }
      notesBox.append(h('strong', null, rep.same_server ? 'Restore Check:' : 'Important Server Migration Guidance:'), ul);
    } else {
      notesBox.hidden = true;
    }

    const localBox = $('restore-local-box');
    if (rep.local_tunnel_count > 0) {
      localBox.hidden = false;
      $('restore-local-lead').textContent =
        `This backup includes ${rep.local_tunnel_count} tunnel(s) (${(rep.local_tunnel_names || []).join(', ')}) that were running directly on the panel server itself:`;
      $('restore-local-restore-card').hidden = !rep.same_server;
      $('restore-local-migrate-card').hidden = rep.same_server;
      setRadio('restore-local-action', rep.same_server ? 'restore' : 'skip');
    } else {
      localBox.hidden = true;
    }

    $('restore-preview-wrap').hidden = false;
    $('restore-submit').disabled = false;
    syncChoiceCards($('restore-dialog'));
  }

  if ($('restore-file')) {
    $('restore-file').addEventListener('change', async (ev) => {
      const f = ev.target.files && ev.target.files[0];
      if (!f) return;
      try {
        pendingBackupJSON = await f.text();
        await inspectCurrentBackup();
      } catch (e) {
        $('restore-error').textContent = 'Could not read backup file.';
      }
    });
  }

  if ($('restore-unlock-btn')) {
    $('restore-unlock-btn').addEventListener('click', inspectCurrentBackup);
  }

  if ($('restore-form')) {
    $('restore-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!pendingBackupJSON) return;
      const btn = $('restore-submit');
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = 'Restoring Backup…';
      if ($('restore-close')) $('restore-close').disabled = true;
      $('restore-error').textContent = '';
      if ($('restore-result-wrap')) $('restore-result-wrap').hidden = true;
      if ($('restore-loading-text')) {
        $('restore-loading-text').textContent = 'Restoring servers, tokens, Auto-Heal rules, re-seeding agent connections, and verifying tunnels… Please wait.';
      }
      if ($('restore-loading-wrap')) {
        $('restore-loading-wrap').hidden = false;
      }
      let restored = false;
      try {
        const options = {
          passphrase: $('restore-pass') ? $('restore-pass').value.trim() : '',
          mode: radio('restore-mode') || 'merge',
          restore_credentials: $('restore-credentials') ? $('restore-credentials').checked : false,
          restore_panel_identity: $('restore-panel-identity') ? $('restore-panel-identity').checked : true,
          local_tunnels_action: !$('restore-local-box').hidden ? (radio('restore-local-action') || 'skip') : '',
          redeploy_remote_tunnels: $('restore-redeploy-remote') ? $('restore-redeploy-remote').checked : false,
        };
        const resp = await api('POST', '/api/backup/restore', {
          backup_json: pendingBackupJSON,
          options,
        });
        if (resp.csrf) {
          csrf = resp.csrf;
        }
        if (resp.user && $('acc-user')) {
          $('acc-user').value = resp.user;
        }
        const r = resp.result || {};
        const wrap = $('restore-result-wrap');
        wrap.replaceChildren();
        wrap.hidden = false;
        wrap.append(
          h('p', { class: 'good' },
            `Restore complete: ${r.servers_restored || 0} server(s), ${r.cf_accounts_restored || 0} Cloudflare token(s), ${r.auto_heal_restored || 0} Auto-Heal rule(s), ${r.local_tunnels_restored || 0} local tunnel(s), and ${r.remote_tunnels_joined || 0} remote tunnel endpoint(s) restored${r.remote_peers_updated ? ` (${r.remote_peers_updated} remote peer(s) updated to this server's IP)` : ''}.`)
        );
        if (r.actions_needed && r.actions_needed.length) {
          const ul = h('ul', { class: 'mig-notes-list' });
          for (const a of r.actions_needed) ul.append(h('li', null, a));
          wrap.append(h('strong', null, 'Next Steps for Your Setup:'), ul);
        }
        if (r.warnings && r.warnings.length) {
          const ul = h('ul', { class: 'mig-notes-list' });
          for (const w of r.warnings) ul.append(h('li', null, w));
          wrap.append(h('strong', null, 'Warnings:'), ul);
        }
        if ($('restore-loading-wrap')) $('restore-loading-wrap').hidden = true;
        lastServers = lastTunnels = '';
        await refresh();
        await loadSettings();
        setStatus('Backup restored successfully.');
        restored = true;
      } catch (e) {
        $('restore-error').textContent = e.message;
      } finally {
        if ($('restore-loading-wrap')) $('restore-loading-wrap').hidden = true;
        if ($('restore-close')) $('restore-close').disabled = false;
        btn.classList.remove('is-loading');
        // A finished restore is not offered again from the same window: running
        // it twice re-seeds and redeploys everything a second time. Opening the
        // dialog afresh starts over.
        btn.disabled = restored;
        btn.textContent = restored ? 'Restore complete' : 'Restore Backup Now';
      }
    });
  }

  for (const el of document.querySelectorAll('#restore-dialog input[type="radio"]')) {
    el.addEventListener('change', () => syncChoiceCards($('restore-dialog')));
  }

  // --------------------------------------------------------- website bridges

  const DEFAULT_IRAN_DOMAINS = '.ir, shaparak.ir, zarinpal.com, kavenegar.com, melipayamak.com, sms.ir, farazsms.com, ippanel.com, payping.ir, zibal.ir, idpay.ir, nextpay.org, vandar.io, jibit.ir, asanpardakht.com, sadadpsp.ir, behpardakht.com, sep.ir, pep.co.ir, sizpay.ir, parsiangp.com';
  const DEFAULT_BYPASS_DOMAINS = 'telegram.org, api.telegram.org, t.me, wordpress.org, api.wordpress.org, github.com, googleapis.com, gstatic.com, cloudflare.com, stripe.com, paypal.com';

  let wbMode = 'create';
  let editingWebsiteBridge = null;
  let activeOutboundTestTarget = null;

  function renderWebsiteBridges(list) {
    const box = $('website-list');
    if (!box) return;
    if (!list.length) {
      box.replaceChildren(
        h('div', { class: 'card empty-card' },
          h('h3', null, 'No Website Bridges Configured Yet'),
          h('p', { class: 'muted' },
            'Host WordPress, WooCommerce, CyberPanel, LiteSpeed Enterprise, or Nginx websites on a fast Foreign VPS while giving visitors and Iranian payment/SMS gateways a public Iran VPS IP — without blocking Telegram or international APIs.'),
          h('div', { class: 'actions left' },
            h('button', { type: 'button', class: 'primary', onclick: () => openNewWebsiteBridge() }, '+ New Website Bridge'))));
      return;
    }
    box.replaceChildren(...list.map(websiteCard));
  }

  function websiteCard(t) {
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const any = ei || oi || {};
    const reverse = any.mode === 'reverse';
    const shortLink = shortLinkLabel(any);
    const linkPort = (ei && ei.link_port) || (oi && oi.link_port) || 0;
    const userPorts = ei && ei.user_ports && ei.user_ports.length ? ei.user_ports : (oi ? oi.service_ports : [80, 443]);
    const servicePorts = (oi && oi.service_ports && oi.service_ports.length) ? oi.service_ports : userPorts;
    const live = (ei && ei.live) || (oi && oi.live) || null;

    const tfWidgets = buildTunnelTrafficWidgets(t, live);
    let overall = ['ok', 'Running'];
    const halves = [e, o].filter(Boolean);
    if (halves.some((x) => !x.info.running)) overall = tfWidgets.pausedByQuota ? ['warn', 'Paused (Quota)'] : ['bad', 'Stopped'];
    else if (live && live.path_state === 'blocked') overall = ['bad', 'Blocked'];
    else if (halves.some((x) => x.info.problem)) overall = ['warn', 'Warning'];
    else if (live && live.path_state === 'degraded') overall = ['warn', 'Degraded'];
    else if (!e || !o) overall = ['unknown', 'Unpaired'];

    const relayName = e ? (e.server_name || e.address) : (oi && oi.peer_ip ? oi.peer_ip : 'Not in panel');
    const foreignName = o ? (o.server_name || o.address) : (ei && ei.peer_ip ? ei.peer_ip : 'Not in panel');
    const relayAddr = e && e.address ? e.address : (oi && oi.peer_ip ? oi.peer_ip : '—');
    const foreignAddr = o && o.address ? o.address : (ei && ei.peer_ip ? ei.peer_ip : '—');
    const mainPort = ports(userPorts || servicePorts) || '80, 443';
    const domains = (ei && ei.website_domains) || (oi && oi.website_domains) || '';
    const outboundOn = !!((ei && ei.outbound_proxy) || (oi && oi.outbound_proxy));
    const outboundPort = (oi && oi.outbound_proxy_port) || (ei && ei.outbound_proxy_port) || 18080;
    const outboundMode = (oi && oi.outbound_proxy_mode) || (ei && ei.outbound_proxy_mode) || 'split';
    const pp = (ei && ei.proxy_protocol) || (oi && oi.proxy_protocol) || 'off';

    const edgeLive = ei && ei.live ? ei.live : null;
    const uniqueUsers = (edgeLive && typeof edgeLive.active_users === 'number')
      ? (Number(edgeLive.active_users) || 0)
      : (live && typeof live.active_users === 'number' ? (Number(live.active_users) || 0) : 0);
    const activeConns = live ? (Number(live.active_sessions) || 0) : 0;
    const visitorBadgeText = `${uniqueUsers} ${uniqueUsers === 1 ? 'visitor' : 'visitors'} · ${activeConns} ${activeConns === 1 ? 'req' : 'reqs'}`;

    const tunKey = `wb:${t.name}:${e ? e.server_id : ''}:${o ? o.server_id : ''}`;
    const headingId = 'wb-head-' + t.name + (e ? e.server_id : '') + (o ? o.server_id : '');
    const isOpen = expandedTunnels.has(tunKey);

    const proxySummary = outboundOn
      ? `127.0.0.1:${outboundPort} (${outboundMode === 'all' ? 'All via Iran' : 'Smart Split'})`
      : 'Disabled';

    const detailsGrid = h('div', { class: 'tunnel-details-grid' },
      h('div', { class: 'detail-item detail-relay' },
        h('span', { class: 'detail-label' }, 'Iran Entry Server (Public Website IP)'),
        h('span', { class: 'detail-primary' }, `${relayName} (${relayAddr})`),
        h('span', { class: 'detail-sub mono' }, `Visitors & Bank Callbacks → :${mainPort}`)),
      h('div', { class: 'detail-item detail-foreign' },
        h('span', { class: 'detail-label' }, 'Foreign Hosting Server (LiteSpeed / WordPress)'),
        h('span', { class: 'detail-primary' }, `${foreignName} (${foreignAddr})`),
        h('span', { class: 'detail-sub mono' }, `Web Server :${ports(servicePorts) || '80, 443'} · Real Visitor IP: ${pp !== 'off' ? 'PROXY ' + pp : 'Off'}`)),
      h('div', { class: 'detail-item' },
        h('span', { class: 'detail-label' }, 'Smart Outbound Proxy (Banks / SMS / Telegram)'),
        h('span', { class: 'detail-primary mono' }, proxySummary),
        h('span', { class: 'detail-sub' }, outboundOn
          ? (outboundMode === 'all'
              ? 'All proxy requests exit via Iran IP except Direct Bypass list (Telegram)'
              : '.ir & Iranian Banks/SMS → Iran IP · Telegram & International → Direct Foreign IP')
          : 'Enable in Edit to route Iranian bank/SMS calls via Iran IP')),
      h('div', { class: 'detail-item' },
        h('span', { class: 'detail-label' }, 'Website Domains & Multiplexed Link'),
        h('span', { class: 'detail-primary' }, domains || 'All SNI / Host domains on web ports'),
        h('span', { class: 'detail-sub' }, `${reverse ? 'Reverse' : 'Direct'} · ${shortLink} (:${linkPort}) · ${live ? `${live.links || 0}/${live.link_target || any.mux_links || 8} Mux trunks` : 'Shared Mux'}`)));

    const problems = halves.filter((x) => x.info.problem).map((x) => `${x.server_name}: ${sentence(x.info.problem)}`);
    if (live && live.path_note && live.path_state !== 'ok') problems.push(sentence(live.path_note));

    const bodyEl = h('div', {
      class: 'tunnel-body',
      hidden: !isOpen,
      'data-scroll-anchor': 'wb-body:' + tunKey,
    },
      detailsGrid,
      tfWidgets.stripEl,
      problems.map((p) => h('p', { class: 'problem' }, p)),
      t.stale ? h('p', { class: 'muted small' }, 'One of the servers cannot be reached right now, so these stats may be cached.') : null,
      websiteActions(t, halves));

    const ah = t.auto_heal || {};
    let ahBadge = null;
    if (ah.state === 'probing' || ah.state === 'switching') {
      ahBadge = h('span', { class: 'badge badge-autoheal is-healing' }, 'Auto-Healing…');
    } else if (ah.enabled) {
      ahBadge = h('span', { class: 'badge badge-autoheal is-on' }, 'Auto-Heal: ON');
    }

    const toggleBtn = h('button', {
      type: 'button',
      class: 'tunnel-summary',
      'aria-expanded': String(isOpen),
      'data-focus': `wb-toggle-${tunKey}`,
    },
      h('div', { class: 'tunnel-summary-left' },
        h('span', { class: 'state ' + overall[0] }, overall[1]),
        h('span', { class: 'tunnel-summary-name', id: headingId }, t.name),
        domains ? h('span', { class: 'badge badge-transport' }, domains) : null,
        h('span', { class: 'tunnel-summary-route' },
          `${relayName} ↔ ${foreignName}`,
          h('span', { class: 'tunnel-summary-port mono' }, `:${mainPort}`))),
      h('div', { class: 'tunnel-summary-right' },
        tfWidgets.rateBadge,
        ahBadge,
        tfWidgets.trafficBadge,
        outboundOn ? h('span', { class: 'badge badge-transport mono' }, `Proxy 127.0.0.1:${outboundPort}`) : null,
        live ? h('span', { class: 'badge badge-users' }, visitorBadgeText) : null,
        h('span', { class: 'tunnel-chevron', 'aria-hidden': 'true' }, '▾')));

    const card = h('article', {
      class: 'card tunnel' + (isOpen ? ' is-open' : ''),
      'aria-labelledby': headingId,
      'data-scroll-anchor': 'wb:' + tunKey,
    },
      toggleBtn,
      bodyEl);

    toggleBtn.addEventListener('click', () => {
      const nowOpen = !expandedTunnels.has(tunKey);
      if (nowOpen) expandedTunnels.add(tunKey);
      else expandedTunnels.delete(tunKey);
      card.classList.toggle('is-open', nowOpen);
      toggleBtn.setAttribute('aria-expanded', String(nowOpen));
      bodyEl.hidden = !nowOpen;
    });

    return card;
  }

  function websiteActions(t, halves) {
    const target = { name: t.name, edge: t.edge ? t.edge.server_id : '', origin: t.origin ? t.origin.server_id : '' };
    const key = `wb-${t.name}-${target.edge}-${target.origin}`;
    const allRunning = halves.length > 0 && halves.every((x) => x.info.running);
    const service = (action, doing) => async (ev) => {
      const btn = ev.currentTarget;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.classList.add('is-loading');
      btn.textContent = `${doing}…`;
      setStatus(`${doing} ${t.name}...`);
      try {
        const res = await api('POST', '/api/tunnels/service', { ...target, action });
        const bad = (res.results || []).filter((r) => !r.ok);
        setStatus(bad.length ? '' : `${t.name}: done.`);
        if (bad.length) showResults(`${t.name}: action incomplete`, res.results);
        lastTunnels = '';
        await refresh();
      } catch (e) {
        setStatus(e.message, true);
      } finally {
        btn.classList.remove('is-loading');
        btn.textContent = orig;
        btn.disabled = false;
      }
    };
    const ahOn = !!(t.auto_heal && t.auto_heal.enabled);
    return h('div', { class: 'actions left tunnel-actions', 'data-scroll-anchor': 'tun-act:' + key },
      h('button', {
        type: 'button',
        class: 'primary',
        'data-focus': key + '-wpsetup',
        onclick: () => openWPSetupDialog(t)
      }, 'WordPress & LiteSpeed Setup'),
      target.origin
        ? h('button', {
            type: 'button',
            'data-focus': key + '-outtest',
            onclick: () => openOutboundTestDialog(t, target)
          }, 'Test Outbound Routing')
        : null,
      target.edge && target.origin
        ? h('button', {
            type: 'button',
            'data-focus': key + '-switch',
            onclick: () => openSwitchTunnel(t)
          }, 'Switch Mode')
        : null,
      target.edge && target.origin
        ? h('button', {
            type: 'button',
            class: ahOn ? 'btn-autoheal is-on' : 'btn-autoheal',
            'data-focus': key + '-autoheal',
            onclick: () => openTunnelAutoHeal(t)
          }, ahOn ? 'Auto-Heal (ON)' : 'Auto-Heal & Failover')
        : null,
      target.edge ? h('button', { type: 'button', 'data-focus': key + '-edit', onclick: () => openEditWebsiteBridge(t) }, 'Edit') : null,
      h('button', { type: 'button', 'data-focus': key + '-traffic', onclick: () => openTunnelTraffic(t) }, 'Traffic & Quota'),
      h('button', { type: 'button', 'data-focus': key + '-diag', onclick: () => openTunnelDiag(t, target) }, 'Diagnose & Speed Test'),
      h('button', { type: 'button', 'data-focus': key + '-logs', onclick: () => openTunnelLogs(t, target) }, 'Logs'),
      h('button', { type: 'button', 'data-focus': key + '-restart', onclick: service('restart', 'Restarting') }, 'Restart'),
      allRunning
        ? h('button', { type: 'button', 'data-focus': key + '-stop', onclick: service('stop', 'Stopping') }, 'Stop')
        : h('button', { type: 'button', 'data-focus': key + '-start', onclick: service('start', 'Starting') }, 'Start'),
      h('button', { type: 'button', class: 'danger-text', 'data-focus': key + '-delete', onclick: () => confirmDeleteTunnel(t, target) }, 'Delete'));
  }

  const WB_CDN_LINKS = ['cdn', 'website-cdn-backup', 'xhttp-cdn', 'h3-cdn', 'grpc-cdn', 'asymmetric-cdn'];
  const WB_DIRECT_ONLY_LINKS = ['website-cdn-backup', 'asymmetric', 'asymmetric-cdn', 'cdn', 'xhttp-cdn', 'h3-cdn', 'grpc-cdn'];
  let wbLastProbeReport = null;
  let wbAppliedProbeID = '';
  let wbAppliedProbeText = '';
  let wbAppliedProbeWarn = false;

  function syncWebsiteDialogUI(changedBy) {
    const outOn = $('wb-outbound') ? $('wb-outbound').checked : true;
    if ($('wb-outbound-box')) $('wb-outbound-box').hidden = !outOn;
    if ($('wb-port-preview') && $('wb-proxy-port')) {
      $('wb-port-preview').textContent = $('wb-proxy-port').value || '18080';
    }
    if (wbMode === 'create' && $('wb-link')) {
      let mode = radio('wb-mode') || 'direct';
      let link = $('wb-link').value || 'website';
      if (changedBy === 'link' && WB_DIRECT_ONLY_LINKS.includes(link) && mode !== 'direct') {
        setRadio('wb-mode', 'direct');
        mode = 'direct';
      } else if (changedBy === 'mode' && mode === 'reverse' && WB_DIRECT_ONLY_LINKS.includes(link)) {
        $('wb-link').value = 'website';
        link = 'website';
      }
      const isCDN = WB_CDN_LINKS.includes(link);
      if ($('wb-cdn-wrap')) $('wb-cdn-wrap').hidden = !isCDN;
      const showSNI = ['website', 'split', 'sit', 'website-cdn-backup', 'xhttp', 'h3', 'asymmetric', 'grpc', 'sni-spoof', 'ip-spoof', 'http-header'].includes(link);
      if ($('wb-sni-wrap')) $('wb-sni-wrap').hidden = !showSNI;
      if ($('wb-sni')) {
        const curSNI = $('wb-sni').value.trim();
        const defaultSNIs = ['www.bing.com', 'www.google.com', 'challenges.cloudflare.com', ''];
        if (defaultSNIs.includes(curSNI)) {
          if (['sni-spoof', 'ip-spoof'].includes(link)) $('wb-sni').value = 'challenges.cloudflare.com';
          else if (['grpc', 'h3'].includes(link)) $('wb-sni').value = 'www.google.com';
          else $('wb-sni').value = 'www.bing.com';
        }
      }
      const v6ok = ['plain', 'http-header', 'website', 'split', 'sni-spoof', 'xhttp', 'h3', 'grpc', 'kcp', 'kcp-hop', 'webrtc', 'twin'].includes(link) &&
        hasIPv6(serverById($('wb-relay') && $('wb-relay').value)) &&
        hasIPv6(serverById($('wb-foreign') && $('wb-foreign').value));
      if ($('wb-ipv6-wrap')) $('wb-ipv6-wrap').hidden = !v6ok;
      if (!v6ok && $('wb-ipv6')) $('wb-ipv6').checked = false;

      if ($('wb-mux-links')) {
        const isRaw = ['icmp', 'faketcp', 'ip-spoof'].includes(link);
        const curLinks = Number($('wb-mux-links').value || 8);
        if (isRaw && curLinks > 2) $('wb-mux-links').value = '2';
        else if (!isRaw && curLinks <= 2) $('wb-mux-links').value = '8';
      }
    }
    syncChoiceCards($('website-dialog'));
  }

  function resetWebsiteProbeState() {
    wbLastProbeReport = null;
    wbAppliedProbeID = '';
    wbAppliedProbeText = '';
    wbAppliedProbeWarn = false;
    if ($('wb-probe-error')) $('wb-probe-error').textContent = '';
    if ($('wb-probe-live')) $('wb-probe-live').hidden = true;
    if ($('wb-probe-results')) {
      $('wb-probe-results').hidden = true;
      $('wb-probe-results').replaceChildren();
    }
    if ($('wb-probe-cfscan-msg')) $('wb-probe-cfscan-msg').textContent = '';
    if ($('wb-probe-cfscan-results')) {
      $('wb-probe-cfscan-results').hidden = true;
      $('wb-probe-cfscan-results').replaceChildren();
    }
    if ($('wb-cfscan-msg')) $('wb-cfscan-msg').textContent = '';
    if ($('wb-cfscan-results')) {
      $('wb-cfscan-results').hidden = true;
      $('wb-cfscan-results').replaceChildren();
    }
  }

  function renderWebsiteProbeResults(rep, isLive, activeIdx) {
    const box = $('wb-probe-results');
    if (!box) return;
    box.hidden = false;
    if (!isLive) wbLastProbeReport = rep;

    const kids = [];
    if (!isLive && rep.recommended) {
      const rec = rep.recommended;
      const recApplied = wbAppliedProbeID && (rec.id === wbAppliedProbeID || rec.label === wbAppliedProbeID);
      kids.push(h('div', { class: 'probe-rec-card' },
        h('div', { class: 'probe-rec-main' },
          h('div', { class: 'probe-rec-top' },
            h('span', { class: 'probe-score-pill' }, `★ Recommended · ${rec.score}/100`),
            h('strong', null, rec.label)),
          h('p', { class: 'probe-rec-summary' }, rec.summary || '')),
        h('button', {
          type: 'button',
          class: 'primary' + (recApplied ? ' is-applied' : ''),
          onclick: () => applyWebsiteProbeCandidate(rec)
        }, recApplied ? '✓ Applied' : 'Apply Recommended')));
    }
    if (!isLive && wbAppliedProbeText) {
      kids.push(h('p', {
        class: 'probe-applied-banner' + (wbAppliedProbeWarn ? ' warn' : ''),
        role: 'status',
      }, wbAppliedProbeText));
    }
    const rows = (rep.results || []).map((r, idx) => renderProbeRow(r, !!isLive, isLive && idx === activeIdx, applyWebsiteProbeCandidate, wbAppliedProbeID));
    if (rows.length) {
      kids.push(h('div', { class: 'probe-list' }, ...rows));
    }
    for (const note of rep.notes || []) {
      kids.push(h('p', { class: 'muted small' }, note));
    }
    box.replaceChildren(...kids);
  }

  async function applyWebsiteProbeCandidate(cand) {
    if (!cand) return;
    setRadio('wb-mode', cand.mode === 'reverse' ? 'reverse' : 'direct');
    const resolvedLink = cand.asymmetric
      ? (cand.cdn ? 'asymmetric-cdn' : 'asymmetric')
      : (cand.transport === 'webrtc'
          ? 'webrtc'
          : (cand.twin_path || cand.link === 'twin'
              ? 'twin'
              : (cand.ip_spoof
                  ? 'ip-spoof'
                  : (cand.port_hop
                      ? 'kcp-hop'
                      : (cand.anti_freeze
                          ? 'split'
                          : (cand.sni_spoof
                              ? 'sni-spoof'
                              : (cand.web_header ? 'http-header' : (cand.link || 'website'))))))));
    if ($('wb-link')) $('wb-link').value = resolvedLink;
    if ($('wb-ipv6')) $('wb-ipv6').checked = !!cand.ipv6;
    if ($('wb-sni')) {
      if (cand.spoof_sni) $('wb-sni').value = cand.spoof_sni;
      else if (cand.server_name && !cand.cdn) $('wb-sni').value = cand.server_name;
    }
    if (cand.domain) {
      if ($('wb-cdn-domain')) $('wb-cdn-domain').value = cand.domain;
      if ($('wb-probe-cdn')) $('wb-probe-cdn').value = cand.domain;
    }
    if (Array.isArray(cand.clean_ips) && cand.clean_ips.length) {
      const joined = cand.clean_ips.join(', ');
      if ($('wb-cleanips')) $('wb-cleanips').value = joined;
      if ($('wb-probe-cleanips')) $('wb-probe-cleanips').value = joined;
    }
    if ($('wb-mux-links')) {
      const isRaw = resolvedLink === 'icmp' || resolvedLink === 'faketcp' || resolvedLink === 'ip-spoof';
      $('wb-mux-links').value = isRaw ? '2' : '8';
    }
    syncWebsiteDialogUI('link');

    wbAppliedProbeID = cand.id || cand.label || '';
    wbAppliedProbeWarn = false;
    const field = $('wb-linkport');
    const webPortNums = ($('wb-ports') ? $('wb-ports').value : '80,443').split(',').map((x) => Number(x.trim())).filter(Boolean);
    if (cand.port && field && !webPortNums.includes(cand.port)) {
      const listenSrv = cand.mode === 'reverse' ? $('wb-relay').value : $('wb-foreign').value;
      let portBusy = false;
      if (listenSrv) {
        try {
          const checkList = (cand.twin_path && !cand.port_hop && cand.port < 65535) ? `${cand.port},${cand.port + 1}` : String(cand.port);
          const res = await api('POST', '/api/ports', { server: listenSrv, ports: checkList });
          const st = (res.ports || []).find((p) => p.state !== 'free');
          if (st) {
            portBusy = true;
            wbAppliedProbeWarn = true;
            wbAppliedProbeText = `Applied "${cand.label}" (${cand.score}/100). Tested port ${cand.port} is busy on the server, so Bridge Port stayed at ${field.value}.`;
          }
        } catch (_) {}
      }
      if (!portBusy) {
        field.value = String(cand.port);
        wbAppliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100) — Bridge Port set to ${cand.port}. Click "Create Website Bridge" below when ready.`;
      }
    } else {
      wbAppliedProbeText = `✓ Applied "${cand.label}" (${cand.score}/100). Click "Create Website Bridge" below when ready.`;
    }
    setStatus(wbAppliedProbeText, wbAppliedProbeWarn);
    if (wbLastProbeReport) renderWebsiteProbeResults(wbLastProbeReport, false, -1);
  }

  if ($('wb-outbound')) $('wb-outbound').addEventListener('change', () => syncWebsiteDialogUI('outbound'));
  if ($('wb-proxy-port')) $('wb-proxy-port').addEventListener('input', () => syncWebsiteDialogUI('outbound'));
  if ($('wb-link')) $('wb-link').addEventListener('change', () => syncWebsiteDialogUI('link'));
  if ($('wb-relay')) $('wb-relay').addEventListener('change', () => syncWebsiteDialogUI('server'));
  if ($('wb-foreign')) $('wb-foreign').addEventListener('change', () => syncWebsiteDialogUI('server'));
  for (const el of document.querySelectorAll('#website-form input[name="wb-mode"]')) {
    el.addEventListener('change', () => syncWebsiteDialogUI('mode'));
  }
  if ($('wb-probe-cf-pick')) {
    $('wb-probe-cf-pick').addEventListener('change', (ev) => {
      if (ev.target.value) {
        if ($('wb-probe-cdn')) $('wb-probe-cdn').value = ev.target.value;
        if ($('wb-cdn-domain')) $('wb-cdn-domain').value = ev.target.value;
      }
    });
  }
  if ($('wb-probe-cdn') && $('wb-cdn-domain')) {
    $('wb-probe-cdn').addEventListener('input', () => { $('wb-cdn-domain').value = $('wb-probe-cdn').value; });
    $('wb-cdn-domain').addEventListener('input', () => { $('wb-probe-cdn').value = $('wb-cdn-domain').value; });
  }
  if ($('wb-probe-cleanips') && $('wb-cleanips')) {
    $('wb-probe-cleanips').addEventListener('input', () => { $('wb-cleanips').value = $('wb-probe-cleanips').value; });
    $('wb-cleanips').addEventListener('input', () => { $('wb-probe-cleanips').value = $('wb-cleanips').value; });
  }
  if ($('wb-probe-cfscan-btn')) {
    $('wb-probe-cfscan-btn').addEventListener('click', () => {
      const dom = ($('wb-probe-cdn') && $('wb-probe-cdn').value.trim()) || ($('wb-cdn-domain') && $('wb-cdn-domain').value.trim()) || '';
      if (dom) {
        if ($('wb-probe-cdn')) $('wb-probe-cdn').value = dom;
        if ($('wb-cdn-domain')) $('wb-cdn-domain').value = dom;
      }
      const curLink = ($('wb-link') && $('wb-link').value) || '';
      runCloudflareCleanIPScan({
        btn: $('wb-probe-cfscan-btn'),
        relay: $('wb-relay').value,
        foreign: $('wb-foreign').value,
        tunnel: '',
        domain: dom,
        port: Number(($('wb-linkport') && $('wb-linkport').value) || 8443),
        transport: WB_CDN_LINKS.includes(curLink) ? curLink : 'cdn',
        inputEl: $('wb-probe-cleanips'),
        mirrorInputEl: $('wb-cleanips'),
        msgEl: $('wb-probe-cfscan-msg'),
        boxEl: $('wb-probe-cfscan-results'),
        domainInputEl: $('wb-probe-cdn'),
      });
    });
  }
  if ($('wb-cfscan-btn')) {
    $('wb-cfscan-btn').addEventListener('click', () => {
      const dom = ($('wb-cdn-domain') && $('wb-cdn-domain').value.trim()) || ($('wb-probe-cdn') && $('wb-probe-cdn').value.trim()) || '';
      if (dom) {
        if ($('wb-cdn-domain')) $('wb-cdn-domain').value = dom;
        if ($('wb-probe-cdn')) $('wb-probe-cdn').value = dom;
      }
      const curLink = ($('wb-link') && $('wb-link').value) || 'cdn';
      runCloudflareCleanIPScan({
        btn: $('wb-cfscan-btn'),
        relay: $('wb-relay').value,
        foreign: $('wb-foreign').value,
        tunnel: '',
        domain: dom,
        port: Number(($('wb-linkport') && $('wb-linkport').value) || 8443),
        transport: WB_CDN_LINKS.includes(curLink) ? curLink : 'cdn',
        inputEl: $('wb-cleanips'),
        mirrorInputEl: $('wb-probe-cleanips'),
        msgEl: $('wb-cfscan-msg'),
        boxEl: $('wb-cfscan-results'),
        domainInputEl: $('wb-cdn-domain'),
      });
    });
  }
  if ($('wb-probe-btn')) {
    $('wb-probe-btn').addEventListener('click', async () => {
      const btn = $('wb-probe-btn');
      const live = $('wb-probe-live');
      const err = $('wb-probe-error');
      const resBox = $('wb-probe-results');
      const relay = $('wb-relay').value;
      const foreign = $('wb-foreign').value;
      const cdn = ($('wb-probe-cdn') && $('wb-probe-cdn').value.trim()) || ($('wb-cdn-domain') && $('wb-cdn-domain').value.trim()) || '';
      const cleanIPs = ($('wb-probe-cleanips') && $('wb-probe-cleanips').value.trim()) || ($('wb-cleanips') && $('wb-cleanips').value.trim()) || '';
      const webPorts = ($('wb-ports') && $('wb-ports').value.trim()) || '80,443';
      const linkPort = Number(($('wb-linkport') && $('wb-linkport').value) || 8443);
      if (cdn && $('wb-cdn-domain')) $('wb-cdn-domain').value = cdn;
      if (cleanIPs && $('wb-cleanips')) $('wb-cleanips').value = cleanIPs;

      const setWBProgress = (text, pct) => {
        if (live) live.hidden = false;
        if ($('wb-probe-status')) $('wb-probe-status').textContent = text;
        const clamped = Math.max(0, Math.min(100, Math.round(pct)));
        if ($('wb-probe-pct')) $('wb-probe-pct').textContent = `${clamped}%`;
        if ($('wb-probe-progress')) $('wb-probe-progress').value = clamped;
      };

      err.textContent = '';
      wbLastProbeReport = null;
      wbAppliedProbeID = '';
      wbAppliedProbeText = '';
      wbAppliedProbeWarn = false;
      resBox.hidden = true;
      resBox.replaceChildren();
      btn.disabled = true;
      btn.textContent = 'Starting…';
      setWBProgress('Preparing temporary benchmark listeners on both servers…', 4);
      if (live && live.scrollIntoView) live.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

      let sess = null;
      const doneResults = [];
      const retests = [];
      try {
        sess = await api('POST', '/api/tunnels/probe', {
          action: 'start',
          relay,
          foreign,
          cdn_domain: cdn,
          clean_ips: cleanIPs,
          service_ports: webPorts,
          user_ports: webPorts,
          link_port: linkPort,
        });
        const cands = (sess.candidates || []).map((c) => Object.assign({}, c));
        if (!cands.length) {
          throw new Error('No benchmark candidates could be prepared for these two servers.');
        }
        const liveState = cands.map((c) => Object.assign({}, c));
        const deadTCP = {};

        for (let i = 0; i < cands.length; i++) {
          const spec = cands[i];
          const pct = Math.round(((i + 0.2) / cands.length) * 84) + 4;
          btn.textContent = `Testing (${i + 1}/${cands.length})…`;
          setWBProgress(`Step ${i + 1} of ${cands.length}: ${spec.label}…`, pct);
          renderWebsiteProbeResults({ results: liveState, notes: sess.notes }, true, i);

          const isTCPDirect = !spec.cdn && !spec.asymmetric && !['kcp', 'webrtc', 'h3', 'icmp', 'faketcp'].includes(spec.transport) && spec.target_addr;
          if (isTCPDirect && (deadTCP[spec.target_addr] || 0) >= 2) {
            const skipped = Object.assign({}, spec, {
              status: 'blocked',
              attempts: 1,
              successes: 0,
              error: 'TCP port unreachable (connection timed out)',
              summary: 'Blocked / Unreachable — TCP port unreachable',
            });
            liveState[i] = skipped;
            doneResults.push(skipped);
            continue;
          }

          const dialerID = spec.mode === 'reverse' ? sess.foreign_id : sess.relay_id;
          const secret = spec.mode === 'reverse' ? sess.reverse_secret : sess.direct_secret;
          const stepRes = await api('POST', '/api/tunnels/probe', {
            action: 'step',
            dialer_id: dialerID,
            secret,
            spec,
          });
          if (isTCPDirect && stepRes.successes === 0 && (stepRes.error === 'TCP port unreachable (connection timed out)' || stepRes.error === 'connection refused')) {
            deadTCP[spec.target_addr] = (deadTCP[spec.target_addr] || 0) + 1;
          }
          liveState[i] = stepRes;
          doneResults.push(stepRes);
          renderWebsiteProbeResults({ results: liveState, notes: sess.notes }, true, -1);
        }

        let retestIDs = [];
        try {
          retestIDs = (await api('POST', '/api/tunnels/probe', { action: 'retest', results: doneResults })).ids || [];
        } catch (_) {
          retestIDs = [];
        }
        for (let j = 0; j < retestIDs.length; j++) {
          const idx = cands.findIndex((c) => c.id === retestIDs[j]);
          if (idx < 0) continue;
          const spec = cands[idx];
          btn.textContent = `Re-checking (${j + 1}/${retestIDs.length})…`;
          setWBProgress(`Re-checking a result that looked like a bad moment: ${spec.label}…`, 88 + Math.round((j / retestIDs.length) * 9));
          renderWebsiteProbeResults({ results: liveState, notes: sess.notes }, true, idx);
          const dialerID = spec.mode === 'reverse' ? sess.foreign_id : sess.relay_id;
          const secret = spec.mode === 'reverse' ? sess.reverse_secret : sess.direct_secret;
          try {
            const again = await api('POST', '/api/tunnels/probe', { action: 'step', dialer_id: dialerID, secret, spec });
            retests.push(again);
            if (again && (again.status === 'ok' || (liveState[idx] && liveState[idx].status !== 'ok'))) {
              liveState[idx] = Object.assign({}, again, { retested: true });
            } else if (liveState[idx]) {
              liveState[idx] = Object.assign({}, liveState[idx], { retested: true });
            }
          } catch (_) {}
          renderWebsiteProbeResults({ results: liveState, notes: sess.notes }, true, -1);
        }

        setWBProgress('Calculating final scores and best bridge mode…', 98);
        const finalRep = await api('POST', '/api/tunnels/probe', {
          action: 'finish',
          session: sess,
          results: doneResults,
          retests,
        });
        sess = null;
        if (live) live.hidden = true;
        renderWebsiteProbeResults(finalRep, false, -1);
      } catch (e) {
        if (live) live.hidden = true;
        err.textContent = e.message;
      } finally {
        if (sess) {
          api('POST', '/api/tunnels/probe', { action: 'finish', session: sess, results: doneResults }).catch(() => {});
        }
        btn.disabled = false;
        btn.textContent = 'Find Best Bridge Mode';
      }
    });
  }

  async function openNewWebsiteBridge() {
    if (!serversCache.length) {
      try { await loadServers(); } catch (_) {}
    }
    const relays = serversCache.filter((s) => s.group === 'relay');
    const foreigns = serversCache.filter((s) => s.group === 'foreign');
    if (!relays.length || !foreigns.length) {
      setStatus('Add at least one Relay (Iran) server and one Foreign server before creating a Website Bridge.', true);
      selectTab('servers', false);
      return;
    }
    wbMode = 'create';
    editingWebsiteBridge = null;
    $('wb-title').textContent = 'New Website Bridge';
    $('wb-sub').textContent = 'Forward visitors from an Iran VPS IP to your Foreign web server (LiteSpeed / CyberPanel / WordPress / Nginx), and give WordPress a smart local outbound proxy for Iranian banks & SMS gateways while keeping Telegram direct.';
    $('wb-submit').textContent = 'Create Website Bridge';
    if ($('wb-step1-title')) $('wb-step1-title').textContent = 'Servers, Bridge Name & Website Domains';
    if ($('wb-step4-title')) $('wb-step4-title').textContent = 'Inter-Server Link & Multiplexed Web Capacity';
    if ($('wb-mode-banner')) $('wb-mode-banner').hidden = true;

    $('wb-relay').replaceChildren(...relays.map(serverOption));
    $('wb-foreign').replaceChildren(...foreigns.map(serverOption));
    $('wb-create-servers').hidden = false;
    $('wb-name-wrap').hidden = false;
    $('wb-create-transport').hidden = false;
    $('wb-autoheal-wrap').hidden = false;

    $('wb-name').value = '';
    $('wb-domains').value = '';
    $('wb-ports').value = '80,443';
    $('wb-linkport').value = '8443';
    setRadio('wb-proxy', 'v1');
    $('wb-outbound').checked = true;
    $('wb-proxy-port').value = '18080';
    setRadio('wb-proxy-mode', 'split');
    $('wb-iran-domains').value = DEFAULT_IRAN_DOMAINS;
    $('wb-bypass-domains').value = DEFAULT_BYPASS_DOMAINS;
    setRadio('wb-mode', 'direct');
    $('wb-link').value = 'website';
    $('wb-sni').value = 'www.bing.com';
    if ($('wb-cdn-domain')) $('wb-cdn-domain').value = '';
    if ($('wb-probe-cdn')) $('wb-probe-cdn').value = '';
    if ($('wb-cleanips')) $('wb-cleanips').value = '';
    if ($('wb-probe-cleanips')) $('wb-probe-cleanips').value = '';
    if ($('wb-ipv6')) $('wb-ipv6').checked = false;
    $('wb-mux-links').value = '8';
    $('wb-max-conn').value = '4000';
    $('wb-autoheal').checked = true;
    $('wb-error').textContent = '';
    $('wb-ports-result').replaceChildren();
    resetWebsiteProbeState();
    populateCFPickSelect($('wb-probe-cf-wrap'), $('wb-probe-cf-pick'));

    syncWebsiteDialogUI();
    openDialog($('website-dialog'));
    $('wb-name').focus();
  }

  function openEditWebsiteBridge(t) {
    wbMode = 'edit';
    editingWebsiteBridge = t;
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const any = ei || oi || {};
    const servicePorts = (oi && oi.service_ports && oi.service_ports.length) ? oi.service_ports : (ei && ei.user_ports ? ei.user_ports : [80, 443]);
    const linkPort = (ei && ei.link_port) || (oi && oi.link_port) || 8443;
    const pp = (ei && ei.proxy_protocol) || (oi && oi.proxy_protocol) || 'v1';
    const outOn = !!((ei && ei.outbound_proxy) || (oi && oi.outbound_proxy));
    const outPort = (oi && oi.outbound_proxy_port) || (ei && ei.outbound_proxy_port) || 18080;
    const outMode = (oi && oi.outbound_proxy_mode) || (ei && ei.outbound_proxy_mode) || 'split';
    const iranDoms = (oi && oi.outbound_iran_domains) || (ei && ei.outbound_iran_domains) || DEFAULT_IRAN_DOMAINS;
    const bypassDoms = (oi && oi.outbound_bypass_domains) || (ei && ei.outbound_bypass_domains) || DEFAULT_BYPASS_DOMAINS;
    const muxVal = (ei && ei.mux_links) || (oi && oi.mux_links) || 8;
    const maxConnVal = (ei && ei.max_conn) || (oi && oi.max_conn) || 4000;

    $('wb-title').textContent = `Edit Website Bridge: ${t.name}`;
    const where = [e && e.server_name, o && o.server_name].filter(Boolean).join(' ↔ ');
    $('wb-sub').textContent = `Update web ports, visitor IP forwarding, or Smart Outbound Proxy domains across ${where}.`;
    $('wb-submit').textContent = 'Save & Apply Website Bridge';
    if ($('wb-step1-title')) $('wb-step1-title').textContent = 'Website Domains';
    if ($('wb-step4-title')) $('wb-step4-title').textContent = 'Multiplexed Web Capacity';

    if ($('wb-mode-banner')) {
      const bothManaged = !!(e && o && e.server_id && o.server_id);
      $('wb-mode-banner').hidden = !bothManaged;
      if (bothManaged && $('wb-mode-summary')) {
        const relayBridgeIP = (ei && ei.local_ip) || (oi && oi.peer_ip) || '';
        const foreignBridgeIP = (ei && ei.peer_ip) || (oi && oi.local_ip) || '';
        const isIPv6 = relayBridgeIP.includes(':') || foreignBridgeIP.includes(':');
        $('wb-mode-summary').textContent = `${any.mode === 'reverse' ? 'Reverse' : 'Direct'}${isIPv6 ? ' (IPv6)' : ''} · ${shortLinkLabel(any)} · Bridge :${linkPort}`;
      }
    }

    $('wb-create-servers').hidden = true;
    $('wb-name-wrap').hidden = true;
    $('wb-create-transport').hidden = true;
    $('wb-autoheal-wrap').hidden = true;

    $('wb-name').value = t.name;
    $('wb-domains').value = (ei && ei.website_domains) || (oi && oi.website_domains) || '';
    $('wb-ports').value = (servicePorts || [80, 443]).join(',');
    $('wb-linkport').value = String(linkPort);
    setRadio('wb-proxy', ['off', 'v1', 'v2'].includes(pp) ? pp : 'v1');
    $('wb-outbound').checked = outOn;
    $('wb-proxy-port').value = String(outPort);
    setRadio('wb-proxy-mode', outMode === 'all' ? 'all' : 'split');
    $('wb-iran-domains').value = iranDoms;
    $('wb-bypass-domains').value = bypassDoms;
    $('wb-mux-links').value = String(muxVal);
    $('wb-max-conn').value = String(maxConnVal);
    $('wb-error').textContent = '';
    $('wb-ports-result').replaceChildren();

    syncWebsiteDialogUI();
    openDialog($('website-dialog'));
    $('wb-domains').focus();
  }

  if ($('wb-switch-mode-btn')) {
    $('wb-switch-mode-btn').addEventListener('click', () => {
      const t = editingWebsiteBridge;
      $('website-dialog').close();
      if (t) openSwitchTunnel(t);
    });
  }

  if ($('new-website-btn')) {
    $('new-website-btn').addEventListener('click', () => openNewWebsiteBridge());
  }
  if ($('wb-cancel')) {
    $('wb-cancel').addEventListener('click', () => $('website-dialog').close());
  }

  if ($('wb-check-ports')) {
    $('wb-check-ports').addEventListener('click', async () => {
      const webPorts = $('wb-ports').value.trim();
      const linkPort = Number($('wb-linkport').value || 0);
      const outOn = $('wb-outbound').checked;
      const outPort = Number($('wb-proxy-port').value || 18080);
      const out = $('wb-ports-result');
      if (!portList.test(webPorts) || !linkPort) {
        out.replaceChildren(h('li', { class: 'bad' }, 'Enter valid Web Ports (e.g. 80,443) and Internal Tunnel Bridge Port first.'));
        return;
      }
      let relayId = '', foreignId = '', mode = 'direct', ownTag = '';
      if (wbMode === 'edit' && editingWebsiteBridge) {
        const t = editingWebsiteBridge;
        relayId = t.edge ? t.edge.server_id : '';
        foreignId = t.origin ? t.origin.server_id : '';
        const any = (t.edge && t.edge.info) || (t.origin && t.origin.info) || {};
        mode = any.mode || 'direct';
        ownTag = `PortBridge tunnel "${t.name}"`;
      } else {
        relayId = $('wb-relay').value;
        foreignId = $('wb-foreign').value;
        mode = radio('wb-mode') || 'direct';
      }
      out.replaceChildren(h('li', null, 'Checking web & proxy ports on both servers...'));
      const wbDomains = $('wb-domains') ? $('wb-domains').value.trim() : '';
      const hasWbDomains = !!(wbDomains && wbDomains !== '*');
      const relayPorts = webPorts + (mode === 'reverse' ? ',' + linkPort : '');
      const foreignPorts = webPorts + (mode === 'direct' ? ',' + linkPort : '') + (outOn && outPort ? ',' + outPort : '');
      const checkOne = async (srvId, list, role) => {
        if (!srvId) return [];
        const srv = serverById(srvId);
        const sName = (srv && (srv.name || srv.address)) || srvId;
        try {
          const res = await api('POST', '/api/ports', { server: srvId, ports: list });
          return (res.ports || []).map((p) => {
            const isSelf = portOwnedByTunnel(p, ownTag, true);
            const by = p.by ? ` (${p.by.replace(/^PortBridge /, '')})` : '';
            if (role === 'foreign' && outOn && p.port === outPort) {
              const ok = p.state === 'free' || isSelf;
              return h('li', { class: ok ? 'good' : 'bad' },
                `${sName} — Local Outbound Proxy 127.0.0.1:${p.port}: ${ok ? 'available' : 'already in use' + by}`);
            }
            if (p.port === linkPort && ((role === 'relay' && mode === 'reverse') || (role === 'foreign' && mode === 'direct'))) {
              const ok = p.state === 'free' || isSelf;
              return h('li', { class: ok ? 'good' : 'bad' },
                `${sName} — Bridge Port ${p.port}: ${ok ? 'available' : 'already in use' + by}`);
            }
            if (role === 'foreign') {
              const ok = p.state !== 'free';
              return h('li', { class: ok ? 'good' : 'warn' },
                `${sName} — Web Server Port ${p.port}: ${ok ? 'web server listening' + by + ' (ready)' : 'nothing listening on port ' + p.port + ' yet (make sure LiteSpeed / Nginx is running)'}`);
            }
            if (p.shared && !isSelf) {
              if (hasWbDomains) {
                return h('li', { class: 'good' },
                  `${sName} — Public Web Port ${p.port}: sharable via SNI/Host router${by}`);
              }
              return h('li', { class: 'warn' },
                `${sName} — Public Web Port ${p.port}: shared SNI/Host port${by} — enter Website Domains in Step 1 to share port ${p.port}`);
            }
            const ok = p.state === 'free' || isSelf;
            return h('li', { class: ok ? 'good' : 'bad' },
              `${sName} — Public Web Port ${p.port}: ${ok ? 'available on Iran server' : 'already in use' + by}`);
          });
        } catch (e) {
          return [h('li', { class: 'warn' }, `${sName}: could not check ports (${e.message})`)];
        }
      };
      const [a, b] = await Promise.all([checkOne(relayId, relayPorts, 'relay'), checkOne(foreignId, foreignPorts, 'foreign')]);
      out.replaceChildren(...a, ...b);
    });
  }

  if ($('website-form')) {
    $('website-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('wb-error');
      err.textContent = '';
      const fail = (msg, el) => { err.textContent = msg; if (el) el.focus(); };

      const webPorts = $('wb-ports').value.trim();
      const linkPort = Number($('wb-linkport').value || 0);
      const domains = $('wb-domains').value.trim();
      const proxyProto = radio('wb-proxy') || 'v1';
      const outOn = $('wb-outbound').checked;
      const outPort = Number($('wb-proxy-port').value || 18080);
      const outMode = radio('wb-proxy-mode') || 'split';
      const iranDoms = $('wb-iran-domains').value.trim();
      const bypassDoms = $('wb-bypass-domains').value.trim();
      const muxLinks = Number($('wb-mux-links').value || 8);
      const maxConn = Number($('wb-max-conn').value || 4000);

      if (!portList.test(webPorts)) return fail('Enter valid Web Ports separated by commas (e.g. 80,443).', $('wb-ports'));
      if (!(linkPort >= 1 && linkPort <= 65535)) return fail('Internal Tunnel Bridge Port must be between 1 and 65535.', $('wb-linkport'));
      const webPortNums = webPorts.split(',').map((x) => Number(x.trim()));
      if (webPortNums.includes(linkPort)) {
        return fail(`Internal Tunnel Bridge Port (${linkPort}) cannot be one of the Web Ports (${webPorts}). Use e.g. 8443.`, $('wb-linkport'));
      }
      if (outOn) {
        if (!(outPort >= 1024 && outPort <= 65535)) return fail('Local Outbound Proxy Port must be between 1024 and 65535.', $('wb-proxy-port'));
        if (webPortNums.includes(outPort) || outPort === linkPort) {
          return fail('Local Outbound Proxy Port must be different from the Web Ports and Bridge Port.', $('wb-proxy-port'));
        }
      }
      if (!(muxLinks >= 1 && muxLinks <= 16)) return fail('Parallel Multiplexed Trunks must be between 1 and 16.', $('wb-mux-links'));
      if (!(maxConn >= 10 && maxConn <= 100000)) return fail('Max Concurrent HTTP/HTTPS Requests must be between 10 and 100000.', $('wb-max-conn'));

      const btn = $('wb-submit');
      btn.disabled = true;
      try {
        if (wbMode === 'edit' && editingWebsiteBridge) {
          const t = editingWebsiteBridge;
          const res = await api('POST', '/api/tunnels/edit', {
            name: t.name,
            edge: t.edge ? t.edge.server_id : '',
            origin: t.origin ? t.origin.server_id : '',
            service_ports: webPorts,
            user_ports: webPorts,
            link_port: linkPort,
            proxy_protocol: proxyProto,
            mux: 'on',
            mux_links: muxLinks,
            max_conn: maxConn,
            website_domains: domains,
            outbound_proxy: outOn ? 'on' : 'off',
            outbound_proxy_port: outPort,
            outbound_proxy_mode: outMode,
            outbound_iran_domains: iranDoms,
            outbound_bypass_domains: bypassDoms,
          });
          $('website-dialog').close();
          followJob(res.job, `Updating Website Bridge "${t.name}"`,
            `Website Bridge "${t.name}" has been updated and restarted on both servers.`,
            'Could not update Website Bridge.');
        } else {
          const name = $('wb-name').value.trim();
          if (!/^[A-Za-z0-9_-]{1,40}$/.test(name)) {
            btn.disabled = false;
            return fail('Enter a Bridge Name using letters, numbers, dashes, or underscores (e.g. uk-wordpress).', $('wb-name'));
          }
          const relay = $('wb-relay').value;
          const foreign = $('wb-foreign').value;
          if (!relay || !foreign || relay === foreign) {
            btn.disabled = false;
            return fail('Choose an Iran Entry Server and a Foreign Hosting Server.');
          }
          const rawLink = $('wb-link').value || 'website';
          const isGRE = rawLink === 'gre';
          const isHTTPHeader = rawLink === 'http-header';
          const link = isGRE ? 'plain' : (isHTTPHeader ? 'plain' : rawLink);
          const cdnDomain = (($('wb-cdn-domain') && $('wb-cdn-domain').value.trim()) || ($('wb-probe-cdn') && $('wb-probe-cdn').value.trim()) || '');
          const cleanIPs = (($('wb-cleanips') && $('wb-cleanips').value) || ($('wb-probe-cleanips') && $('wb-probe-cleanips').value) || '').replace(/\s+/g, '');
          if (WB_CDN_LINKS.includes(rawLink) && !cdnDomain) {
            btn.disabled = false;
            return fail('Enter your Cloudflare / CDN Tunnel Subdomain (e.g. cdn-bridge.yourdomain.com).', $('wb-cdn-domain'));
          }
          const sni = $('wb-sni').value.trim() || (['grpc', 'h3'].includes(rawLink) ? 'www.google.com' : 'www.bing.com');
          const asymmetric = !isGRE && (rawLink === 'asymmetric' || rawLink === 'asymmetric-cdn');
          const ipSpoof = !isGRE && rawLink === 'ip-spoof';
          const sit = !isGRE && rawLink === 'sit';
          const antiFreeze = !isGRE && rawLink === 'split';
          const sniSpoof = !isGRE && (ipSpoof || rawLink === 'sni-spoof');
          const noV6Links = ['asymmetric', 'asymmetric-cdn', 'gre', 'sit', 'faketcp', 'icmp', 'ip-spoof'];
          const res = await api('POST', '/api/tunnels', {
            name,
            relay,
            foreign,
            mode: WB_DIRECT_ONLY_LINKS.includes(rawLink) ? 'direct' : (radio('wb-mode') || 'direct'),
            link,
            domain: cdnDomain,
            clean_ips: cleanIPs,
            gre: isGRE,
            sit,
            web_header: isHTTPHeader,
            web_host: isHTTPHeader ? sni : '',
            asymmetric,
            anti_freeze: antiFreeze,
            port_hop: rawLink === 'kcp-hop',
            twin_path: rawLink === 'twin',
            server_name: sni,
            sni_spoof: sniSpoof,
            spoof_sni: sniSpoof ? sni : '',
            ip_spoof: ipSpoof,
            stealth: true,
            real_site: !['asymmetric', 'asymmetric-cdn', 'h3', 'h3-cdn', 'webrtc', 'twin', 'kcp', 'kcp-hop', 'ip-spoof', 'faketcp', 'icmp', 'gre', 'sit', 'http-header', 'plain', 'cdn', 'xhttp-cdn', 'grpc-cdn'].includes(rawLink),
            shared: true,
            shared_links: muxLinks,
            max_conn: maxConn,
            service_ports: webPorts,
            user_ports: webPorts,
            link_port: linkPort,
            proxy_protocol: proxyProto,
            ipv6: noV6Links.includes(rawLink) ? false : !!($('wb-ipv6') && $('wb-ipv6').checked),
            auto_heal: $('wb-autoheal').checked,
            website_bridge: true,
            website_domains: domains,
            outbound_proxy: outOn,
            outbound_proxy_port: outPort,
            outbound_proxy_mode: outMode,
            outbound_iran_domains: iranDoms,
            outbound_bypass_domains: bypassDoms,
          });
          $('website-dialog').close();
          selectTab('websites', false);
          followJob(res.job, `Creating Website Bridge "${name}"`,
            `Website Bridge "${name}" is active! Click "WordPress & LiteSpeed Setup" on its card for your wp-config.php snippet.`,
            'Could not create Website Bridge.');
        }
      } catch (e) {
        fail(e.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

  function openWPSetupDialog(t) {
    const e = t.edge, o = t.origin;
    const ei = e ? e.info : null, oi = o ? o.info : null;
    const relayAddr = (e && e.address) || (ei && ei.local_ip) || (oi && oi.peer_ip) || '<Iran-Server-IP>';
    const foreignAddr = (o && o.address) || (oi && oi.local_ip) || '<Foreign-Server-IP>';
    const outPort = (oi && oi.outbound_proxy_port) || (ei && ei.outbound_proxy_port) || 18080;
    const domains = (ei && ei.website_domains) || (oi && oi.website_domains) || 'yourdomain.ir';
    const bypassRaw = (oi && oi.outbound_bypass_domains) || (ei && ei.outbound_bypass_domains) || DEFAULT_BYPASS_DOMAINS;
    const wpBypassList = ['localhost', '127.0.0.1', '*.telegram.org', 'api.telegram.org', 't.me', '*.wordpress.org', 'api.wordpress.org'];
    for (const part of bypassRaw.split(',')) {
      const d = part.trim();
      if (d && !wpBypassList.includes(d)) wpBypassList.push(d);
    }

    $('wp-setup-title').textContent = `WordPress, CyberPanel & LiteSpeed Setup — ${t.name}`;
    $('wp-dns-desc').textContent = `Point your domain(s) (${domains}) to your Iran Entry Server IP so visitors and Iranian bank callbacks connect through Iran:`;
    $('wp-dns-box').replaceChildren(
      h('p', null,
        h('strong', null, 'DNS A Record: '),
        `Point `,
        h('code', null, domains),
        ` (and `,
        h('code', null, 'www'),
        `) → `,
        h('code', null, relayAddr),
        ` (with Cloudflare Proxy OFF / Grey Cloud for `,
        h('code', null, '.ir'),
        ` bank callbacks, or keep your SSL certs on CyberPanel/LiteSpeed on ${foreignAddr}).`));

    const wpConfigCode = [
      `/* === PortBridge Smart Outbound Proxy (${t.name}) ===`,
      ` * Managed automatically by PortBridge Website Bridge.`,
      ` * Routes Iranian banks, Shaparak & SMS gateways through Iran IP (${relayAddr})`,
      ` * while Telegram & international APIs connect directly from Foreign VPS (${foreignAddr}).`,
      ` */`,
      `define( 'WP_PROXY_HOST', '127.0.0.1' );`,
      `define( 'WP_PROXY_PORT', '${outPort}' );`,
      `define( 'WP_PROXY_BYPASS_HOSTS', '${wpBypassList.slice(0, 12).join(', ')}' );`,
      `/* === End PortBridge Smart Outbound Proxy === */`,
    ].join('\n');

    const muPluginCode = [
      `<?php`,
      `/**`,
      ` * Plugin Name: PortBridge Smart Iran Outbound Proxy`,
      ` * Description: Managed automatically by PortBridge Website Bridge (${t.name}).`,
      ` * Location: wp-content/mu-plugins/portbridge-smart-proxy.php`,
      ` */`,
      `add_filter( 'pre_http_send_through_proxy', function( $send, $uri, $check, $home ) {`,
      `    $host = isset( $check['host'] ) ? strtolower( (string) $check['host'] ) : '';`,
      `    if ( ! $host || $host === 'localhost' || $host === '127.0.0.1' ) {`,
      `        return false;`,
      `    }`,
      `    if ( substr( $host, -3 ) === '.ir' ) {`,
      `        return true;`,
      `    }`,
      `    // Iranian payment & SMS gateways exit via Iran IP (${relayAddr});`,
      `    // all international plugin/theme updates & Telegram connect directly.`,
      `    return false;`,
      `}, 10, 4 );`,
    ].join('\n');

    $('wp-config-snippet').textContent = wpConfigCode;
    $('wp-muplugin-snippet').textContent = muPluginCode;

    $('wp-litespeed-steps').replaceChildren(
      h('li', null,
        'Open your CyberPanel / LiteSpeed WebAdmin Console at ',
        h('code', null, `https://${foreignAddr}:7080`),
        '.'),
      h('li', null,
        'Go to ',
        h('strong', null, 'Configuration → Server → General'),
        ' and set ',
        h('strong', null, 'Use Client IP in Header'),
        ' to ',
        h('code', null, 'Trusted IP Only'),
        '.'),
      h('li', null,
        'Go to ',
        h('strong', null, 'Configuration → Server → Security → Access Control'),
        ' and in ',
        h('strong', null, 'Allowed List'),
        ', add ',
        h('code', null, `127.0.0.1T, ${relayAddr}T`),
        ' (with the trailing ',
        h('code', null, 'T'),
        ' for Trusted Proxy), then click ',
        h('strong', null, 'Graceful Restart'),
        '.'));

    openDialog($('wp-setup-dialog'));
  }

  if ($('wp-copy-config')) {
    $('wp-copy-config').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($('wp-config-snippet').textContent);
        setStatus('Copied wp-config.php snippet to clipboard.');
      } catch (_) {}
    });
  }
  if ($('wp-copy-muplugin')) {
    $('wp-copy-muplugin').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($('wp-muplugin-snippet').textContent);
        setStatus('Copied mu-plugin PHP code to clipboard.');
      } catch (_) {}
    });
  }
  if ($('wp-setup-close')) {
    $('wp-setup-close').addEventListener('click', () => $('wp-setup-dialog').close());
  }

  async function runOutboundTest(customHost) {
    if (!activeOutboundTestTarget) return;
    $('obt-loading').hidden = false;
    $('obt-error').textContent = '';
    $('obt-rerun').disabled = true;
    $('obt-test-custom').disabled = true;
    try {
      const res = await api('POST', '/api/tunnels/test-outbound', {
        ...activeOutboundTestTarget,
        custom_host: customHost || '',
      });
      const r = res.result || {};
      const probes = r.probes || [];
      const cards = probes.map((p, idx) => {
        const ok = !!p.ok;
        const routeCode = p.actual_route || p.expected_route || '';
        const routeBadge = routeCode === 'iran'
          ? 'Routed via Iran VPS IP'
          : (routeCode === 'direct' ? 'Routed Directly via Foreign VPS IP' : (routeCode || '—'));
        return h('div', { class: 'diag-card' },
          h('div', { class: 'diag-head' },
            h('strong', null, `${idx + 1}. ${p.label || p.target}`),
            h('span', { class: 'state ' + (ok ? 'ok' : 'bad') }, ok ? 'Verified' : 'Failed')),
          h('p', { class: 'muted small mono' }, `Target: ${p.target} · Proxy: ${r.proxy_addr || '127.0.0.1:18080'} (${r.proxy_mode || 'split'})`),
          h('ul', { class: 'diag-list' },
            h('li', { class: ok ? 'good' : 'bad' },
              h('strong', null, 'Route Taken: '),
              routeBadge),
            p.exit_ip
              ? h('li', { class: 'good' },
                  h('strong', null, routeCode === 'iran' ? 'Verified Iran Exit IP: ' : 'Verified Foreign Exit IP: '),
                  h('code', null, p.exit_ip))
              : null,
            typeof p.latency_ms === 'number'
              ? h('li', null,
                  h('strong', null, 'Round-Trip Latency: '),
                  `${p.latency_ms} ms`)
              : null,
            p.error
              ? h('li', { class: 'bad' },
                  h('strong', null, 'Error: '),
                  p.error)
              : null));
      });
      $('obt-results').replaceChildren(...cards);
    } catch (e) {
      $('obt-error').textContent = e.message;
    } finally {
      $('obt-loading').hidden = true;
      $('obt-rerun').disabled = false;
      $('obt-test-custom').disabled = false;
    }
  }

  function openOutboundTestDialog(t, target) {
    activeOutboundTestTarget = target;
    $('obt-title').textContent = `Test Smart Outbound Proxy — ${t.name}`;
    $('obt-custom-host').value = '';
    $('obt-results').replaceChildren();
    $('obt-error').textContent = '';
    openDialog($('outbound-test-dialog'));
    runOutboundTest('');
  }

  if ($('obt-rerun')) {
    $('obt-rerun').addEventListener('click', () => runOutboundTest($('obt-custom-host').value.trim()));
  }
  if ($('obt-test-custom')) {
    $('obt-test-custom').addEventListener('click', () => runOutboundTest($('obt-custom-host').value.trim()));
  }
  if ($('obt-close')) {
    $('obt-close').addEventListener('click', () => $('outbound-test-dialog').close());
  }

  // ------------------------------------------------ local ISP CF scanner dialog

  function openISPScannerDialog() {
    const isRel = /^v\d+\.\d+\.\d+$/.test(loadedVersion || '');
    const base = isRel
      ? `https://github.com/Nima786/portbridge/releases/download/${loadedVersion}`
      : 'https://github.com/Nima786/portbridge/releases/latest/download';
    if ($('isp-dl-win')) $('isp-dl-win').href = `${base}/portbridge-scan-windows-amd64.exe`;
    if ($('isp-dl-mac-arm')) $('isp-dl-mac-arm').href = `${base}/portbridge-scan-darwin-arm64`;
    if ($('isp-dl-mac-amd')) $('isp-dl-mac-amd').href = `${base}/portbridge-scan-darwin-amd64`;
    if ($('isp-dl-linux')) $('isp-dl-linux').href = `${base}/portbridge-scan-linux-amd64`;
    const termuxCmd = `curl -fsSL -o pb-scan ${base}/portbridge-scan-linux-arm64 && chmod +x pb-scan && ./pb-scan`;
    if ($('isp-termux-cmd')) $('isp-termux-cmd').textContent = termuxCmd;
    if ($('isp-termux-msg')) $('isp-termux-msg').textContent = '';
    openDialog($('isp-scanner-dialog'));
  }

  if ($('cf-open-isp-scanner')) {
    $('cf-open-isp-scanner').addEventListener('click', openISPScannerDialog);
  }
  if ($('isp-scan-close')) {
    $('isp-scan-close').addEventListener('click', () => $('isp-scanner-dialog').close());
  }
  if ($('isp-termux-copy')) {
    $('isp-termux-copy').addEventListener('click', async () => {
      const cmd = $('isp-termux-cmd') ? $('isp-termux-cmd').textContent : '';
      if (!cmd) return;
      try {
        await navigator.clipboard.writeText(cmd);
        if ($('isp-termux-msg')) $('isp-termux-msg').textContent = 'Copied to clipboard.';
      } catch (_) {
        if ($('isp-termux-msg')) $('isp-termux-msg').textContent = 'Select and copy the command above.';
      }
    });
  }

  // ------------------------------------------------ direct config lab (ephemeral)

  let dlabZonesCache = [];
  let dlabSessionsCache = [];
  let dlabHistoryCache = [];
  const dlabCardState = {};
  const dlabDeployCache = {};
  let dlabPushContext = null;

  function dlabRandSuffix() {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    let out = '';
    for (let i = 0; i < 4; i++) out += chars[Math.floor(Math.random() * chars.length)];
    return out;
  }

  function dlabFormatRemain(sec) {
    const s = Math.max(0, Number(sec) || 0);
    if (s <= 0) return 'Expiring now';
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.ceil((s % 3600) / 60);
    if (d > 0) return h > 0 ? `${d}d ${h}h left` : `${d}d left`;
    if (h > 0) return m > 0 && m < 60 ? `${h}h ${m}m left` : `${h}h left`;
    return `${m}m left`;
  }

  function dlabFormatBytes(n) {
    const b = Number(n) || 0;
    if (b <= 0) return '';
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${Math.max(1, Math.round(b / 1024))} KB`;
    return `${b} B`;
  }

  function dlabCategoryLabel(cat) {
    switch (cat) {
      case 'reality': return 'Reality';
      case 'direct-tls': return 'Direct Real TLS';
      case 'cf-cdn': return 'CF CDN';
      case 'plain': return 'Plain / Baseline';
      case 'udp-mkcp': return 'UDP / mKCP';
      case 'xhttp-dual': return 'XHTTP Dual-Path (3X-UI)';
      case 'tls-fragment': return 'TLS Fragment (3X-UI)';
      case 'nextgen': return 'Next-Gen (Non-3X-UI)';
      case 'ipv6': return 'IPv6 Direct';
      default: return cat || 'Config';
    }
  }

  function dlabCertLabel(src) {
    switch (src) {
      case 'letsencrypt-dns01': return "Let's Encrypt SSL (DNS-01 · Auto-Wipes)";
      case 'existing-server-cert': return 'Existing Server SSL (Isolated Copy)';
      case 'self-signed': return 'Temporary Origin SSL';
      default: return '';
    }
  }

  function dlabCountryFlag(cc) {
    const s = String(cc || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(s)) return '';
    return String.fromCodePoint(0x1F1E6 + s.charCodeAt(0) - 65, 0x1F1E6 + s.charCodeAt(1) - 65);
  }

  function dlabShortIP(ip) {
    const s = String(ip || '');
    if (!s.includes(':') || s.length <= 20) return s;
    const parts = s.split(':').filter(Boolean);
    if (parts.length <= 3) return s;
    return `${parts[0]}:${parts[1]}:…:${parts[parts.length - 1]}`;
  }

  function dlabTesterLocation(t) {
    if (!t) return '';
    if (t.city && t.countryCode) return `${t.city}, ${t.countryCode}`;
    return t.city || t.country || t.countryCode || '';
  }

  function dlabBuildTesters(visitors, cfgs) {
    const byIP = new Map();
    const cdnIPs = [];
    let cdnSubFetches = 0;

    const addCDN = (ip, subFetches) => {
      if (ip && !cdnIPs.includes(ip)) cdnIPs.push(ip);
      cdnSubFetches += Number(subFetches) || 0;
    };

    for (const v of (visitors || [])) {
      if (!v || !v.ip) continue;
      if (v.is_cdn) {
        addCDN(v.ip, v.sub_fetches);
        continue;
      }
      byIP.set(v.ip, {
        key: v.ip,
        ip: v.ip,
        ips: [v.ip],
        label: v.label || '',
        isp: v.isp || '',
        asn: v.asn || '',
        city: v.city || '',
        country: v.country || '',
        countryCode: v.country_code || '',
        isCDN: false,
        subFetches: Number(v.sub_fetches) || 0,
      });
    }
    const cdnSet = new Set(cdnIPs);
    for (const c of (cfgs || [])) {
      const hitMap = c.hits_by_ip || {};
      for (const ip of Object.keys(hitMap)) {
        if (!ip || cdnSet.has(ip) || byIP.has(ip)) continue;
        byIP.set(ip, { key: ip, ip, ips: [ip], label: '', isp: '', asn: '', city: '', country: '', countryCode: '', isCDN: false, subFetches: 0 });
      }
      for (const ip of (c.unique_ips || [])) {
        if (!ip || cdnSet.has(ip) || byIP.has(ip)) continue;
        byIP.set(ip, { key: ip, ip, ips: [ip], label: '', isp: '', asn: '', city: '', country: '', countryCode: '', isCDN: false, subFetches: 0 });
      }
    }
    const list = [...byIP.values()];
    if (cdnIPs.length) {
      list.push({
        key: '__cdn__',
        ip: '__cdn__',
        ips: cdnIPs,
        label: '',
        isp: 'Cloudflare CDN Proxy',
        asn: 'AS13335',
        city: '',
        country: '',
        countryCode: '',
        isCDN: true,
        subFetches: cdnSubFetches,
      });
    }
    return list;
  }

  function dlabTesterShort(t) {
    if (!t) return '';
    if (t.isCDN) return 'Cloudflare CDN';
    const flag = dlabCountryFlag(t.countryCode);
    const prefix = flag ? `${flag} ` : '';
    if (t.label) return `${prefix}${t.label}`;
    if (t.isp) {
      return t.city ? `${prefix}${t.isp} (${t.city})` : `${prefix}${t.isp}`;
    }
    return `${prefix}${dlabShortIP(t.ip)}`;
  }

  function dlabTesterDisplay(t) {
    if (!t) return '';
    if (t.isCDN) {
      return `Cloudflare CDN Proxy (${plural(t.ips.length, 'edge IP')})`;
    }
    const flag = dlabCountryFlag(t.countryCode);
    const prefix = flag ? `${flag} ` : '';
    const loc = dlabTesterLocation(t);
    const main = t.label
      ? (t.isp ? `${t.label} · ${t.isp}` : t.label)
      : (t.isp || '');
    if (main) {
      return `${prefix}${main}${loc ? ` · ${loc}` : ''} (${dlabShortIP(t.ip)})`;
    }
    return `${prefix}${dlabShortIP(t.ip)}${loc ? ` · ${loc}` : ''}`;
  }

  function dlabTesterTooltip(t) {
    if (!t) return '';
    if (t.isCDN) {
      return `Cloudflare CDN edge proxy IPs (${t.ips.join(', ')}). Click to filter hits via Cloudflare proxy.`;
    }
    const parts = [t.ip];
    if (t.isp) parts.push(t.isp);
    if (t.asn) parts.push(t.asn);
    const loc = dlabTesterLocation(t);
    if (loc) parts.push(loc);
    if (t.label) parts.push(`Tag: ${t.label}`);
    return parts.join(' · ') + ' — Click to filter';
  }

  function dlabTesterByKey(testers, key) {
    if (!key || key === 'all') return null;
    return (testers || []).find((t) => t.key === key || t.ip === key) || null;
  }

  function dlabHitsForTester(c, testerOrKey) {
    if (!testerOrKey || testerOrKey === 'all') return Number(c.traffic_hits) || 0;
    const ips = (typeof testerOrKey === 'object' && Array.isArray(testerOrKey.ips))
      ? testerOrKey.ips
      : [String(testerOrKey)];
    let total = 0;
    for (const ip of ips) {
      if (c.hits_by_ip && typeof c.hits_by_ip[ip] === 'number') {
        total += c.hits_by_ip[ip];
      } else if (Array.isArray(c.unique_ips) && c.unique_ips.includes(ip)) {
        total += 1;
      }
    }
    return total;
  }

  function dlabIPMapFromTesters(testers) {
    const m = new Map();
    for (const t of (testers || [])) {
      const shortLbl = dlabTesterShort(t);
      for (const ip of (t.ips || [t.ip])) {
        if (ip) m.set(ip, shortLbl);
      }
    }
    return m;
  }

  function dlabConfigIPLabels(c, labelByIP) {
    const ips = Object.keys(c.hits_by_ip || {}).length ? Object.keys(c.hits_by_ip) : (c.unique_ips || []);
    const seen = new Set();
    const out = [];
    for (const ip of ips) {
      const lbl = labelByIP.get(ip) || dlabShortIP(ip);
      if (lbl && !seen.has(lbl)) {
        seen.add(lbl);
        out.push(lbl);
      }
    }
    return { ips, labels: out.slice(0, 3) };
  }

  function dlabBuildMarkdownSummary(meta, cfgs, visitors) {
    const testers = dlabBuildTesters(visitors, cfgs);
    const working = (cfgs || []).filter((c) => c.status === 'working');
    const sustained = working.filter((c) => c.sustained);
    const lines = [
      `# Direct Lab Report — ${meta.serverName || meta.serverAddr || 'Server'}`,
      `- Server: ${meta.serverAddr || '-'}${meta.serverIPv6 ? ` (IPv6: ${meta.serverIPv6})` : ''}`,
      `- Time: ${meta.timeLabel || new Date().toISOString()}`,
      `- Results: ${working.length}/${(cfgs || []).length} working · ${sustained.length} sustained (>512 KB)`,
    ];
    if (testers.length) {
      lines.push(`- Testers / ISPs: ${testers.map(dlabTesterDisplay).join(', ')}`);
    }
    lines.push('', '## Working Configs');
    if (!working.length) {
      lines.push('- None recorded yet.');
    } else {
      for (const c of working) {
        const tot = (Number(c.bytes_up) || 0) + (Number(c.bytes_down) || 0);
        const bw = tot > 0 ? ` · ${dlabFormatBytes(tot)}${c.sustained ? ' Sustained' : ' Ping'}` : '';
        const ispNames = testers
          .filter((t) => dlabHitsForTester(c, t) > 0)
          .map((t) => `${dlabTesterShort(t)}:${dlabHitsForTester(c, t)}`);
        const ispStr = ispNames.length ? ` [${ispNames.join(', ')}]` : '';
        lines.push(`- **${c.name}** (${dlabCategoryLabel(c.category)} · :${c.port}) — ${c.traffic_hits || 0} hits${bw}${ispStr}`);
        if (c.recipe) lines.push(`  - ${c.recipe}`);
      }
    }
    if (testers.length > 1) {
      lines.push('', '## Per-ISP Winners');
      for (const t of testers) {
        const won = working.filter((c) => dlabHitsForTester(c, t) > 0).map((c) => c.name);
        lines.push(`- **${dlabTesterDisplay(t)}**: ${won.length ? won.join(', ') : 'none'}`);
      }
    }
    return lines.join('\n');
  }

  async function dlabResolveDeployJSON(sessionID, cfg) {
    if (!cfg) return '';
    if (cfg.deploy_json) return cfg.deploy_json;
    const key = `${sessionID || ''}:${cfg.id || ''}`;
    if (dlabDeployCache[key]) return dlabDeployCache[key];
    if (!sessionID || !cfg.id) return '';
    const res = await api('GET', '/api/directlab/' + encodeURIComponent(sessionID) + '/deploy/' + encodeURIComponent(cfg.id));
    if (res && res.deploy_json) {
      dlabDeployCache[key] = res.deploy_json;
      return res.deploy_json;
    }
    return '';
  }

  async function dlabCopyDeployJSON(sessionID, cfg, btn, origLabel) {
    if (btn) btn.disabled = true;
    try {
      const jsonText = await dlabResolveDeployJSON(sessionID, cfg);
      if (!jsonText) {
        setStatus('Deploy JSON is not available for this config.', true);
        return;
      }
      await copyTextWithButton(jsonText, btn, origLabel);
    } catch (e) {
      setStatus(e.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function dlabOpenPush3XUI(sessionID, cfg, serverID, serverName, serverAddr, btn) {
    if (btn) btn.disabled = true;
    let deployJSON = '';
    try {
      deployJSON = await dlabResolveDeployJSON(sessionID, cfg);
    } catch (e) {
      setStatus(e.message, true);
      if (btn) btn.disabled = false;
      return;
    } finally {
      if (btn) btn.disabled = false;
    }
    if (!cfg || !deployJSON) {
      setStatus('This config does not have a 3X-UI inbound JSON payload.', true);
      return;
    }
    dlabPushContext = { cfg: { ...cfg, deploy_json: deployJSON }, serverID: serverID || '', serverName: serverName || serverAddr || '' };
    if ($('dlab-push-error')) $('dlab-push-error').textContent = '';
    if ($('dlab-push-cfg-label')) {
      $('dlab-push-cfg-label').textContent = `Config: ${cfg.name} (${dlabCategoryLabel(cfg.category)} · ${String(cfg.protocol || '').toUpperCase()} / ${cfg.transport || ''})`;
    }

    const routeSel = $('dlab-push-route');
    const routeOpts = [];
    if (serverID && serverID !== 'this') {
      routeOpts.push(h('option', { value: serverID }, `Via ${serverName || serverAddr || 'Target Server'} Agent (recommended — reaches 127.0.0.1 & firewalled panels)`));
    }
    routeOpts.push(h('option', { value: 'direct' }, 'Direct from Panel host'));
    routeSel.replaceChildren(...routeOpts);

    // Pre-fill remark, suggested non-443 port (editable), and TLS cert paths if applicable.
    const cleanRemark = `PB-${String(cfg.name || 'DirectLab').replace(/^\d+[a-z]?-/i, '')}`;
    $('dlab-push-remark').value = cleanRemark;
    $('dlab-push-port').value = String(cfg.port || 2053);
    if (!$('dlab-push-url').value) {
      $('dlab-push-url').value = serverID && serverID !== 'this' ? 'http://127.0.0.1:2053' : '';
    }
    $('dlab-push-pass').value = '';
    $('dlab-push-2fa').value = '';
    $('dlab-push-fresh').checked = true;
    $('dlab-push-insecure').checked = true;

    let isTLS = false;
    let defCert = '';
    let defKey = '';
    try {
      const parsed = JSON.parse(deployJSON);
      const ss = typeof parsed.streamSettings === 'string' ? JSON.parse(parsed.streamSettings) : parsed.streamSettings;
      if (ss && ss.security === 'tls') {
        isTLS = true;
        const c0 = ss.tlsSettings && Array.isArray(ss.tlsSettings.certificates) ? ss.tlsSettings.certificates[0] : null;
        if (c0) {
          defCert = c0.certificateFile || '';
          defKey = c0.keyFile || '';
        }
      }
    } catch (_) {}
    if ($('dlab-push-tls-wrap')) $('dlab-push-tls-wrap').hidden = !isTLS;
    if ($('dlab-push-cert')) $('dlab-push-cert').value = defCert;
    if ($('dlab-push-key')) $('dlab-push-key').value = defKey;

    syncChoiceCards($('dlab-push-dialog'));
    openDialog($('dlab-push-dialog'));
    $('dlab-push-url').focus();
  }

  function dlabConfigActionButtons(c, opts) {
    const btns = [];
    const sessID = (opts && opts.sessionID) || '';
    const hasDeploy = Boolean(c.deploy_json) || Boolean(opts && opts.live && c.deploy_target);
    if (opts && opts.includeURI && c.uri) {
      btns.push(h('button', {
        type: 'button',
        onclick: (ev) => copyTextWithButton(c.uri, ev.currentTarget, 'Copy URI'),
      }, 'Copy URI'));
    }
    if (hasDeploy) {
      if (c.deploy_target === '3x-ui') {
        btns.push(h('button', {
          type: 'button',
          title: 'Copy JSON ready to paste into 3X-UI -> Inbounds -> Import Inbound',
          onclick: (ev) => dlabCopyDeployJSON(sessID, c, ev.currentTarget, 'Copy 3X-UI JSON'),
        }, 'Copy 3X-UI JSON'));
        btns.push(h('button', {
          type: 'button',
          class: 'primary',
          title: 'Create this inbound directly via 3X-UI API (one-time credentials)',
          onclick: (ev) => dlabOpenPush3XUI(sessID, c, opts && opts.serverID, opts && opts.serverName, opts && opts.serverAddr, ev.currentTarget),
        }, 'Push to 3X-UI'));
      } else if (c.deploy_target === 'sing-box') {
        btns.push(h('button', {
          type: 'button',
          title: 'Copy standalone sing-box server JSON config',
          onclick: (ev) => dlabCopyDeployJSON(sessID, c, ev.currentTarget, 'Copy sing-box JSON'),
        }, 'Copy sing-box JSON'));
      }
    }
    if (c.recipe) {
      const lbl = c.deploy_target === 'sing-box' ? 'Copy Info' : 'Copy Recipe';
      btns.push(h('button', {
        type: 'button',
        onclick: (ev) => copyTextWithButton(c.recipe, ev.currentTarget, lbl),
      }, lbl));
    }
    return btns;
  }

  function dlabConfigStatusPill(c, testerIP) {
    const hits = dlabHitsForTester(c, testerIP);
    const totalBytes = (Number(c.bytes_up) || 0) + (Number(c.bytes_down) || 0);
    const isWorking = testerIP && testerIP !== 'all' ? hits > 0 : c.status === 'working';
    const isHS = (!testerIP || testerIP === 'all') && c.status === 'handshake_only';
    if (isWorking) {
      if ((!testerIP || testerIP === 'all') && c.sustained) {
        return {
          rowCls: ' is-working',
          pillCls: 'badge badge-ok dlab-sustained-badge',
          text: `Sustained · ${dlabFormatBytes(totalBytes)} · ${plural(hits, 'hit')}`,
        };
      }
      if ((!testerIP || testerIP === 'all') && totalBytes > 0) {
        return {
          rowCls: ' is-working',
          pillCls: 'badge badge-ok',
          text: `Working (Ping) · ${dlabFormatBytes(totalBytes)} · ${plural(hits, 'hit')}`,
        };
      }
      return {
        rowCls: ' is-working',
        pillCls: 'badge badge-ok',
        text: `Working · ${plural(hits, 'hit')}`,
      };
    }
    if (isHS) {
      return {
        rowCls: ' is-handshake',
        pillCls: 'badge',
        text: `Handshake Only (${c.handshakes || 0}) · Dropped?`,
      };
    }
    return {
      rowCls: '',
      pillCls: 'meta-chip',
      text: testerIP && testerIP !== 'all' ? 'Not hit by this ISP' : 'Not hit yet',
    };
  }

  async function extendDirectLab(s, minutes, btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await api('POST', '/api/directlab/' + encodeURIComponent(s.id) + '/extend', { add_minutes: minutes });
      await loadDirectLabs(false);
      setStatus(`Extended Direct Lab on ${s.server_name || s.server_addr} by +${minutes} min (${dlabFormatRemain(res.remaining_sec)}).`);
    } catch (e) {
      setStatus(e.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function renderDirectLabs(labs) {
    dlabSessionsCache = labs || [];
    setDirectLabCount(dlabSessionsCache.length);
    const list = $('dlab-list');
    const empty = $('dlab-empty');
    if (!list || !empty) return;

    if (!dlabSessionsCache.length) {
      empty.hidden = false;
      list.replaceChildren();
      return;
    }
    empty.hidden = true;

    const cards = dlabSessionsCache.map((entry) => {
      const s = entry.session || {};
      const live = entry.live || null;
      const allCfgs = (live && Array.isArray(live.configs)) ? live.configs.slice() : [];
      const visitors = (live && Array.isArray(live.visitors)) ? live.visitors : [];
      const testers = dlabBuildTesters(visitors, allCfgs);
      const labelByIP = dlabIPMapFromTesters(testers);
      const remSec = live && typeof live.remaining_sec === 'number'
        ? live.remaining_sec
        : Math.max(0, Math.round((Date.parse(s.expires_at) - Date.now()) / 1000));

      if (!dlabCardState[s.id]) {
        dlabCardState[s.id] = { tester: 'all', filter: 'all', view: 'list', collapsed: false };
      }
      const ui = dlabCardState[s.id];
      if (ui.tester !== 'all' && !dlabTesterByKey(testers, ui.tester)) {
        ui.tester = 'all';
      }
      const activeTester = ui.tester === 'all' ? null : dlabTesterByKey(testers, ui.tester);

      const statusRank = { working: 0, handshake_only: 1, untested: 2 };
      allCfgs.sort((a, b) => {
        if (activeTester) {
          const ha = dlabHitsForTester(a, activeTester);
          const hb = dlabHitsForTester(b, activeTester);
          if ((ha > 0) !== (hb > 0)) return ha > 0 ? -1 : 1;
          if (ha !== hb) return hb - ha;
        }
        const ra = statusRank[a.status] ?? 3;
        const rb = statusRank[b.status] ?? 3;
        if (ra !== rb) return ra - rb;
        if (Boolean(a.sustained) !== Boolean(b.sustained)) return a.sustained ? -1 : 1;
        return (b.traffic_hits || 0) - (a.traffic_hits || 0);
      });

      const nWork = allCfgs.filter((c) => activeTester ? dlabHitsForTester(c, activeTester) > 0 : c.status === 'working').length;
      const nSust = allCfgs.filter((c) => c.sustained).length;
      const nHs = !activeTester ? allCfgs.filter((c) => c.status === 'handshake_only').length : 0;
      const nUntested = allCfgs.length - nWork - nHs;
      const hasIPv6 = allCfgs.some((c) => c.category === 'ipv6');
      const hasSingBox = allCfgs.some((c) => c.deploy_target === 'sing-box');

      const filteredCfgs = allCfgs.filter((c) => {
        if (ui.filter === 'working') {
          return activeTester ? dlabHitsForTester(c, activeTester) > 0 : c.status === 'working';
        }
        if (ui.filter === 'sustained') return Boolean(c.sustained);
        if (ui.filter === '3x-ui') return c.deploy_target === '3x-ui';
        if (ui.filter === 'sing-box') return c.deploy_target === 'sing-box';
        if (ui.filter === 'ipv6') return c.category === 'ipv6';
        return true;
      });

      const guestURL = s.guest_url || s.panel_guest_url || '';
      const subURL = s.sub_url || s.panel_sub_url || '';
      const fragSubURL = (live && live.frag_sub_url) || s.frag_sub_url || s.panel_frag_sub_url || '';
      const qrSrc = s.guest_token ? `/lab/${encodeURIComponent(s.guest_token)}/qr.svg` : '';

      const metaBadges = [
        h('span', { class: 'badge badge-accent' }, s.server_addr || 'Server'),
        live && live.server_ipv6 ? h('span', { class: 'badge' }, `IPv6 ${live.server_ipv6}`) : null,
        live && live.xray_version ? h('span', { class: 'badge' }, `Xray ${live.xray_version}`) : null,
        live && live.singbox_version ? h('span', { class: 'badge' }, `sing-box ${live.singbox_version}`) : null,
        live && live.https_port ? h('span', { class: 'badge' }, `HTTPS :${live.https_port}`) : null,
        live && live.open_udp_ports && live.open_udp_ports.length
          ? h('span', { class: 'badge' }, `UDP (${live.open_udp_ports.length} ports)`)
          : null,
        live && live.port_hop_range
          ? h('span', { class: 'badge' }, `Port-Hop ${live.port_hop_range}`)
          : null,
        dlabCertLabel(s.cert_source) ? h('span', { class: 'badge badge-ok' }, dlabCertLabel(s.cert_source)) : null,
        h('span', { class: 'badge' }, dlabFormatRemain(remSec)),
      ];

      const cfCreated = (s.cf_records || []).filter((r) => r.created_by_lab);
      const dnsLine = cfCreated.length
        ? h('div', { class: 'badges' },
            cfCreated.map((r) => h('span', { class: 'badge' },
              `${r.name} (${r.proxied ? 'CF Proxied' : 'DNS-Only'} · auto-deletes)`)))
        : null;

      const notesBox = (live && Array.isArray(live.notes) && live.notes.length)
        ? h('div', { class: 'muted small' }, live.notes.join(' '))
        : null;

      const portParts = [];
      if (live && Array.isArray(live.open_ports) && live.open_ports.length) {
        portParts.push(`TCP: ${live.open_ports.join(', ')}`);
      }
      if (live && Array.isArray(live.open_udp_ports) && live.open_udp_ports.length) {
        portParts.push(`UDP: ${live.open_udp_ports.join(', ')}`);
      }
      if (live && live.port_hop_range) {
        portParts.push(`UDP Hop: ${live.port_hop_range}`);
      }
      const portsBox = portParts.length
        ? h('div', { class: 'muted small mono' }, `Lab ports (allow in Oracle/AWS/cloud firewall if unreachable): ${portParts.join(' · ')}`)
        : null;

      const guestInput = h('input', { type: 'text', readonly: true, value: guestURL, 'aria-label': 'Guest test page URL' });
      const subInput = h('input', { type: 'text', readonly: true, value: subURL, 'aria-label': 'Subscription URL' });
      const fragSubRow = fragSubURL
        ? h('details', { class: 'small muted' },
            h('summary', null, 'Optional: Raw Xray JSON Fragment Subscription (already included in the main link above)'),
            h('div', { class: 'dlab-link-row' },
              h('input', { type: 'text', readonly: true, value: fragSubURL, 'aria-label': 'TLS Fragment JSON subscription URL' }),
              h('button', { type: 'button', onclick: (ev) => copyTextWithButton(fragSubURL, ev.currentTarget, 'Copy JSON Sub') }, 'Copy JSON Sub')))
        : null;

      const shareBox = h('div', { class: 'dlab-share-grid' },
        h('div', { class: 'dlab-share-links' },
          h('div', null,
            h('strong', null, 'Zero-Login Guest Test Link (send to tester in another city — includes 5 MB anti-throttling check)'),
            h('div', { class: 'dlab-link-row' },
              guestInput,
              h('button', { type: 'button', class: 'primary', onclick: (ev) => copyTextWithButton(guestURL, ev.currentTarget, 'Copy Guest Link') }, 'Copy Guest Link'),
              guestURL ? h('a', { class: 'dlab-open-btn', href: guestURL, target: '_blank', rel: 'noopener noreferrer' }, 'Open') : null)),
          h('div', null,
            h('strong', null, 'All-in-One Subscription URL — includes Fragment, Dual-Path, mKCP, Hysteria2, TUIC, AnyTLS & IPv6'),
            h('div', { class: 'dlab-link-row' },
              subInput,
              h('button', { type: 'button', onclick: (ev) => copyTextWithButton(subURL, ev.currentTarget, 'Copy Sub Link') }, 'Copy Sub Link'))),
          fragSubRow,
          dnsLine,
          notesBox,
          portsBox),
        qrSrc
          ? h('div', { class: 'dlab-qr-box' },
              h('img', { src: qrSrc, alt: 'Subscription QR Code', width: '156', height: '156' }),
              h('span', { class: 'dlab-qr-cap' }, 'Scan in v2rayNG / Hiddify'))
          : null);

      const visitorStrip = testers.length
        ? h('div', { class: 'dlab-visitors' },
            h('span', { class: 'small muted' }, 'Testers / ISPs seen:'),
            testers.map((t) => {
              const cls = 'dlab-chip-btn dlab-tester-chip'
                + (ui.tester === t.key ? ' is-active' : '')
                + (t.isCDN ? ' is-cdn' : '');
              const primary = dlabTesterShort(t);
              const subParts = [];
              if (t.isCDN) {
                subParts.push(plural(t.ips.length, 'edge IP'));
              } else {
                if (t.label && t.isp) subParts.push(t.isp);
                if (t.isp || t.label) subParts.push(dlabShortIP(t.ip));
                if (t.subFetches) subParts.push(`${t.subFetches} sub`);
              }
              return h('button', {
                type: 'button',
                class: cls,
                title: dlabTesterTooltip(t),
                onclick: () => {
                  ui.tester = ui.tester === t.key ? 'all' : t.key;
                  renderDirectLabs(dlabSessionsCache);
                },
              },
                h('span', { class: 'dlab-tester-name' }, primary),
                subParts.length ? h('span', { class: 'dlab-tester-meta' }, subParts.join(' · ')) : null);
            }))
        : h('p', { class: 'small muted' }, 'No tester has opened the Guest Link or fetched the subscription yet. Results update automatically every 10 seconds.');

      // Filter & View bar (Per-ISP selector + filter chips + List/Matrix toggle)
      const testerSel = h('select', {
        'aria-label': 'Filter by tester or ISP',
        onchange: (ev) => {
          ui.tester = ev.currentTarget.value || 'all';
          renderDirectLabs(dlabSessionsCache);
        },
      }, [
        h('option', { value: 'all', selected: ui.tester === 'all' }, `All Testers / ISPs (${testers.length})`),
        ...testers.map((t) => h('option', { value: t.key, selected: ui.tester === t.key }, dlabTesterDisplay(t))),
      ]);

      const chipDefs = [
        ['all', `All (${allCfgs.length})`],
        ['working', `Working (${nWork})`],
        ['sustained', `Sustained (${nSust})`],
        ['3x-ui', '3X-UI Ready'],
      ];
      if (hasSingBox) chipDefs.push(['sing-box', 'sing-box Only']);
      if (hasIPv6) chipDefs.push(['ipv6', 'IPv6']);

      const filterBar = h('div', { class: 'dlab-filter-bar' },
        h('div', { class: 'dlab-filter-group' },
          testers.length ? testerSel : null,
          chipDefs.map(([key, lbl]) => h('button', {
            type: 'button',
            class: 'dlab-chip-btn' + (ui.filter === key ? ' is-active' : ''),
            onclick: () => {
              ui.filter = key;
              renderDirectLabs(dlabSessionsCache);
            },
          }, lbl))),
        h('div', { class: 'dlab-filter-group' },
          h('button', {
            type: 'button',
            class: 'dlab-chip-btn' + (ui.view === 'list' ? ' is-active' : ''),
            onclick: () => {
              ui.view = 'list';
              renderDirectLabs(dlabSessionsCache);
            },
          }, 'Cards'),
          h('button', {
            type: 'button',
            class: 'dlab-chip-btn' + (ui.view === 'matrix' ? ' is-active' : ''),
            disabled: testers.length === 0,
            title: testers.length ? 'Compare all configs side-by-side per ISP / tester' : 'Available once at least 1 tester hits the lab',
            onclick: () => {
              ui.view = 'matrix';
              renderDirectLabs(dlabSessionsCache);
            },
          }, 'ISP Matrix')));

      let bodyContent;
      if (ui.view === 'matrix' && testers.length > 0) {
        bodyContent = h('div', { class: 'dlab-matrix-wrap' },
          h('table', { class: 'dlab-matrix' },
            h('thead', null,
              h('tr', null,
                h('th', null, 'Config'),
                h('th', null, 'Type'),
                h('th', null, 'Traffic'),
                ...testers.map((t) => h('th', { class: 'is-col-center', title: dlabTesterTooltip(t) }, dlabTesterShort(t))),
                h('th', null, 'Deploy'))),
            h('tbody', null,
              filteredCfgs.map((c) => {
                const totB = (Number(c.bytes_up) || 0) + (Number(c.bytes_down) || 0);
                const bwCell = c.sustained
                  ? h('span', { class: 'badge badge-ok' }, `Sustained · ${dlabFormatBytes(totB)}`)
                  : (totB > 0 ? h('span', { class: 'meta-chip' }, dlabFormatBytes(totB)) : h('span', { class: 'muted' }, '—'));
                return h('tr', null,
                  h('td', null, h('strong', null, c.name)),
                  h('td', null, h('span', { class: 'meta-chip' }, dlabCategoryLabel(c.category))),
                  h('td', null, bwCell),
                  ...testers.map((t) => {
                    const cnt = dlabHitsForTester(c, t);
                    return cnt > 0
                      ? h('td', { class: 'is-cell-ok' }, `✓ ${cnt}`)
                      : h('td', { class: 'is-cell-none' }, '—');
                  }),
                  h('td', null,
                    h('div', { class: 'dlab-cfg-actions' },
                      dlabConfigActionButtons(c, { live: true, sessionID: s.id, includeURI: false, serverID: s.server_id, serverName: s.server_name, serverAddr: s.server_addr }))));
              }))));
      } else {
        const cfgRows = filteredCfgs.map((c) => {
          const stInfo = dlabConfigStatusPill(c, activeTester);
          const ipInfo = dlabConfigIPLabels(c, labelByIP);
          const ipNote = ipInfo.labels.length
            ? h('span', { class: 'meta-chip', title: ipInfo.ips.join(', ') }, ipInfo.labels.join(', '))
            : null;
          const isUDPPort = c.category === 'udp-mkcp' || c.protocol === 'hysteria2' || c.protocol === 'tuic';
          return h('div', { class: 'dlab-cfg-row' + stInfo.rowCls },
            h('div', { class: 'dlab-cfg-main' },
              h('div', { class: 'dlab-cfg-top' },
                h('span', { class: stInfo.pillCls }, stInfo.text),
                h('strong', null, c.name),
                h('span', { class: 'meta-chip' }, dlabCategoryLabel(c.category)),
                h('span', { class: 'meta-chip mono' }, isUDPPort ? `UDP :${c.port}` : `:${c.port}`),
                ipNote),
              h('div', { class: 'dlab-cfg-recipe' }, c.recipe)),
            h('div', { class: 'dlab-cfg-actions' },
              dlabConfigActionButtons(c, { live: true, sessionID: s.id, includeURI: true, serverID: s.server_id, serverName: s.server_name, serverAddr: s.server_addr })));
        });
        bodyContent = cfgRows.length
          ? h('div', { class: 'dlab-cfg-list' }, cfgRows)
          : h('p', { class: 'small muted' }, 'No configs match the active filter.');
      }

      const errNote = entry.error
        ? h('p', { class: 'problem' }, `Status warning: ${entry.error}`)
        : null;

      return h('article', { class: 'card dlab-card' + (ui.collapsed ? ' is-collapsed' : ''), 'data-scroll-anchor': 'dlab:' + s.id },
        h('div', { class: 'dlab-head' },
          h('div', null,
            h('h3', null, `Direct Lab — ${s.server_name || s.server_addr}`),
            h('div', { class: 'badges' }, metaBadges)),
          h('div', { class: 'actions' },
            dlabSessionsCache.length > 1
              ? h('button', {
                  type: 'button',
                  onclick: () => {
                    ui.collapsed = !ui.collapsed;
                    renderDirectLabs(dlabSessionsCache);
                  },
                }, ui.collapsed ? 'Expand' : 'Collapse')
              : null,
            h('button', {
              type: 'button',
              title: 'Extend timer by 30 minutes',
              onclick: (ev) => extendDirectLab(s, 30, ev.currentTarget),
            }, '+30m'),
            h('button', {
              type: 'button',
              title: 'Extend timer by 1 hour',
              onclick: (ev) => extendDirectLab(s, 60, ev.currentTarget),
            }, '+1h'),
            h('button', {
              type: 'button',
              onclick: (ev) => {
                const md = dlabBuildMarkdownSummary({
                  serverName: s.server_name,
                  serverAddr: s.server_addr,
                  serverIPv6: live && live.server_ipv6,
                  timeLabel: s.started_at,
                }, allCfgs, visitors);
                copyTextWithButton(md, ev.currentTarget, 'Copy Summary');
              },
            }, 'Copy Summary'),
            h('button', {
              type: 'button',
              class: 'danger-text',
              onclick: () => confirmStopDirectLab(s),
            }, 'Stop & Wipe All'))),
        errNote,
        ui.collapsed
          ? h('div', { class: 'dlab-score-summary' },
              h('span', { class: 'badge badge-ok' }, `${nWork} Working`),
              h('span', { class: 'badge badge-ok' }, `${nSust} Sustained (>512 KB)`),
              h('span', { class: 'meta-chip' }, `${allCfgs.length} configs`),
              guestURL ? h('a', { class: 'dlab-open-btn', href: guestURL, target: '_blank', rel: 'noopener noreferrer' }, 'Open Guest Link') : null)
          : [
              shareBox,
              visitorStrip,
              h('div', { class: 'dlab-score-summary' },
                h('span', { class: 'badge badge-ok' }, `${nWork} Working`),
                h('span', { class: 'badge badge-ok' }, `${nSust} Sustained (>512 KB)`),
                ui.tester === 'all' ? h('span', { class: 'badge' }, `${nHs} Handshake Only`) : null,
                h('span', { class: 'meta-chip' }, `${nUntested} Untested`),
                h('span', { class: 'small muted' }, `(${allCfgs.length} total test configs)`)),
              filterBar,
              bodyContent,
            ]);
    });

    const jumpBar = dlabSessionsCache.length > 1
      ? h('div', { class: 'dlab-jump-bar' },
          h('span', { class: 'small muted' }, `Active Labs (${dlabSessionsCache.length}):`),
          dlabSessionsCache.map((entry) => {
            const s = entry.session || {};
            const live = entry.live || null;
            const cfgs = (live && Array.isArray(live.configs)) ? live.configs : [];
            const work = cfgs.filter((c) => c.status === 'working').length;
            const remSec = live && typeof live.remaining_sec === 'number'
              ? live.remaining_sec
              : Math.max(0, Math.round((Date.parse(s.expires_at) - Date.now()) / 1000));
            return h('button', {
              type: 'button',
              class: 'dlab-chip-btn dlab-tester-chip',
              onclick: () => {
                if (dlabCardState[s.id]) dlabCardState[s.id].collapsed = false;
                renderDirectLabs(dlabSessionsCache);
                const el = list.querySelector(`[data-scroll-anchor="dlab:${CSS.escape(s.id)}"]`);
                if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
              },
            },
              h('span', { class: 'dlab-tester-name' }, s.server_name || s.server_addr || 'Lab'),
              h('span', { class: 'dlab-tester-meta' }, `${work}/${cfgs.length} working · ${dlabFormatRemain(remSec)}`));
          }))
      : null;

    keepFocus(() => list.replaceChildren(...(jumpBar ? [jumpBar, ...cards] : cards)));
  }

  function renderDirectLabHistory(history) {
    dlabHistoryCache = Array.isArray(history) ? history : [];
    const wrap = $('dlab-history-wrap');
    const list = $('dlab-history-list');
    const cnt = $('dlab-history-count');
    if (!wrap || !list) return;
    if (cnt) cnt.textContent = String(dlabHistoryCache.length);
    if (!dlabHistoryCache.length) {
      wrap.hidden = true;
      list.replaceChildren();
      return;
    }
    wrap.hidden = false;

    const cards = dlabHistoryCache.map((rep) => {
      const cfgs = (rep.configs || []).slice().sort((a, b) => {
        const aw = a.status === 'working' ? 0 : 1;
        const bw = b.status === 'working' ? 0 : 1;
        if (aw !== bw) return aw - bw;
        if (Boolean(a.sustained) !== Boolean(b.sustained)) return a.sustained ? -1 : 1;
        return (b.traffic_hits || 0) - (a.traffic_hits || 0);
      });
      const testers = dlabBuildTesters(rep.visitors || [], cfgs);
      const labelByIP = dlabIPMapFromTesters(testers);
      const ended = rep.ended_at ? new Date(rep.ended_at).toLocaleString() : '';
      const workingCfgs = cfgs.filter((c) => c.status === 'working');
      const rows = (workingCfgs.length ? workingCfgs : cfgs.slice(0, 8)).map((c) => {
        const stInfo = dlabConfigStatusPill(c, 'all');
        const ipInfo = dlabConfigIPLabels(c, labelByIP);
        return h('div', { class: 'dlab-cfg-row' + stInfo.rowCls },
          h('div', { class: 'dlab-cfg-main' },
            h('div', { class: 'dlab-cfg-top' },
              h('span', { class: stInfo.pillCls }, stInfo.text),
              h('strong', null, c.name),
              h('span', { class: 'meta-chip' }, dlabCategoryLabel(c.category)),
              h('span', { class: 'meta-chip mono' }, `:${c.port}`),
              ipInfo.labels.length ? h('span', { class: 'meta-chip', title: ipInfo.ips.join(', ') }, ipInfo.labels.join(', ')) : null),
            h('div', { class: 'dlab-cfg-recipe' }, c.recipe)),
          h('div', { class: 'dlab-cfg-actions' },
            dlabConfigActionButtons(c, { live: false, sessionID: rep.id, includeURI: false, serverID: rep.server_id, serverName: rep.server_name, serverAddr: rep.server_addr })));
      });

      return h('details', { class: 'card dlab-hist-card' },
        h('summary', null,
          h('div', null,
            h('strong', null, `${rep.server_name || rep.server_addr} `),
            h('span', { class: 'small muted' }, `${rep.server_addr || ''} · ${ended}`),
            h('div', { class: 'badges' },
              h('span', { class: rep.working_count > 0 ? 'badge badge-ok' : 'meta-chip' }, `${rep.working_count || 0}/${rep.total_configs || cfgs.length} Working`),
              rep.sustained_count > 0 ? h('span', { class: 'badge badge-ok' }, `${rep.sustained_count} Sustained`) : null,
              h('span', { class: 'meta-chip' }, rep.end_reason || 'finished'),
              testers.slice(0, 4).map((t) => h('span', { class: 'badge badge-accent' }, dlabTesterShort(t))))),
          h('div', { class: 'actions' },
            h('button', {
              type: 'button',
              onclick: (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                const md = dlabBuildMarkdownSummary({
                  serverName: rep.server_name,
                  serverAddr: rep.server_addr,
                  serverIPv6: rep.server_ipv6,
                  timeLabel: ended,
                }, cfgs, rep.visitors || []);
                copyTextWithButton(md, ev.currentTarget, 'Copy Report');
              },
            }, 'Copy Report'),
            h('button', {
              type: 'button',
              class: 'danger-text',
              onclick: async (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                try {
                  await api('DELETE', '/api/directlab/history/' + encodeURIComponent(rep.id));
                  await loadDirectLabs(false);
                } catch (e) {
                  setStatus(e.message, true);
                }
              },
            }, 'Delete'))),
        h('div', { class: 'dlab-hist-body' },
          workingCfgs.length
            ? h('div', { class: 'small muted' }, `Showing ${workingCfgs.length} working config(s) archived from this run (use Copy Report for full Markdown summary).`)
            : h('div', { class: 'small muted' }, 'No configs received verified traffic hits during this run.'),
          h('div', { class: 'dlab-cfg-list' }, rows)));
    });

    keepFocus(() => list.replaceChildren(...cards));
  }

  async function loadDirectLabs(bg) {
    try {
      const data = await api('GET', '/api/directlab');
      if ($('dlab-error')) $('dlab-error').textContent = '';
      renderDirectLabs(data.labs || []);
      renderDirectLabHistory(data.history || []);
    } catch (e) {
      if (!bg && $('dlab-error')) $('dlab-error').textContent = e.message;
    }
  }

  function confirmStopDirectLab(s) {
    const cfCnt = (s.cf_records || []).filter((r) => r.created_by_lab).length;
    const cfMsg = cfCnt ? ` and delete ${plural(cfCnt, 'temporary Cloudflare DNS record')}` : '';
    openConfirm(
      `Stop & wipe Direct Lab on ${s.server_name || s.server_addr}?`,
      `This archives a snapshot of the results into Past Lab Reports, stops the isolated temporary Xray/sing-box instance, closes temporary lab ports, wipes all ephemeral SSL certificates/keys from the server${cfMsg}, and invalidates the Guest Test Link immediately.`,
      'Stop & Wipe All',
      async () => {
        const res = await api('POST', '/api/directlab/' + encodeURIComponent(s.id) + '/stop');
        await loadDirectLabs(false);
        const delNote = res.deleted_dns ? ` Deleted ${plural(res.deleted_dns, 'temporary Cloudflare DNS record')}.` : '';
        setStatus(`Direct Lab stopped, report archived, and ephemeral SSL certificates wiped.${delNote}`);
      },
    );
  }

  function syncDlabDomainInputs() {
    const incReal = $('dlab-inc-reality') && $('dlab-inc-reality').checked;
    const incDir = $('dlab-inc-direct') && $('dlab-inc-direct').checked;
    const incCDN = $('dlab-inc-cdn') && $('dlab-inc-cdn').checked;
    if ($('dlab-reality-wrap')) $('dlab-reality-wrap').hidden = !incReal;
    if ($('dlab-domains-box')) $('dlab-domains-box').hidden = !incDir && !incCDN;
    if ($('dlab-direct-wrap')) $('dlab-direct-wrap').hidden = !incDir;
    if ($('dlab-cdn-wrap')) $('dlab-cdn-wrap').hidden = !incCDN;

    const selVal = ($('dlab-cf-zone') && $('dlab-cf-zone').value) || '';
    const zone = dlabZonesCache.find((z) => `${z.account_id}|${z.id}` === selVal) || null;
    if ($('dlab-cf-hint')) {
      $('dlab-cf-hint').textContent = zone
        ? `Using Cloudflare zone "${zone.name}": PortBridge will auto-create temporary A record(s), issue an ephemeral Let's Encrypt SSL cert via DNS-01 (works even if port 80/443 are busy), and delete everything automatically when the lab expires.`
        : 'Manual mode: enter full subdomain(s) already pointing to this server (reuses an existing SSL cert on the server if found, or falls back to a temporary cert). Connect Cloudflare in the DNS tab for 1-click auto-DNS & Let\'s Encrypt SSL.';
    }
    const fmtPreview = (raw, mode) => {
      const v = (raw || '').trim().replace(/\.$/, '').toLowerCase();
      if (!v) return '';
      if (!zone) return `${v} (${mode})`;
      const fqdn = v.includes('.') ? v : `${v}.${zone.name}`;
      return `${fqdn} · ${mode}`;
    };
    if ($('dlab-direct-preview')) {
      $('dlab-direct-preview').textContent = fmtPreview($('dlab-direct-sub').value, 'DNS-only · Real TLS + Decoy');
    }
    if ($('dlab-cdn-preview')) {
      $('dlab-cdn-preview').textContent = fmtPreview($('dlab-cdn-sub').value, 'CF Proxied · Orange Cloud');
    }
    syncChoiceCards($('dlab-dialog'));
  }

  async function probeSelectedDlabServer() {
    const box = $('dlab-probe-box');
    const srvID = $('dlab-server') ? $('dlab-server').value : '';
    if (!box || !srvID) return;
    box.className = 'dlab-probe-box muted small';
    box.textContent = 'Inspecting server for Xray-core, IPv6, and free HTTPS ports…';
    try {
      const info = await api('POST', '/api/directlab/probe', { server_id: srvID });
      const xrNote = info.xray_found
        ? `Xray ${info.xray_version || 'detected'} ready`
        : 'Xray auto-downloads (~16 MB once)';
      const sbNote = info.singbox_found
        ? `sing-box ${info.singbox_version || 'detected'} ready`
        : 'sing-box auto-downloads if Next-Gen checked';
      const v6Input = $('dlab-inc-ipv6');
      const v6Note = $('dlab-ipv6-note');
      if (v6Input) {
        if (info.ipv6) {
          v6Input.disabled = false;
          v6Input.checked = true;
          if (v6Note) v6Note.textContent = `Detected: ${info.ipv6}`;
        } else {
          v6Input.checked = false;
          v6Input.disabled = true;
          if (v6Note) v6Note.textContent = '(No public IPv6 detected on this server)';
        }
        syncChoiceCards($('dlab-dialog'));
      }
      box.className = 'dlab-probe-box is-ok small';
      const v6Banner = info.ipv6 ? ` · IPv6 ${info.ipv6}` : ' · IPv4 only';
      const p443 = info.port_443_free
        ? 'Port 443 is FREE (ideal — Reality + Direct Real TLS + Decoy Website + CF CDN will all share :443!)'
        : `Port 443 is used${info.port_443_owner ? ' by ' + info.port_443_owner : ''} — lab will use free Cloudflare HTTPS port ${(info.free_cf_https && info.free_cf_https[0]) || 8443} safely without touching live services.`;
      box.textContent = `Ready · ${xrNote} · ${sbNote}${v6Banner} · ${p443}`;
    } catch (e) {
      box.className = 'dlab-probe-box is-bad small';
      box.textContent = e.message;
    }
  }

  async function openStartDirectLabDialog() {
    if ($('dlab-form-error')) $('dlab-form-error').textContent = '';
    if (!serversCache.length) {
      await loadServers(false);
    }
    const sel = $('dlab-server');
    const ordered = serversCache.slice().sort((a, b) => {
      if (a.group === 'foreign' && b.group !== 'foreign') return -1;
      if (b.group === 'foreign' && a.group !== 'foreign') return 1;
      return (a.name || '').localeCompare(b.name || '');
    });
    if (!ordered.length) {
      setStatus('Add a Foreign server first before starting a Direct Config Lab.', true);
      return;
    }
    sel.replaceChildren(...ordered.map((s) => {
      const role = s.group === 'foreign' ? 'Foreign' : (s.group === 'relay' ? 'Relay' : 'Server');
      return h('option', { value: s.id }, `${s.name || s.address} (${role} · ${s.address || 'local'})${s.online ? '' : ' [offline]'}`);
    }));

    // Load Cloudflare zones for 1-click auto-DNS + Let's Encrypt DNS-01 SSL
    const zSel = $('dlab-cf-zone');
    dlabZonesCache = [];
    try {
      const zData = await api('GET', '/api/cf/zones');
      dlabZonesCache = zData.zones || [];
    } catch (_) {
      dlabZonesCache = [];
    }
    const zOpts = [h('option', { value: '' }, 'Manual subdomains (no Cloudflare auto-DNS)')];
    for (const z of dlabZonesCache) {
      zOpts.push(h('option', { value: `${z.account_id}|${z.id}` }, `${z.name} (${z.account_name || 'Cloudflare'}) — Auto DNS + Let's Encrypt SSL`));
    }
    zSel.replaceChildren(...zOpts);
    const suf = dlabRandSuffix();
    if (dlabZonesCache.length > 0) {
      zSel.value = `${dlabZonesCache[0].account_id}|${dlabZonesCache[0].id}`;
      $('dlab-direct-sub').value = `dl-${suf}`;
      $('dlab-cdn-sub').value = `cf-${suf}`;
      $('dlab-inc-direct').checked = true;
      $('dlab-inc-cdn').checked = true;
      $('dlab-inc-fragment').checked = true;
    } else {
      zSel.value = '';
      $('dlab-direct-sub').value = '';
      $('dlab-cdn-sub').value = '';
      $('dlab-inc-direct').checked = false;
      $('dlab-inc-cdn').checked = false;
      $('dlab-inc-fragment').checked = false;
    }
    $('dlab-inc-reality').checked = true;
    $('dlab-inc-plain').checked = true;
    $('dlab-inc-udp').checked = true;
    $('dlab-inc-nextgen').checked = true;
    if ($('dlab-inc-ipv6')) {
      $('dlab-inc-ipv6').checked = false;
      $('dlab-inc-ipv6').disabled = false;
    }
    if ($('dlab-ipv6-note')) $('dlab-ipv6-note').textContent = '';
    $('dlab-reality-snis').value = '';
    $('dlab-clean-cf').value = '';

    syncDlabDomainInputs();
    syncDlabTTLInput(false);
    openDialog($('dlab-dialog'));
    probeSelectedDlabServer();
  }

  function resolveDlabTTLMinutes() {
    const sel = $('dlab-ttl');
    if (!sel) return 60;
    if (sel.value !== 'custom') return Number(sel.value || 60);
    const rawVal = Number($('dlab-ttl-custom-val') ? $('dlab-ttl-custom-val').value : 0);
    const unit = Number($('dlab-ttl-custom-unit') ? $('dlab-ttl-custom-unit').value : 1);
    if (!Number.isFinite(rawVal) || rawVal <= 0 || !Number.isFinite(unit) || unit <= 0) return 0;
    return Math.round(rawVal * unit);
  }

  function syncDlabTTLInput(focusInput) {
    const sel = $('dlab-ttl');
    const wrap = $('dlab-ttl-custom-wrap');
    const valEl = $('dlab-ttl-custom-val');
    const unitEl = $('dlab-ttl-custom-unit');
    const hint = $('dlab-ttl-custom-hint');
    if (!sel || !wrap) return;
    const isCustom = sel.value === 'custom';
    wrap.hidden = !isCustom;
    if (hint) hint.hidden = !isCustom;
    if (!isCustom) return;
    const unit = Number(unitEl ? unitEl.value : 1) || 1;
    if (valEl) {
      valEl.min = unit === 1 ? '5' : '1';
      valEl.max = String(Math.floor(10080 / unit));
    }
    const totalMin = resolveDlabTTLMinutes();
    if (hint) {
      if (totalMin >= 5 && totalMin <= 10080) {
        hint.textContent = `Auto-wipes after ${dlabFormatRemain(totalMin * 60).replace(/ left$/, '')} (${totalMin} min). Range: 5 min – 7 days.`;
      } else {
        hint.textContent = 'Enter a duration between 5 minutes and 7 days (10080 minutes).';
      }
    }
    if (focusInput && valEl) {
      valEl.focus();
      valEl.select();
    }
  }

  if ($('dlab-new-btn')) $('dlab-new-btn').addEventListener('click', openStartDirectLabDialog);
  if ($('dlab-empty-start')) $('dlab-empty-start').addEventListener('click', openStartDirectLabDialog);
  if ($('dlab-refresh')) $('dlab-refresh').addEventListener('click', () => loadDirectLabs(false));
  if ($('dlab-cancel')) $('dlab-cancel').addEventListener('click', () => $('dlab-dialog').close());
  if ($('dlab-push-cancel')) $('dlab-push-cancel').addEventListener('click', () => $('dlab-push-dialog').close());
  if ($('dlab-history-clear')) {
    $('dlab-history-clear').addEventListener('click', () => {
      openConfirm(
        'Clear all archived Direct Lab reports?',
        'This deletes all saved past lab snapshots from the panel. Active labs are not affected.',
        'Clear History',
        async () => {
          await api('DELETE', '/api/directlab/history');
          await loadDirectLabs(false);
          setStatus('Cleared Direct Lab history.');
        },
      );
    });
  }
  if ($('dlab-server')) $('dlab-server').addEventListener('change', probeSelectedDlabServer);
  if ($('dlab-ttl')) $('dlab-ttl').addEventListener('change', () => syncDlabTTLInput(true));
  if ($('dlab-ttl-custom-unit')) {
    $('dlab-ttl-custom-unit').addEventListener('change', () => {
      const valEl = $('dlab-ttl-custom-val');
      const unit = Number($('dlab-ttl-custom-unit').value || 1) || 1;
      if (valEl) {
        const cur = Number(valEl.value || 0);
        const maxForUnit = Math.floor(10080 / unit);
        if (!Number.isFinite(cur) || cur <= 0 || cur > maxForUnit) {
          valEl.value = unit === 1440 ? '2' : (unit === 60 ? '3' : '90');
        } else if (unit === 1 && cur < 5) {
          valEl.value = '15';
        }
      }
      syncDlabTTLInput(false);
    });
  }
  if ($('dlab-ttl-custom-val')) $('dlab-ttl-custom-val').addEventListener('input', () => syncDlabTTLInput(false));
  for (const id of ['dlab-inc-reality', 'dlab-inc-direct', 'dlab-inc-cdn', 'dlab-inc-plain', 'dlab-inc-udp', 'dlab-inc-fragment', 'dlab-inc-nextgen', 'dlab-inc-ipv6', 'dlab-cf-zone']) {
    if ($(id)) $(id).addEventListener('change', syncDlabDomainInputs);
  }
  for (const id of ['dlab-direct-sub', 'dlab-cdn-sub']) {
    if ($(id)) $(id).addEventListener('input', syncDlabDomainInputs);
  }

  if ($('dlab-push-form')) {
    $('dlab-push-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('dlab-push-error');
      err.textContent = '';
      if (!dlabPushContext || !dlabPushContext.cfg) {
        err.textContent = 'No config selected.';
        return;
      }
      const panelURL = $('dlab-push-url').value.trim();
      const username = $('dlab-push-user').value.trim();
      const password = $('dlab-push-pass').value;
      const twoFA = $('dlab-push-2fa').value.trim();
      const remark = $('dlab-push-remark').value.trim();
      const port = Number($('dlab-push-port').value || 0);
      const certPath = $('dlab-push-tls-wrap') && !$('dlab-push-tls-wrap').hidden ? $('dlab-push-cert').value.trim() : '';
      const keyPath = $('dlab-push-tls-wrap') && !$('dlab-push-tls-wrap').hidden ? $('dlab-push-key').value.trim() : '';
      const serverID = $('dlab-push-route').value || 'direct';

      if (!panelURL || !username || !password) {
        err.textContent = 'Enter your 3X-UI panel URL, username, and password.';
        return;
      }
      if (!port || port < 1 || port > 65535) {
        err.textContent = 'Enter a valid inbound port between 1 and 65535.';
        return;
      }

      const btn = $('dlab-push-submit');
      btn.disabled = true;
      btn.classList.add('is-loading');
      try {
        const res = await api('POST', '/api/directlab/push-3xui', {
          server_id: serverID,
          panel_url: panelURL,
          username,
          password,
          two_factor_code: twoFA,
          allow_insecure: Boolean($('dlab-push-insecure').checked),
          inbound_json: dlabPushContext.cfg.deploy_json,
          remark,
          port,
          cert_path: certPath,
          key_path: keyPath,
          fresh_creds: Boolean($('dlab-push-fresh').checked),
        });
        $('dlab-push-pass').value = '';
        $('dlab-push-2fa').value = '';
        $('dlab-push-dialog').close();
        setStatus(`Created inbound "${res.remark || remark}" on port ${res.port || port} in 3X-UI${res.inbound_id ? ` (ID #${res.inbound_id})` : ''}!`);
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
      }
    });
  }

  if ($('dlab-form')) {
    $('dlab-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('dlab-form-error');
      err.textContent = '';

      const srvID = $('dlab-server').value;
      const ttlMin = resolveDlabTTLMinutes();
      if (!Number.isFinite(ttlMin) || ttlMin < 5 || ttlMin > 10080) {
        err.textContent = 'Expiration duration must be between 5 minutes and 7 days (10080 minutes).';
        if ($('dlab-ttl') && $('dlab-ttl').value === 'custom' && $('dlab-ttl-custom-val')) {
          $('dlab-ttl-custom-val').focus();
        }
        return;
      }
      const selZone = $('dlab-cf-zone').value || '';
      const zone = dlabZonesCache.find((z) => `${z.account_id}|${z.id}` === selZone) || null;
      const incReality = $('dlab-inc-reality').checked;
      const incDirect = $('dlab-inc-direct').checked;
      const incCDN = $('dlab-inc-cdn').checked;
      const incPlain = $('dlab-inc-plain').checked;
      const incUDP = $('dlab-inc-udp').checked;
      const incFragment = $('dlab-inc-fragment').checked;
      const incNextGen = $('dlab-inc-nextgen').checked;
      const incIPv6 = Boolean($('dlab-inc-ipv6') && $('dlab-inc-ipv6').checked && !$('dlab-inc-ipv6').disabled);
      const realitySNIs = ($('dlab-reality-snis').value || '')
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 3);
      const directSub = $('dlab-direct-sub').value.trim();
      const cdnSub = $('dlab-cdn-sub').value.trim();
      const cleanCF = $('dlab-clean-cf').value.trim();

      if (!incReality && !incDirect && !incCDN && !incPlain && !incUDP && !incFragment && !incNextGen) {
        err.textContent = 'Select at least one test group.';
        return;
      }
      if (incDirect && !directSub) {
        err.textContent = 'Enter a Direct Real TLS subdomain (or uncheck Direct Real TLS).';
        $('dlab-direct-sub').focus();
        return;
      }
      if (incCDN && !cdnSub) {
        err.textContent = 'Enter a Cloudflare CDN subdomain (or uncheck Cloudflare CDN).';
        $('dlab-cdn-sub').focus();
        return;
      }

      const btn = $('dlab-submit');
      btn.disabled = true;
      btn.classList.add('is-loading');
      try {
        const res = await api('POST', '/api/directlab/start', {
          server_id: srvID,
          ttl_minutes: ttlMin,
          cf_account_id: zone ? zone.account_id : '',
          cf_zone_id: zone ? zone.id : '',
          cf_zone_name: zone ? zone.name : '',
          direct_sub: incDirect ? directSub : '',
          cdn_sub: incCDN ? cdnSub : '',
          clean_cf_ip: cleanCF,
          include_reality: incReality,
          include_direct: incDirect,
          include_cdn: incCDN,
          include_plain: incPlain,
          include_udp: incUDP,
          include_fragment: incFragment,
          include_nextgen: incNextGen,
          include_ipv6: incIPv6,
          reality_snis: incReality ? realitySNIs : [],
        });
        $('dlab-dialog').close();
        selectTab('directlab', false);
        const srvObj = serversCache.find((s) => s.id === srvID);
        const srvName = (srvObj && (srvObj.name || srvObj.address)) || 'Server';
        followJob(
          res.job,
          `Starting Direct Config Lab on ${srvName}`,
          `Direct Config Lab is live on ${srvName}! Send the zero-login Guest Link or QR to your tester.`,
          'Could not start Direct Config Lab.',
        );
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.classList.remove('is-loading');
        btn.disabled = false;
      }
    });
  }

  // ------------------------------------------------------------------- start

  (async () => {
    syncChoiceCards();
    try {
      enter(await api('GET', '/api/me'));
    } catch (e) {
      if (e.status !== 401) showLogin(e.message);
    }
  })();
})();
