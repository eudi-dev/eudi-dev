(function() {
  'use strict';

  // Credential format identifiers (OpenID4VCI 1.0 Appendix A) and their labels.
  const FORMATS = { SDJWT: 'dc+sd-jwt', MDOC: 'mso_mdoc', JWTVC: 'jwt_vc_json' };
  const FORMAT_LABELS = {
    [FORMATS.SDJWT]: { short: 'SD-JWT', long: 'SD-JWT VC' },
    [FORMATS.MDOC]: { short: 'mdoc', long: 'mdoc' },
    [FORMATS.JWTVC]: { short: 'JWT VC', long: 'JWT VC' },
  };
  const formatOptions = (formats) => formats.map(f => '<option value="' + f + '">' + FORMAT_LABELS[f].long + '</option>').join('');
  // The API answers errors with error and error_description (RFC 6749 §5.2).
  const apiErrorText = (result, resp) => (result && (result.error_description || result.error)) || ('HTTP ' + resp.status);

  // CSS chooses the menu layout. JavaScript only controls whether it is open.
  const menuToggle = document.getElementById('header-menu-toggle');
  const headerLinks = document.getElementById('header-links');
  if (menuToggle && headerLinks) {
    menuToggle.addEventListener('click', () => {
      const open = headerLinks.classList.toggle('open');
      menuToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    headerLinks.addEventListener('click', (e) => {
      if (e.target.tagName === 'A') {
        headerLinks.classList.remove('open');
        menuToggle.setAttribute('aria-expanded', 'false');
      }
    });
  }
  // A submenu opens on its entry and closes on a choice, Escape or a click
  // elsewhere.
  document.querySelectorAll('.header-submenu-toggle').forEach(toggle => {
    const submenu = document.getElementById(toggle.getAttribute('aria-controls'));
    const setOpen = open => {
      submenu.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
    };
    toggle.addEventListener('click', (e) => {
      e.stopPropagation();
      setOpen(submenu.hidden);
    });
    submenu.addEventListener('click', (e) => { if (e.target.tagName === 'A') setOpen(false); });
    document.addEventListener('click', (e) => { if (!submenu.hidden && !submenu.contains(e.target)) setOpen(false); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !submenu.hidden) { setOpen(false); toggle.focus(); } });
    toggle.parentElement.addEventListener('focusout', (e) => {
      if (!submenu.hidden && !toggle.parentElement.contains(e.relatedTarget)) setOpen(false);
    });
  });

  const pageParams = new URLSearchParams(window.location.search);
  // Keep the consent owner in sessionStorage for reloads and remove it from shareable
  // URLs.
  const actingOwner = readActingOwner();
  // The tab id names this page load. The wallet sends an issuer sign-in to one
  // page only, because the issuer accepts each authorization request once.
  // Unlike randomUUID, getRandomValues also works on plain http.
  const tabID = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (b) => b.toString(16).padStart(2, '0')).join('');
  const tabHeaders = { 'X-Eudi-Tab': tabID };
  // Read the request ID before clearing the address bar.
  const openedForRequest = pageParams.get('request') || '';

  // The request ID lets a browser without cookies answer its consent request.
  // docsURL links a page of the docs. A release links the docs of its own
  // tag. A beta's docs aren't on main yet. Other builds, such as a local
  // v3.1.2+dirty or a pseudo-version, have no tag and link main.
  function docsURL(doc) {
    const version = window.EUDI_VERSION || '';
    const ref = /^v\d+\.\d+\.\d+(-(beta|rc)\.\d+)?$/.test(version) ? version : 'main';
    return 'https://github.com/eudi-dev/eudi-dev/blob/' + encodeURIComponent(ref) + '/' + doc;
  }

  function approveURL(id, action) {
    const named = id === openedForRequest ? '?request=' + encodeURIComponent(id) : '';
    return 'api/requests/' + id + action + named;
  }

  function readActingOwner() {
    const named = pageParams.get('owner') || '';
    try {
      if (named) sessionStorage.setItem('eudi_owner', named);
      return named || sessionStorage.getItem('eudi_owner') || '';
    } catch (e) {
      return named;
    }
  }

  // Paths are relative to the wallet root. The server adds <base href> when the wallet
  // runs under a path prefix.
  const appBase = new URL('.', document.baseURI);

  // The main area reserves a scrollbar gutter whose width depends on the browser and OS.
  // The activity drawer below it takes the same right margin so both line up.
  const mainArea = document.querySelector('.main');
  if (mainArea) {
    const gutter = mainArea.offsetWidth - mainArea.clientWidth;
    document.documentElement.style.setProperty('--main-gutter', gutter + 'px');
  }

  const CLIENT_NAME = 'eudi-ui';
  const CLIENT_HEADER = 'X-Eudi-Client';
  const OWNER_HEADER = 'X-Eudi-Owner';
  (function nameThisClient() {
    const original = window.fetch;
    window.fetch = function (input, init) {
      const raw = typeof input === 'string' ? input : String((input && (input.url || input.href)) || '');
      // Add the client header to all wallet API calls, including absolute URLs and Request
      // objects.
      const target = new URL(raw, document.baseURI);
      if (target.origin !== window.location.origin || !target.pathname.startsWith(appBase.pathname + 'api/')) {
        return original(input, init);
      }
      const opts = Object.assign({}, init);
      const headers = new Headers(opts.headers || (typeof input === 'object' ? input.headers : undefined));
      headers.set(CLIENT_HEADER, CLIENT_NAME + '/' + (window.EUDI_VERSION || 'dev'));
      if (actingOwner) headers.set(OWNER_HEADER, actingOwner);
      opts.headers = headers;
      return original(input, opts);
    };
  })();

  let credentials = [];
  const openDescriptions = new Set();
  // Paginate on the server because shared wallets can hold many credentials.
  const CREDENTIALS_PER_PAGE = 10;
  let credentialPage = 0;
  let credentialTotal = 0;
  let credentialsLoaded = false;
  let logLoaded = false;
  let credentialLoadId = 0;
  let logLoadId = 0;

  const credContainer = document.getElementById('credentials');
  const credEmpty = document.getElementById('cred-empty');
  const credLoading = document.getElementById('cred-loading');
  const credError = document.getElementById('cred-error');
  const logContainer = document.getElementById('log');
  const logEmpty = document.getElementById('log-empty');
  const logLoading = document.getElementById('log-loading');
  const logError = document.getElementById('log-error');
  const offerInput = document.getElementById('offer-input');
  const processBtn = document.getElementById('process-btn');
  const importBtn = document.getElementById('import-btn');
  const importOverlay = document.getElementById('import-overlay');
  const importCancel = document.getElementById('import-cancel');
  const importSubmit = document.getElementById('import-submit');
  const importTextarea = document.getElementById('import-textarea');
  const consentOverlay = document.getElementById('consent-overlay');
  // A button that starts a request is disabled while it runs and loses the
  // focus. The error dialog gives the focus back to it.
  let lastPageFocus = null;
  document.addEventListener('focusin', (event) => {
    if (!event.target.closest('.consent-overlay')) lastPageFocus = event.target;
  });
  const consentDialog = document.getElementById('consent-dialog');

  async function loadDeferred() {
    try {
      const resp = await fetch('api/deferred');
      const pending = await resp.json();
      const section = document.getElementById('deferred-section');
      const list = document.getElementById('deferred-list');
      if (!section || !list) return;
      if (!Array.isArray(pending) || pending.length === 0) {
        section.hidden = true;
        list.innerHTML = '';
        return;
      }
      section.hidden = false;
      list.innerHTML = pending.map(p => {
        const display = p.display || {};
        const typeLabel = p.vct || p.doctype || p.credential_configuration_id || p.format || 'Credential';
        const name = display.name || typeLabel;
        const formatLabel = formatLabelFor(p);
        const next = p.next_attempt_at ? new Date(p.next_attempt_at) : null;
        const when = next && !isNaN(next) ? next.toLocaleTimeString() : '';
        const prefix = 'deferred-' + domID(p.id);
        const logoImg = display.logo_uri
          ? '<img class="credential-logo" id="' + prefix + '-logo" src="' + escHtml(display.logo_uri) + '" alt="' + escHtml(display.logo_alt_text || '') + '">'
          : '';
        const faceHtml = '<div class="card-face" id="' + prefix + '-face">' +
            '<span class="format-badge format-badge-face" id="' + prefix + '-face-format">' + formatLabel + '</span>' +
            logoImg +
            '<div class="face-name" id="' + prefix + '-face-name">' + escHtml(name) + '</div>' +
          '</div>';
        return '<div class="deferred-item" id="' + prefix + '" data-id="' + domID(p.id) + '">' +
          faceHtml +
          '<div class="deferred-body">' +
            '<div class="deferred-item-head">' +
              '<span class="format-badge format-badge-row" id="' + prefix + '-format">' + formatLabel + '</span>' +
              '<span class="deferred-name" id="' + prefix + '-name">' + escHtml(name) + '</span>' +
              '<span class="status-badge deferred-awaiting" id="' + prefix + '-status">Awaiting issuance</span>' +
            '</div>' +
            (p.issuer_name ? '<div class="deferred-meta" id="' + prefix + '-issuer-name">' + escHtml(p.issuer_name) + '</div>' : '') +
            '<div class="deferred-meta deferred-status" id="' + prefix + '-progress">' +
              '<span class="deferred-spinner" aria-hidden="true"></span>' +
              'Checks every ' + escHtml(p.interval || '') +
              (when ? '. Next at ' + escHtml(when) : '') +
              (p.attempts ? ' (' + escHtml(p.attempts) + ' attempts)' : '') +
            '</div>' +
            (p.issuer ? '<div class="deferred-meta" id="' + prefix + '-issuer">' + escHtml(p.issuer) + '</div>' : '') +
            (p.last_error ? '<div class="deferred-meta deferred-error" id="' + prefix + '-error">' + escHtml(p.last_error) + '</div>' : '') +
            '<div class="deferred-actions">' +
              '<button class="btn btn-sm deferred-check" id="' + prefix + '-check" data-id="' + domID(p.id) + '">Check now</button>' +
              '<button class="btn btn-sm btn-danger deferred-abandon" id="' + prefix + '-abandon" data-id="' + domID(p.id) + '">Abandon</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('');

      list.querySelectorAll('.deferred-item').forEach(item => {
        const p = pending.find(x => String(x.id) === item.dataset.id);
        if (p) applyCredentialDisplay(item, p.display);
      });

      list.querySelectorAll('.deferred-check').forEach(btn => {
        btn.addEventListener('click', async () => {
          btn.disabled = true;
          btn.textContent = 'Checking…';
          try {
            const resp = await fetch('api/deferred/' + encodeURIComponent(btn.dataset.id) + '/collect', { method: 'POST' });
            const result = await resp.json();
            if (result.abandoned) {
              showErrorDialog('Deferred credential was not issued', result.reason || 'The issuer refused it.');
            }
            await loadDeferred();
            await loadCredentials();
            await loadLog();
          } catch (e) {
            console.error('Checking a deferred credential failed:', e);
            btn.disabled = false;
            btn.textContent = 'Check now';
          }
        });
      });
      list.querySelectorAll('.deferred-abandon').forEach(btn => {
        btn.addEventListener('click', async () => {
          btn.disabled = true;
          try {
            await fetch('api/deferred/' + encodeURIComponent(btn.dataset.id), { method: 'DELETE' });
            await loadDeferred();
            await loadLog();
          } catch (e) {
            console.error('Abandoning a deferred credential failed:', e);
            btn.disabled = false;
          }
        });
      });
    } catch (e) {
      console.error('Loading deferred issuances failed:', e);
    }
  }

  async function loadCredentials() {
    const loadId = ++credentialLoadId;
    // A renewal replaces a credential under the same id.
    candidateDetails.clear();
    credLoading.hidden = credentialsLoaded;
    credError.hidden = true;
    try {
      const offset = credentialPage * CREDENTIALS_PER_PAGE;
      const resp = await fetch('api/credentials?limit=' + CREDENTIALS_PER_PAGE + '&offset=' + offset);
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const loadedCredentials = await resp.json();
      if (loadId !== credentialLoadId) return;
      credentials = loadedCredentials;
      credentialTotal = parseInt(resp.headers.get('X-Total-Count') || '0', 10);
      // Deleting the last credential on a page can move the offset past the end of the
      // list.
      if (credentials.length === 0 && credentialPage > 0) {
        credentialPage = Math.max(0, Math.ceil(credentialTotal / CREDENTIALS_PER_PAGE) - 1);
        return loadCredentials();
      }
      renderCredentials();
      renderPager();
      credentialsLoaded = true;
      // Issuance can create trusted lists, so refresh their links too.
      loadTrustLists();
    } catch (e) {
      if (loadId === credentialLoadId) credError.hidden = false;
      console.error('Failed to load credentials:', e);
    } finally {
      if (loadId === credentialLoadId) credLoading.hidden = true;
    }
  }

  document.getElementById('cred-retry').addEventListener('click', loadCredentials);

  // Consent summaries contain only requested claims. Cache full credentials for Edit,
  // including failed reads to avoid repeated requests, until the list reloads.
  const candidateDetails = new Map();

  async function loadCandidateDetails(ids) {
    const missing = ids.filter(id => !candidateDetails.has(id));
    if (missing.length === 0) return false;
    await Promise.all(missing.map(async id => {
      try {
        const resp = await fetch('api/credentials/' + encodeURIComponent(id));
        candidateDetails.set(id, resp.ok ? await resp.json() : null);
      } catch (e) {
        console.error('Loading credential ' + id + ' failed:', e);
        candidateDetails.set(id, null);
      }
    }));
    return true;
  }

  function renderPager() {
    const pager = document.getElementById('cred-pager');
    const pages = Math.ceil(credentialTotal / CREDENTIALS_PER_PAGE);
    if (pages <= 1) {
      pager.hidden = true;
      return;
    }
    const first = credentialPage * CREDENTIALS_PER_PAGE + 1;
    const last = first + credentials.length - 1;
    document.getElementById('cred-range').textContent =
      first + '\u2013' + last + ' of ' + credentialTotal;
    document.getElementById('cred-prev').disabled = credentialPage === 0;
    document.getElementById('cred-next').disabled = credentialPage >= pages - 1;
    pager.hidden = false;
  }

  document.getElementById('cred-prev').addEventListener('click', () => {
    if (credentialPage === 0) return;
    credentialPage--;
    loadCredentials();
  });
  document.getElementById('cred-next').addEventListener('click', () => {
    if ((credentialPage + 1) * CREDENTIALS_PER_PAGE >= credentialTotal) return;
    credentialPage++;
    loadCredentials();
  });

  function relativeTime(value) {
    if (!value) return '';
    const then = new Date(value);
    if (isNaN(then.getTime())) return '';
    const secs = Math.floor((Date.now() - then.getTime()) / 1000);
    const mins = Math.floor(secs / 60);
    if (mins < 1) return 'just now';
    if (mins < 60) return mins + ' min ago';
    const hours = Math.floor(mins / 60);
    if (hours < 24) return hours + ' h ago';
    const days = Math.floor(hours / 24);
    if (days < 30) return days + ' d ago';
    const months = Math.floor(days / 30);
    if (months < 12) return months + ' mo ago';
    return Math.floor(months / 12) + ' y ago';
  }

  // The first 8 characters tell generated IDs apart. A name from a credentials
  // file stays whole. API and CLI lookups use the full ID.
  function shortCredentialId(id) {
    const s = String(id || '');
    return /^[0-9a-f][0-9a-f-]{15,}$/i.test(s) ? s.slice(0, 8) : s;
  }

  function credentialInitials(name) {
    const words = String(name || '').replace(/[()]/g, ' ').split(/\s+/).filter(w => /^[a-z0-9]/i.test(w));
    return words.slice(0, 3).map(w => w[0]).join('').toUpperCase();
  }

  const GENERIC_FACE_GLYPH = '<span class="face-generic"><svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2.2"/><circle cx="8" cy="11" r="2"/><path d="M13 10h5M13 13h4M6 15.6h6"/></svg></span>';

  // An SVG lock inherits the text color. The emoji retains its own color.
  const LOCK_SVG = '<svg class="pill-ico" viewBox="0 0 24 24" width="11" height="11" fill="currentColor" aria-hidden="true"><path d="M12 1a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-9a2 2 0 0 0-2-2h-1V6a5 5 0 0 0-5-5zm3 8H9V6a3 3 0 0 1 6 0v3z"/></svg>';

  function formatLabelFor(cred) {
    return (FORMAT_LABELS[cred.format] || FORMAT_LABELS[FORMATS.MDOC]).short;
  }

  function credentialCardBody(cred, idPrefix) {
    const formatLabel = formatLabelFor(cred);
    const typeLabel = cred.vct || cred.doctype || cred.format;
    const isProtected = cred.protected === true;

    const dataset = {
      credentialId: cred.id,
      format: formatLabel === 'SD-JWT' ? 'sdjwt' : formatLabel === 'JWT VC' ? 'jwt' : 'mdoc',
      status: 'none',
    };
    if (isProtected) dataset.protected = 'true';
    if (cred.vct) dataset.vct = cred.vct;
    if (cred.doctype) dataset.doctype = cred.doctype;

    // Protected credentials cannot be deleted or revoked, so hide those actions.
    const protectedBadge = isProtected
      ? '<span class="status-badge status-protected" id="' + idPrefix + 'protected-' + domID(cred.id) + '"' +
        ' title="Baseline credential. Can\'t be deleted or revoked.">' + LOCK_SVG + 'Protected</span>'
      : '';

    const st = cred.status;
    let statusBadge;
    if (st && st.managed) {
      const state = statusListState(st.status, st.statusName);
      dataset.status = state.key;
      statusBadge = '<span class="status-badge ' + state.cls + '" id="' + idPrefix + 'status-' + domID(cred.id) + '" title="' + escHtml(st.statusName || '') + ' (' + escHtml(st.uri || '') + ', index ' + st.idx + ')">' + escHtml(state.label) + '</span>';
    } else if (st && st.uri) {
      dataset.status = 'external';
      statusBadge = '<span class="status-badge status-external ico-half" id="' + idPrefix + 'status-' + domID(cred.id) + '" title="External status list, not checked (' + escHtml(st.uri) + ', index ' + st.idx + ')">External list</span>';
    } else {
      statusBadge = '<span class="status-badge status-none ico-circle" id="' + idPrefix + 'status-' + domID(cred.id) + '" title="No status list. Can\'t be revoked.">No status</span>';
    }

    const expiry = validityInfo(cred.valid_from, cred.expires_at);
    let expiryBadge = '';
    if (expiry) {
      dataset.expiry = expiry.state;
      expiryBadge = '<span class="status-badge status-' + expiry.state + ' ico-clock" id="' + idPrefix + 'expiry-' + domID(cred.id) +
        '" title="' + escHtml(expiry.title) + '">' + escHtml(expiry.label) + '</span>';
    }

    let certificateBadge = '';
    if (cred.certificate_status) {
      const unchecked = cred.certificate_status.status === 'unchecked';
      const state = certificateState((unchecked && certificateChecks[cred.id]) || cred.certificate_status);
      certificateBadge = '<span class="status-badge ' + state.cls + '" id="' + idPrefix + 'certificate-status-' + domID(cred.id) + '" title="' + escHtml(state.title) + '">' + state.label + '</span>';
    }

    // An embedded key verifies signature consistency. It does not establish issuer trust
    // (ADR 0009).
    let signatureBadge = '';
    const sig = cred.signature;
    if (sig && sig.algorithm) {
      if (sig.self_consistent) {
        signatureBadge = '<span class="status-badge status-active ico-check" id="' + idPrefix + 'signature-' + domID(cred.id) +
          '" title="Verified with the credential\'s own x5c or jwk (' + escHtml(sig.algorithm) + '). Issuer not checked.">Self-consistent</span>';
      } else {
        const kind = cred.issuer && cred.issuer.kind ? ' · ' + escHtml(cred.issuer.kind.toUpperCase()) : '';
        signatureBadge = '<span class="status-badge status-revoked ico-x" id="' + idPrefix + 'signature-' + domID(cred.id) +
          '" title="No key to verify the signature offline.">Not verified' + kind + '</span>';
      }
    }

    let keyBindingBadge = '';
    const binding = cred.holder_binding ||
      (cred.key_binding_not_held === true ? 'other_key' : '');
    if (binding === 'this_wallet') {
      dataset.keyBinding = 'this-wallet';
      keyBindingBadge = '<span class="status-badge status-active ico-check" id="' + idPrefix + 'key-binding-' + domID(cred.id) +
        '" title="This wallet holds the holder key.">Bound to this wallet</span>';
    } else if (binding === 'other_key') {
      dataset.keyBinding = 'not-held';
      keyBindingBadge = '<span class="status-badge status-unheld-key ico-warn" id="' + idPrefix + 'key-binding-' + domID(cred.id) +
        '" title="This wallet doesn\'t hold the holder key. Key binding fails.">Bound to another key</span>';
    } else if (binding === 'none') {
      dataset.keyBinding = 'none';
      keyBindingBadge = '<span class="status-badge status-none" id="' + idPrefix + 'key-binding-' + domID(cred.id) +
        '" title="No holder key in the credential.">No key binding</span>';
    }

    let delegationsBadge = '';
    const activeDelegations = cred.delegations ? cred.delegations.active : 0;
    if (activeDelegations > 0) {
      delegationsBadge = '<span class="status-badge status-valid" id="' + idPrefix + 'delegations-badge-' + domID(cred.id) +
        '" title="Delegations of this credential that have not ended.">' + delegationCount(activeDelegations, 'active') + '</span>';
    }

    const display = cred.display || {};
    const cp = idPrefix + 'credential-' + domID(cred.id) + '-';
    const logoImg = display.logo_uri
      ? '<img class="credential-logo" id="' + cp + 'logo" src="' + escHtml(display.logo_uri) + '" alt="' + escHtml(display.logo_alt_text || '') + '">'
      : '';
    const faceLabel = display.name ? escHtml(display.name) : escHtml(typeLabel);

    const faceHtml = '<div class="card-face" id="' + cp + 'face">' +
      '<span class="format-badge format-badge-face" id="' + cp + 'face-format">' + formatLabel + '</span>' +
      logoImg +
      '<div class="face-name" id="' + cp + 'face-name">' + faceLabel + '</div>' +
      (cred.issuer_name ? '<div class="face-issuer" id="' + cp + 'face-issuer">' + escHtml(cred.issuer_name) + '</div>' : '') +
      '</div>';

    const nameHtml = '<span class="credential-name" id="' + cp + 'name">' + faceLabel + '</span>';


    const idMeta = '<span class="cred-meta-item cred-m-id"><span class="cred-meta-k" id="' + cp + 'meta-id-key">id</span> <span class="mono cred-shortid" id="' + cp + 'meta-id">#' + escHtml(shortCredentialId(cred.id)) + '</span></span>';

    const rel = relativeTime(cred.issued_at);
    const issuedMeta = rel ? '<span class="cred-meta-item cred-m-iat" id="' + cp + 'meta-iat"><span class="cred-meta-k" id="' + cp + 'meta-iat-key">iat</span> ' + escHtml(rel) + '</span>' : '';

    const typeMeta = display.name
      ? '<span class="cred-meta-item cred-m-type"><span class="cred-meta-k" id="' + cp + 'meta-type-key">type</span> <span class="mono" id="' + cp + 'meta-type">' + escHtml(typeLabel) + '</span></span>'
      : '';

    let issuerMeta = '';
    if (cred.issuer && cred.issuer.value) {
      issuerMeta = '<span class="cred-meta-item cred-m-iss"><span class="cred-meta-k" id="' + cp + 'meta-iss-key">' + escHtml(cred.issuer.kind || 'iss') +
        '</span> <span class="mono" id="' + cp + 'meta-iss">' + escHtml(cred.issuer.value) + '</span></span>';
    }

    const bodyHtml = '<div class="credential-info" id="' + cp + 'info">' +
        '<div class="credential-type cred-hdr">' +
          '<span class="format-badge format-badge-row" id="' + cp + 'format">' + formatLabel + '</span>' +
          nameHtml +
          (cred.issuer_name ? '<span class="cred-issuer" id="' + cp + 'issuer-name">' + escHtml(cred.issuer_name) + '</span>' : '') +
        '</div>' +
        '<div class="cred-pills">' + protectedBadge + statusBadge + certificateBadge + expiryBadge + signatureBadge + keyBindingBadge + delegationsBadge + '</div>' +
        '<div class="cred-meta">' +
          idMeta + issuedMeta + typeMeta + issuerMeta +
        '</div>' +
      '</div>';

    return { html: faceHtml + bodyHtml, dataset: dataset };
  }

  // A folded consent credential shows its card in the summary and in the body.
  function applyConsentDisplay(el, display) {
    const summary = el.querySelector(':scope > .consent-fold-summary');
    const body = el.querySelector(':scope > .consent-fold-body');
    if (!summary || !body) {
      applyCredentialDisplay(el, display);
      return;
    }
    applyCredentialDisplay(summary, display);
    applyCredentialDisplay(body, display);
  }

  // Apply issuer display metadata from OID4VCI 1.0 §12.2.4 as style properties, with
  // validated values.
  function applyCredentialDisplay(card, display) {
    const face = card.querySelector('.card-face');
    if (!face) return;
    display = display || {};
    const textColor = String(display.text_color || '');
    const darkText = textColor.toLowerCase() === '#000' || textColor.toLowerCase() === '#000000';

    if (display.background_uri) {
      const scrim = darkText
        ? 'linear-gradient(0deg,rgba(255,255,255,.80),rgba(255,255,255,.12) 58%)'
        : 'linear-gradient(0deg,rgba(0,0,0,.62),rgba(0,0,0,.05) 58%)';
      // Keep the declared color beneath the image so it shows through transparent pixels.
      face.style.backgroundImage = scrim + ', url("' + display.background_uri.replace(/["\\]/g, '') + '")';
      if (display.background_color) face.style.backgroundColor = display.background_color;
      face.style.color = textColor || '#fff';
    } else if (display.background_color) {
      face.style.background = 'linear-gradient(135deg, ' + display.background_color +
        ', color-mix(in srgb, ' + display.background_color + ' 56%, #000))';
      face.style.color = textColor || '#fff';
    } else {
      face.classList.add('plain');
      if (!face.querySelector('.credential-logo')) {
        const name = display.name || '';
        const initials = credentialInitials(name);
        const nameEl = face.querySelector('.face-name');
        if (nameEl) {
          nameEl.insertAdjacentHTML('beforebegin', name && initials
            ? '<span class="face-init">' + escHtml(initials) + '</span>'
            : GENERIC_FACE_GLYPH);
          nameEl.previousElementSibling.id = card.id + (name && initials ? '-face-initials' : '-face-glyph');
        }
      }
    }

    const fb = face.querySelector('.format-badge-face');
    if (fb) {
      fb.style.color = textColor || '#fff';
      fb.style.background = darkText ? 'rgba(255,255,255,.62)' : 'rgba(0,0,0,.5)';
    }
  }

  function renderCredentials() {
    if (credentials.length === 0) {
      credEmpty.hidden = false;
      credContainer.querySelectorAll('.credential-card').forEach(el => el.remove());
      return;
    }
    credEmpty.hidden = true;
    const focusedId = credContainer.contains(document.activeElement) ? document.activeElement.id : '';
    const cards = document.createDocumentFragment();

    credentials.forEach(cred => {
      const card = document.createElement('div');
      card.className = 'credential-card';
      if (openDescriptions.has(cred.id)) card.classList.add('desc-open');
      if (cred.batch) card.classList.add('batch');

      const isProtected = cred.protected === true;
      const body = credentialCardBody(cred, '');
      card.id = 'credential-' + domID(cred.id);
      Object.assign(card.dataset, body.dataset);

      const st = cred.status;
      let revokeBtn = '';
      if (st && st.managed) {
        if (!isProtected) {
          revokeBtn = '<button class="btn btn-sm" id="revoke-' + domID(cred.id) + '" data-revoke="' + escHtml(cred.id) + '">' + (st.status === 0 ? 'Revoke' : 'Activate') + '</button>';
        }
      }
      const externalStatus = !!(st && !st.managed && st.uri);
      const certificatesUnchecked = !!(cred.certificate_status && cred.certificate_status.status === 'unchecked');
      const checkBtn = !externalStatus && !certificatesUnchecked ? '' : '<button class="btn btn-sm" id="status-check-' + domID(cred.id) + '" data-check-status="' + escHtml(cred.id) + '">Check status</button>';

      // Container queries choose whether the description flips the card or expands beneath
      // it.
      const hasDesc = !!(cred.display && cred.display.description);
      const aboutBtn = hasDesc
        ? '<button class="btn btn-sm about-btn" id="about-' + domID(cred.id) + '" data-about="' + escHtml(cred.id) + '" aria-expanded="false">' +
            descIcon('ic-info', '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.6h.01"/>') +
            '<span id="about-' + domID(cred.id) + '-label">About</span>' +
            descIcon('ic-chev', '<path d="M6 9l6 6 6-6"/>') +
          '</button>'
        : '';
      const certificatesBtn = '<button class="btn btn-sm" id="certificates-' + domID(cred.id) + '" data-certificates="' + escHtml(cred.id) + '">Certificates</button>';
      const delegationsBtn = cred.delegations
        ? '<button class="btn btn-sm" id="delegations-' + domID(cred.id) + '" data-delegations="' + escHtml(cred.id) + '">Delegations</button>'
        : '';
      const actionsHtml = '<div class="credential-actions">' +
          aboutBtn +
          revokeBtn +
          checkBtn +
          certificatesBtn +
          delegationsBtn +
          (isProtected ? '' : '<button class="btn btn-danger btn-sm" id="delete-' + domID(cred.id) + '" data-delete="' + escHtml(cred.id) + '">Delete</button>') +
        '</div>';
      // The flipped card hides the About button, so phones need a Back control inside the
      // description.
      const descPane = hasDesc
        ? '<div class="cred-desc" id="' + card.id + '-desc"><div class="cred-desc-in">' +
            '<div class="cred-desc-head"><span class="cred-desc-label" id="' + card.id + '-desc-label">Description</span>' +
              '<button class="cred-desc-back" id="' + card.id + '-desc-back" data-desc-close="' + escHtml(cred.id) + '">' +
                descIcon('', '<path d="M15 18l-6-6 6-6"/>') + '<span id="' + card.id + '-desc-back-label">Back</span></button></div>' +
            '<div class="cred-desc-body" id="' + card.id + '-desc-body">' + linkifyText(cred.display.description, card.id + '-desc-body') + '</div>' +
          '</div></div>'
        : '';
      card.innerHTML = '<div class="cred-front">' + body.html + actionsHtml + '</div>' + descPane;
      card.querySelector('.credential-info').title = 'Open in decoder';
      applyCredentialDisplay(card, cred.display);

      const openDecoder = () => {
        // The mounted decoder can look up credentials by ID, keeping links short.
        window.open('decoder/?id=' + encodeURIComponent(cred.id), '_blank');
      };
      const info = card.querySelector('.credential-info');
      info.addEventListener('click', openDecoder);
      info.tabIndex = 0;
      info.setAttribute('role', 'link');
      info.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') openDecoder();
      });
      card.querySelector('.card-face').addEventListener('click', openDecoder);
      const del = card.querySelector('[data-delete]');
      if (del) {
        del.addEventListener('click', () => confirmWithDelegations(cred, 'delete', () => deleteCredential(cred.id)));
      }
      const revoke = card.querySelector('[data-revoke]');
      if (revoke) {
        revoke.addEventListener('click', () => {
          if (st.status !== 0) setCredentialStatus(cred.id, 0);
          else confirmWithDelegations(cred, 'revoke', () => setCredentialStatus(cred.id, 1));
        });
      }
      const certificatesButton = card.querySelector('[data-certificates]');
      if (certificatesButton) {
        certificatesButton.addEventListener('click', () => openCertificates(cred.id));
      }
      const delegationsButton = card.querySelector('[data-delegations]');
      if (delegationsButton) {
        delegationsButton.addEventListener('click', () => openDelegations(cred));
      }
      const check = card.querySelector('[data-check-status]');
      if (check) {
        check.addEventListener('click', () => {
          if (externalStatus) checkCredentialStatus(cred.id);
          if (certificatesUnchecked) checkCertificateStatus(cred.id);
        });
      }

      const about = card.querySelector('[data-about]');
      if (about) {
        about.setAttribute('aria-expanded', String(openDescriptions.has(cred.id)));
        // A closed description is out of sight, so keyboard focus must not reach its links.
        const desc = card.querySelector('.cred-desc');
        desc.inert = !openDescriptions.has(cred.id);
        about.addEventListener('click', (e) => {
          e.stopPropagation();
          const open = card.classList.toggle('desc-open');
          if (open) openDescriptions.add(cred.id);
          else openDescriptions.delete(cred.id);
          about.setAttribute('aria-expanded', String(open));
          desc.inert = !open;
        });
        const back = card.querySelector('[data-desc-close]');
        if (back) {
          back.addEventListener('click', (e) => {
            e.stopPropagation();
            card.classList.remove('desc-open');
            openDescriptions.delete(cred.id);
            about.setAttribute('aria-expanded', 'false');
            desc.inert = true;
          });
        }
      }
      cards.appendChild(card);
    });
    keepScrollPosition(() => {
      credContainer.querySelectorAll('.credential-card').forEach(el => el.remove());
      credContainer.appendChild(cards);
    });
    if (focusedId) document.getElementById(focusedId)?.focus({ preventScroll: true });
  }

  // Browser scroll anchoring loses its anchor when a list is replaced and moves the page by
  // about a card per refresh. The page scrolls in .main, or in the document on small screens.
  function keepScrollPosition(replace) {
    const scrollers = [document.scrollingElement, mainArea];
    const positions = scrollers.map(el => el.scrollTop);
    replace();
    scrollers.forEach((el, i) => { if (el.scrollTop !== positions[i]) el.scrollTop = positions[i]; });
  }

  function descIcon(cls, body) {
    return '<svg class="ic ' + cls + '" viewBox="0 0 24 24" width="13" height="13" fill="none" ' +
      'stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      body + '</svg>';
  }

  function validityInfo(validFrom, value) {
    const from = new Date(validFrom || NaN);
    if (!isNaN(from.getTime()) && from.getTime() > Date.now()) {
      return { state: 'not-yet-valid', label: 'Not yet valid', title: 'Valid from ' + from.toLocaleString() };
    }
    if (!value) return null;
    const when = new Date(value);
    if (isNaN(when.getTime())) return null;

    const absolute = when.toLocaleString();
    const seconds = (when.getTime() - Date.now()) / 1000;
    if (seconds <= 0) {
      return { state: 'expired', label: 'Expired', title: 'Expired ' + absolute };
    }
    const state = seconds < 24 * 3600 ? 'expiring' : 'valid';
    return { state: state, label: 'Valid ' + humanizeDuration(seconds), title: 'Valid until ' + absolute };
  }

  function humanizeDuration(seconds) {
    const units = [
      [365 * 24 * 3600, 'year'],
      [30 * 24 * 3600, 'month'],
      [24 * 3600, 'day'],
      [3600, 'hour'],
      [60, 'minute'],
    ];
    for (const [size, name] of units) {
      if (seconds >= size) {
        const count = Math.floor(seconds / size);
        return 'for ' + count + ' ' + name + (count === 1 ? '' : 's');
      }
    }
    return 'for less than a minute';
  }

  async function setCredentialStatus(id, status) {
    try {
      const resp = await fetch('api/credentials/' + id + '/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: status })
      });
      if (!resp.ok) {
        const result = await resp.json().catch(() => ({}));
        showAPIError('Setting the status failed', result, resp);
        return;
      }
      await loadCredentials();
      await loadLog();
    } catch (e) {
      showErrorDialog('Setting the status failed', e.message);
    }
  }

  // Status Type values from draft-ietf-oauth-status-list §7.1. Any value other
  // than VALID makes the credential unusable.
  function statusListState(value, name) {
    switch (value) {
      case 0: return { key: 'active', label: 'Active', cls: 'status-active ico-dot' };
      case 1: return { key: 'revoked', label: 'Revoked', cls: 'status-revoked ico-block' };
      case 2: return { key: 'suspended', label: 'Suspended', cls: 'status-suspended ico-pause' };
      default: return { key: 'other', label: name || 'Status ' + value, cls: 'status-revoked ico-warn' };
    }
  }

  const certificateChecks = {};
  async function checkCertificateStatus(id) {
    // The cards can redraw during the check, so each step finds the badge again.
    const badge = () => document.getElementById('certificate-status-' + domID(id));
    if (badge()) badge().textContent = 'Checking…';
    try {
      const resp = await fetch('api/credentials/' + encodeURIComponent(id) + '/certificate-status');
      const result = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(apiErrorText(result, resp));
      certificateChecks[id] = result;
      if (!badge()) return;
      const state = certificateState(result);
      badge().textContent = state.label;
      badge().title = state.title;
      badge().className = 'status-badge ' + state.cls;
    } catch (e) {
      if (badge()) {
        badge().textContent = 'Check failed';
        badge().title = e.message;
      }
    }
  }

  function certificateState({ status, problems }) {
    const title = (problems || []).join('. ');
    switch (status) {
      case 'valid': return { label: 'Certificate valid', cls: 'status-active ico-dot', title: title || 'Not revoked and not expired.' };
      case 'revoked': return { label: 'Certificate revoked', cls: 'status-revoked ico-block', title };
      case 'expired': return { label: 'Certificate expired', cls: 'status-revoked ico-block', title };
      case 'unknown': return { label: 'CRL not readable', cls: 'status-external ico-warn', title };
      case 'unchecked': return { label: 'Certificate not checked', cls: 'status-external ico-half', title: 'The certificates use the CRLs of another issuer. Check status reads them.' };
      default: return { label: 'No CRL', cls: 'status-none ico-circle', title: 'The certificates name no CRL.' };
    }
  }

  async function checkCredentialStatus(id) {
    const badge = document.getElementById('status-' + id);
    if (badge) badge.textContent = 'Checking…';
    try {
      const resp = await fetch('api/credentials/' + id + '/status');
      const result = await resp.json();
      if (!badge) return;
      if (!resp.ok) {
        badge.textContent = 'Check failed';
        badge.title = apiErrorText(result, resp);
        return;
      }
      const state = statusListState(result.status, result.statusName);
      badge.textContent = state.label;
      const notes = [].concat(result.warnings || [], result.haipFindings || []);
      if (!result.trustAnchored) notes.unshift('Not anchored in a trusted list');
      badge.title = [result.statusName + ' (' + result.uri + ', index ' + result.idx + ')',
        result.signatureInfo ? 'Status list ' + result.signatureInfo : ''].concat(notes).filter(Boolean).join('. ');
      badge.className = 'status-badge ' + state.cls;
      const card = document.getElementById('credential-' + id);
      if (card) card.dataset.status = state.key;
    } catch (e) {
      if (badge) {
        badge.textContent = 'Check failed';
        badge.title = e.message;
      }
    }
  }

  async function loadIssuable() {
    const resp = await fetch('api/issuance');
    const issuable = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(apiErrorText(issuable, resp));
    return issuable;
  }

  // The wallet reads issuer metadata in the background, so the list grows while
  // loading is set. A failed refresh keeps the rows.
  let issuableWatch = 0;
  async function watchIssuable(isOpen, show) {
    const watch = ++issuableWatch;
    let shown = '';
    while (watch === issuableWatch && isOpen()) {
      let issuable;
      try {
        issuable = await loadIssuable();
      } catch (e) {
        if (!shown) throw e;
        await new Promise(resolve => setTimeout(resolve, 2000));
        continue;
      }
      if (watch !== issuableWatch || !isOpen()) return;
      const current = JSON.stringify(issuable);
      if (current !== shown) {
        shown = current;
        const focused = document.activeElement && document.activeElement.id;
        show(issuable);
        if (focused && document.getElementById(focused)) document.getElementById(focused).focus();
      }
      if (!issuable.loading) return;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
  }
  function stopIssuableWatch() {
    issuableWatch++;
  }

  async function openRequestDialog(onlyIDs, onAdded) {
    const list = document.getElementById('request-credential-list');
    const overlay = document.getElementById('request-credential-overlay');
    list.innerHTML = '<div class="loading-state" id="request-credential-loading" role="status"><span class="loading-spinner" aria-hidden="true"></span><span id="request-credential-loading-text">Loading…</span></div>';
    overlay.classList.add('active');
    try {
      await watchIssuable(() => overlay.classList.contains('active'), ({ credentials, loading }) => {
        const requested = new Map([...list.querySelectorAll('[data-requested]')].map(el => [el.id, el]));
        list.textContent = '';
        credentials.filter(c => !onlyIDs || onlyIDs.includes(c.id))
          .sort((a, b) => (b.issuers.length > 0) - (a.issuers.length > 0))
          .forEach((credential) => {
            const row = issuableRow(credential, loading, onAdded);
            list.appendChild(requested.get(row.id) || row);
          });
      });
    } catch (e) {
      list.textContent = '';
      showErrorDialog('Loading the credentials failed', e.message);
    }
  }

  function issuableRow(credential, loading, onAdded) {
    const row = document.createElement('div');
    row.className = 'certificate-row';
    row.id = 'issuable-' + domID(credential.id);
    row.dataset.testid = 'issuable-row';
    row.innerHTML = '<div class="certificate-info" id="' + row.id + '-info"><div class="certificate-name" id="' + row.id + '-name">' + escHtml(credential.name) + '</div>' +
      '<div class="conf-hint" id="' + row.id + '-status" role="status"></div></div>' +
      '<div class="certificate-actions" id="' + row.id + '-actions"></div>';
    const status = row.querySelector('.conf-hint');
    status.textContent = credential.issuers.map(i => i.name + (i.formats.length ? ' (' + i.formats.map(credentialFormatLabel).join(', ') + ')' : '')).join(', ') ||
      (loading ? 'Checking the issuers…' : 'No known issuer offers this credential.');
    if (loading && !credential.issuers.length) status.insertAdjacentHTML('afterbegin', '<span class="deferred-spinner" aria-hidden="true"></span> ');
    requestButtons(credential, row.id, status, () => {
      document.getElementById('request-credential-overlay').classList.remove('active');
      if (onAdded) onAdded();
    }).forEach(button => row.querySelector('.certificate-actions').appendChild(button));
    return row;
  }

  function credentialFormatLabel(format) {
    return format === 'mso_mdoc' ? 'mdoc' : 'SD-JWT';
  }

  function requestButtons(credential, prefix, status, onAdded) {
    return credential.issuers.map((issuer, i) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-sm';
      button.id = prefix + '-request-' + i;
      button.textContent = credential.issuers.length > 1 ? 'Request from ' + issuer.name : 'Request';
      button.addEventListener('click', async () => {
        if (requestRunning) return;
        // Redraws keep a requested row of the dialog. A catalogue redraw replaces
        // all cards.
        const row = status.closest('[data-testid="issuable-row"]');
        if (row) row.dataset.requested = 'true';
        else stopIssuableWatch();
        const tab = openSignInTab();
        button.disabled = true;
        const added = await requestCredential(issuer, credential.id, tab, status);
        button.disabled = false;
        if (row) delete row.dataset.requested;
        if (!added) return;
        showRequestResult(credential.name + ' is in the wallet.');
        if (onAdded) onAdded();
      });
      return button;
    });
  }

  let requestRunning = false;
  let requestResultTimer = null;
  function showRequestResult(text) {
    const result = document.getElementById('request-credential-result');
    result.textContent = text;
    result.hidden = false;
    clearTimeout(requestResultTimer);
    requestResultTimer = setTimeout(() => { result.hidden = true; }, 6000);
  }

  // A browser blocks a tab opened after a request.
  function openSignInTab() {
    const tab = window.open('', '_blank');
    if (tab) tab.opener = null;
    return tab;
  }

  // ARF ISSU_12a: every format in one request. It returns true when all of them
  // arrived. Any other outcome stays on status, so the dialog stays open.
  async function requestCredential(issuer, attestation, tab, status) {
    const closeTab = () => { if (tab) tab.close(); };
    requestRunning = true;
    status.textContent = 'Contacting ' + issuer.name + '…';
    try {
      const resp = await fetch('api/issuance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(issuer.credential_configuration_ids.length
          ? { issuer: issuer.url, credential_configuration_ids: issuer.credential_configuration_ids }
          : { issuer: issuer.url, attestation })
      });
      let result = await resp.json().catch(() => ({}));
      if (!resp.ok) result = { ...result, error: apiErrorText(result, resp) };
      if (result.status === 'authorization_required') {
        if (!isWebURL(result.authorization_url)) throw new Error('The issuer sent an invalid sign-in URL.');
        if (tab) {
          tab.location = result.authorization_url;
          status.textContent = 'Waiting for sign-in at ' + issuer.name + '… ';
        } else {
          status.innerHTML = 'Your browser blocked the new tab. <a href="' + escHtml(result.authorization_url) + '" target="_blank" rel="noopener" id="' + status.id + '-sign-in">Sign in at ' + escHtml(issuer.name) + '</a>';
        }
        status.appendChild(cancelSignInButton(result.offer_id, status.id + '-cancel'));
        result = await waitForSignIn(result.offer_id);
      }
      closeTab();
      window.focus();
      if (result.status === 'cancelled') {
        status.textContent = 'Sign-in cancelled.';
        return false;
      }
      if (result.error) {
        status.textContent = 'Request failed.';
        await showFlowError('The wallet could not get the credential', result, resp);
        return false;
      }
      return reportIssuance(result.result || result, status);
    } catch (e) {
      closeTab();
      status.textContent = 'Request failed.';
      showErrorDialog('The request failed', e.message);
      return false;
    } finally {
      requestRunning = false;
    }
  }

  function reportIssuance(first, status) {
    const results = [first].concat(first.additional || []);
    const later = results.filter(r => r.pending).length;
    const failed = results.filter(r => r.error).length;
    const added = results.filter(r => r.credential_id && !r.pending && !r.error).length;
    const discarded = results.filter(r => r.discarded).length;
    if (added === results.length && added > 0) return true;
    if (discarded > 0 && added + discarded === results.length) {
      status.textContent = 'The wallet did not keep the credential.';
    } else if (later === results.length) {
      status.textContent = 'The issuer will deliver the credential later.';
    } else if (failed > 0) {
      status.textContent = 'Added ' + added + ' of ' + results.length + ' formats. See the activity log.';
    } else if (later > 0) {
      status.textContent = 'Added ' + added + ' of ' + results.length + ' formats. The issuer will deliver the rest later.';
    } else {
      status.textContent = 'Request failed.';
    }
    return false;
  }

  // A closed tab doesn't mean cancel. An issuer page with
  // Cross-Origin-Opener-Policy reads as closed while the user signs in.
  function cancelSignInButton(offerID, id) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-sm';
    button.id = id;
    button.textContent = 'Cancel';
    button.addEventListener('click', () => {
      button.disabled = true;
      fetch('api/offers/' + encodeURIComponent(offerID), { method: 'DELETE' });
    });
    return button;
  }

  async function waitForSignIn(offerID) {
    for (;;) {
      await new Promise(resolve => setTimeout(resolve, 1000));
      const resp = await fetch('api/offers/' + encodeURIComponent(offerID));
      const result = await resp.json().catch(() => ({}));
      if (!resp.ok) return { error: apiErrorText(result, resp) };
      if (result.status !== 'authorization_required') return result;
    }
  }

  let certificatesCredential = null;

  async function openCertificates(id) {
    certificatesCredential = id;
    document.getElementById('certificates-list').textContent = '';
    document.getElementById('certificates-overlay').classList.add('active');
    await renderCertificates();
  }

  async function renderCertificates() {
    const list = document.getElementById('certificates-list');
    try {
      const resp = await fetch('api/credentials/' + encodeURIComponent(certificatesCredential) + '/certificates');
      const certificates = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showAPIError('Loading the certificates failed', certificates, resp);
        return;
      }
      list.textContent = '';
      if (!certificates.length) {
        list.innerHTML = '<p class="dialog-hint" id="certificates-none">This credential has no certificates.</p>';
        return;
      }
      if (!certificates.some(c => c.revocable || c.withdrawable || c.withdrawn_id)) {
        list.innerHTML = demoMode && certificates.some(c => c.issued) ? '<p class="dialog-hint" id="certificates-external">The public demo protects these certificates, because all visitors share them.</p>' : '<p class="dialog-hint" id="certificates-external">This wallet didn\'t issue these certificates, so you can\'t revoke or withdraw them.</p>';
      }
      certificates.slice().reverse().forEach((certificate, depth) => {
        list.appendChild(certificateRow(certificate, certificates.length - 1 - depth, depth));
      });
      list.appendChild(chainCredentialRow(certificates.length));
    } catch (e) {
      showErrorDialog('Loading the certificates failed', e.message);
    }
  }

  const certificateRoles = { root: 'Root CA', intermediate: 'Intermediate CA', signer: 'Signing certificate' };

  // The chain reads from the root down to the credential, one step in per level.
  function certificateRow(certificate, index, depth) {
    const row = document.createElement('div');
    row.className = 'certificate-row';
    row.id = 'certificate-' + index;
    row.dataset.testid = 'certificate-row';
    row.style.setProperty('--chain-depth', depth);
    const name = certificate.name || certificate.subject;
    const badges = (certificate.revoked ? '<span class="certificate-state" id="' + row.id + '-revoked">Revoked</span>' : '') +
      (certificate.withdrawn_id ? '<span class="certificate-state" id="' + row.id + '-withdrawn">Withdrawn</span>' : '');
    const others = certificate.credentials.length
      ? '<div class="conf-hint" id="' + row.id + '-others">Also used by: ' + certificate.credentials.map(escHtml).join(', ') + '</div>'
      : '';
    row.innerHTML = '<div class="certificate-info" id="' + row.id + '-info">' +
      '<div class="certificate-role" id="' + row.id + '-role">' + escHtml(certificateRoles[certificate.role]) + '</div>' +
      '<div class="certificate-name" id="' + row.id + '-name" title="' + escHtml(certificate.subject) + '">' + escHtml(name) + badges + '</div>' +
      '<div class="conf-hint mono" id="' + row.id + '-serial">Serial ' + escHtml(certificate.serial) + '</div>' +
      (certificate.anchored_by ? '<div class="conf-hint" id="' + row.id + '-anchor">Trust anchor from ' + escHtml(certificate.anchored_by) + '</div>' : '') +
      others + '</div>' +
      '<div class="certificate-actions" id="' + row.id + '-actions"></div>';
    const actions = row.querySelector('.certificate-actions');
    const addAction = (label, id, run) => {
      const button = document.createElement('button');
      button.className = 'btn btn-sm';
      button.id = row.id + '-' + id;
      button.textContent = label;
      button.addEventListener('click', run);
      actions.appendChild(button);
    };
    addAction('Open in decoder', 'decode', () => window.open('decoder/#credential=' + encodeURIComponent(certificate.certificate.trim()), '_blank'));
    if (certificate.revoked) {
      addAction('Undo revocation', 'undo', () => changeCertificate('DELETE', 'api/certificates/revocations/' + certificate.serial));
    } else if (certificate.revocable) {
      addAction('Revoke', 'revoke', () => changeCertificate('POST', 'api/certificates/revocations', { certificate: certificate.certificate }));
    }
    if (certificate.withdrawn_id) {
      addAction('Restore', 'restore', () => changeCertificate('DELETE', 'api/trust/withdrawals/' + certificate.withdrawn_id));
    } else if (certificate.withdrawable) {
      addAction('Withdraw', 'withdraw', () => changeCertificate('POST', 'api/trust/withdrawals', { certificate: certificate.certificate }));
    }
    return row;
  }

  function chainCredentialRow(depth) {
    const row = document.createElement('div');
    row.className = 'certificate-row certificate-row-credential';
    row.id = 'certificate-credential';
    row.style.setProperty('--chain-depth', depth);
    row.innerHTML = '<div class="certificate-info" id="certificate-credential-info"><div class="certificate-name" id="certificate-credential-name">This credential</div></div>';
    return row;
  }

  async function changeCertificate(method, path, body) {
    try {
      const resp = await fetch(path, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined
      });
      if (!resp.ok) {
        showAPIError('Revoking or withdrawing the certificate failed', await resp.json().catch(() => ({})), resp);
        return;
      }
      await renderCertificates();
    } catch (e) {
      showErrorDialog('Revoking or withdrawing the certificate failed', e.message);
    }
  }

  function delegationCount(count, kind) {
    return count + ' ' + kind + (count === 1 ? ' delegation' : ' delegations');
  }

  const delegationTimeOptions = { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' };

  function delegationTime(value) {
    return new Date(value).toLocaleString(undefined, delegationTimeOptions);
  }

  function credentialName(cred) {
    return (cred.display && cred.display.name) || cred.vct || cred.doctype || cred.format;
  }

  // A delegation ends when it expires or when its credential is revoked.
  function delegationEnded(record) {
    return record.expired || record.revoked;
  }

  // delegationTimeHTML may break the line between the date and the time, but
  // never inside either of them.
  function delegationTimeHTML(value) {
    const parts = new Intl.DateTimeFormat(undefined, delegationTimeOptions).formatToParts(new Date(value));
    const timeStart = parts.findIndex((part) => part.type === 'hour' || part.type === 'dayPeriod');
    const dateEnd = Math.max(...['year', 'month', 'day'].map((type) => parts.findIndex((part) => part.type === type)));
    const nowrap = (list) => '<span class="nowrap">' + escHtml(list.map((part) => part.value).join('').trim()) + '</span>';
    if (timeStart <= dateEnd) return nowrap(parts);
    return nowrap(parts.slice(0, timeStart)) + ' ' + nowrap(parts.slice(timeStart));
  }

  async function delegationRecords(id) {
    const resp = await fetch('api/credentials/' + encodeURIComponent(id));
    const detail = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(apiErrorText(detail, resp));
    return (detail.delegations && detail.delegations.records) || [];
  }

  async function openDelegations(cred) {
    const list = document.getElementById('delegations-list');
    list.textContent = '';
    document.getElementById('delegations-credential').textContent = credentialName(cred);
    document.getElementById('delegations-overlay').classList.add('active');
    try {
      const records = await delegationRecords(cred.id);
      const active = records.filter(record => !delegationEnded(record));
      const ended = records.filter(delegationEnded);
      if (!active.length) {
        list.innerHTML = '<p class="dialog-hint" id="delegations-none">This credential has no active delegation.</p>';
      }
      active.forEach(record => list.appendChild(delegationRow(record)));
      if (ended.length) {
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'btn btn-sm delegations-expired-toggle';
        toggle.id = 'delegations-expired-toggle';
        toggle.innerHTML = '<span id="delegations-expired-label">' + escHtml(delegationCount(ended.length, 'ended')) + '</span>' + descIcon('ic-chev', '<path d="M6 9l6 6 6-6"/>');
        toggle.setAttribute('aria-expanded', 'false');
        toggle.setAttribute('aria-controls', 'delegations-expired');
        const group = document.createElement('div');
        group.id = 'delegations-expired';
        group.hidden = true;
        ended.forEach(record => group.appendChild(delegationRow(record)));
        toggle.addEventListener('click', () => {
          group.hidden = !group.hidden;
          toggle.setAttribute('aria-expanded', String(!group.hidden));
        });
        list.appendChild(toggle);
        list.appendChild(group);
      }
    } catch (e) {
      showErrorDialog('Loading the delegations failed', e.message);
    }
  }

  function delegateSummaryHTML(entry) {
    let html = 'Delegate this credential';
    if (entry.delegate_key_thumbprint) html += ' to the key <span class="nowrap">' + escHtml(shortThumbprint(entry.delegate_key_thumbprint)) + '</span>';
    if (typeof entry.delegate_payload.exp === 'number') html += ' until ' + delegationTimeHTML(entry.delegate_payload.exp * 1000);
    return html;
  }

  function shortThumbprint(value) {
    return value.length > 16 ? value.slice(0, 8) + '…' + value.slice(-6) : value;
  }

  // The summary shows an object or array limit by its name alone, so it stays
  // short. The open row shows its value.
  function delegateLineHTML(delegated) {
    const parts = (delegated.limits || []).map(limit => (limit.json ? limit.name : limit.name + ': ' + limit.value));
    if (delegated.key_thumbprint) parts.push('key: ' + shortThumbprint(delegated.key_thumbprint));
    return parts.map((part, i) => '<span class="delegation-pair">' + escHtml(part + (i < parts.length - 1 ? ',' : '')) + '</span>').join(' ');
  }

  function delegateLimitHTML(limit) {
    if (!limit.json) return escHtml(limit.value);
    return '<pre class="delegation-limit-json">' + escHtml(JSON.stringify(JSON.parse(limit.value), null, 2)) + '</pre>';
  }

  function delegationRow(record) {
    const row = document.createElement('div');
    row.className = 'certificate-row delegation-row';
    row.id = 'delegation-' + domID(record.id);
    row.dataset.testid = 'delegation-row';
    let pill;
    if (record.revoked) {
      pill = '<span class="status-badge status-revoked" id="' + row.id + '-until">Credential revoked</span>';
    } else if (record.expired) {
      pill = '<span class="status-badge status-expired" id="' + row.id + '-until">Expired ' + escHtml(delegationTime(record.expires_at)) + '</span>';
    } else {
      pill = '<span class="status-badge status-valid" id="' + row.id + '-until">' + (record.expires_at ? 'Until ' + escHtml(delegationTime(record.expires_at)) : 'No expiry') + '</span>';
    }
    if (delegationEnded(record)) row.classList.add('delegation-ended');
    const delegates = record.delegates || [];
    const field = (key, label, value, mono) => '<div class="delegation-field-label" id="' + row.id + '-' + key + '-label">' + label + '</div>' +
      '<div class="delegation-field-value' + (mono ? ' mono' : '') + '" id="' + row.id + '-' + key + '">' + value + '</div>';
    row.innerHTML = '<button type="button" class="delegation-toggle" id="' + row.id + '-toggle" aria-expanded="false" aria-controls="' + row.id + '-details">' +
        '<span class="certificate-info" id="' + row.id + '-info">' +
          '<span class="certificate-name" id="' + row.id + '-name">' + escHtml(record.name) + '</span>' +
          delegates.map((delegated, i) => '<span class="conf-hint delegation-summary" id="' + row.id + '-summary-' + i + '">' + delegateLineHTML(delegated) + '</span>').join('') +
        '</span>' + pill + descIcon('ic-chev', '<path d="M6 9l6 6 6-6"/>') +
      '</button>' +
      '<div class="delegation-details" id="' + row.id + '-details" hidden>' +
        '<div class="delegation-fields" id="' + row.id + '-fields">' +
          delegates.map((delegated, i) => (delegated.limits || []).map((limit, j) =>
            field('limit-' + i + '-' + j, escHtml(limit.name), delegateLimitHTML(limit), false)).join('')).join('') +
          field('client', 'Requested by', '<span class="break-anywhere">' + escHtml(record.client_id || record.name) + '</span>', true) +
          field('signed', 'Signed', escHtml(delegationTime(record.signed_at)), false) +
          field('format', 'Format', escHtml(record.format), true) +
          field('disclosed', 'Disclosed claims', (record.disclosed || []).map(escHtml).join(', ') || 'None', true) +
          delegates.filter(delegated => delegated.key_thumbprint).map((delegated, i) => field('key-' + i, 'Delegate key', '<span class="break-anywhere">' + escHtml(delegated.key_thumbprint) + '</span>', true)).join('') +
        '</div>' +
        '<div class="certificate-actions" id="' + row.id + '-actions">' +
          '<button type="button" class="btn btn-sm" id="' + row.id + '-decode">Open in decoder</button>' +
        '</div>' +
      '</div>';
    const toggle = row.querySelector('.delegation-toggle');
    const details = row.querySelector('.delegation-details');
    toggle.addEventListener('click', () => {
      details.hidden = !details.hidden;
      toggle.setAttribute('aria-expanded', String(!details.hidden));
    });
    row.querySelector('#' + row.id + '-decode').addEventListener('click', () => window.open('decoder/#credential=' + encodeURIComponent(record.chain), '_blank'));
    return row;
  }

  let delegationConfirmed = null;

  // A deleted credential stays valid at the Delegate Holder (ADR-0033), so the
  // user confirms first.
  async function confirmWithDelegations(cred, action, run) {
    if (!cred.delegations || !cred.delegations.active) {
      run();
      return;
    }
    let active;
    try {
      active = (await delegationRecords(cred.id)).filter(record => !delegationEnded(record));
    } catch (e) {
      showErrorDialog('Loading the delegations failed', e.message);
      return;
    }
    if (!active.length) {
      run();
      return;
    }
    const one = active.length === 1;
    let html = one
      ? 'This credential is delegated to ' + escHtml(active[0].name) + (active[0].expires_at ? ' until ' + delegationTimeHTML(active[0].expires_at) : ' with no expiry') + '.'
      : 'This credential has ' + delegationCount(active.length, 'active') + '.';
    const st = cred.status;
    const revocable = !!(st && st.managed && st.status === 0 && cred.protected !== true);
    const revokeInstead = document.getElementById('delegation-confirm-revoke');
    const confirm = document.getElementById('delegation-confirm-ok');
    if (action === 'delete') {
      html += ' Deleting the credential does not end ' + (one ? 'the delegation' : 'them') + '.' + (revocable ? ' Revoke the credential to end ' + (one ? 'it' : 'them') + '.' : '');
      confirm.textContent = 'Delete';
      confirm.className = 'btn btn-danger';
    } else {
      html += ' Revoking the credential also ends ' + (one ? 'the delegation' : 'its delegations') + '.';
      confirm.textContent = 'Revoke';
      confirm.className = 'btn';
    }
    revokeInstead.hidden = action !== 'delete' || !revocable;
    document.getElementById('delegation-confirm-title').textContent = (action === 'delete' ? 'Delete ' : 'Revoke ') + credentialName(cred) + '?';
    document.getElementById('delegation-confirm-warning').innerHTML = html;
    delegationConfirmed = { run, revoke: () => setCredentialStatus(cred.id, 1) };
    document.getElementById('delegation-confirm-overlay').classList.add('active');
    document.getElementById('delegation-confirm-title').focus();
  }

  async function deleteCredential(id) {
    try {
      const resp = await fetch('api/credentials/' + id, { method: 'DELETE' });
      if (!resp.ok) {
        showAPIError('Deleting the credential failed', await resp.json().catch(() => ({})), resp);
        return;
      }
      openDescriptions.delete(id);
      await loadCredentials();
      await loadLog();
    } catch (e) {
      showErrorDialog('Deleting the credential failed', e.message);
    }
  }

  processBtn.addEventListener('click', async () => {
    const uri = offerInput.value.trim();
    if (!uri) return;

    processBtn.disabled = true;
    processBtn.textContent = 'Processing…';

    try {
      const isVCI = uri.includes('credential_offer') ||
        uri.startsWith('openid-credential-offer://') ||
        uri.startsWith('haip-vci://') ||
        uri.startsWith('eu-eaa-offer://');
      const endpoint = isVCI ? 'api/offers' : 'api/presentations';
      expectError();

      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...tabHeaders },
        body: JSON.stringify({ uri: uri, interactive: true })
      });

      const result = await resp.json();
      if (followVerifierRedirect(result)) return;
      if (result.error) {
        await showFlowError(isVCI ? 'The wallet refused the credential offer' : 'The wallet refused the request', result, resp);
      } else {
        offerInput.value = '';
        await loadCredentials();
        await loadLog();
      }
    } catch (e) {
      // The flow goes on in the wallet. Its consent dialog stays open.
      if (!consentRequestOpen) showErrorDialog('The request failed', e.message);
    } finally {
      processBtn.disabled = false;
      processBtn.textContent = 'Process';
    }
  });

  const importError = document.getElementById('import-error');

  importBtn.addEventListener('click', () => {
    importOverlay.classList.add('active');
    importTextarea.value = '';
    importError.textContent = '';
    importTextarea.focus();
  });

  importCancel.addEventListener('click', () => {
    importOverlay.classList.remove('active');
  });

  importSubmit.addEventListener('click', async () => {
    const raw = importTextarea.value.trim();
    if (!raw) return;

    try {
      const resp = await fetch('api/credentials', {
        method: 'POST',
        body: raw
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        importError.textContent = 'Import failed: ' + apiErrorText(err, resp);
        return;
      }
      importOverlay.classList.remove('active');
      await loadCredentials();
    } catch (e) {
      importError.textContent = 'Import failed: ' + e.message;
    }
  });

  const issueBtn = document.getElementById('issue-btn');
  const issueOverlay = document.getElementById('issue-overlay');
  const issueForm = document.getElementById('issue-form');
  const issueError = document.getElementById('issue-error');
  const issueSubmit = document.getElementById('issue-submit');
  const issueFormat = document.getElementById('issue-format');
  const issueClaimRows = document.getElementById('issue-claim-rows');
  const issueClaimsTextarea = document.getElementById('issue-claims');
  const issueTemplateSelect = document.getElementById('issue-template');
  const issueAlwaysDisclosed = document.getElementById('issue-always-disclosed');
  let claimRowCounter = 0;
  let templatesCache = null;

  function addClaimRow(ns, key, value, sd) {
    const idx = claimRowCounter++;
    const row = document.createElement('div');
    row.className = 'claim-row';
    row.id = 'issue-claim-row-' + idx;
    row.innerHTML =
      '<input type="text" class="form-input claim-ns" id="issue-claim-ns-' + idx + '" placeholder="namespace (default: doc type)">' +
      '<input type="text" class="form-input" id="issue-claim-key-' + idx + '" placeholder="claim name">' +
      '<input type="text" class="form-input" id="issue-claim-value-' + idx + '" placeholder="value (text or JSON)">' +
      '<label class="claim-sd" id="issue-claim-sd-label-' + idx + '" title="Allow selective disclosure. Uncheck to always disclose this claim."><input type="checkbox" id="issue-claim-sd-' + idx + '" checked> SD</label>' +
      '<button type="button" class="btn btn-sm" id="issue-claim-remove-' + idx + '" title="Remove claim">&times;</button>';
    row.querySelector('input[id^="issue-claim-ns-"]').value = ns || '';
    row.querySelector('input[id^="issue-claim-key-"]').value = key || '';
    row.querySelector('input[id^="issue-claim-value-"]').value = value || '';
    row.querySelector('input[id^="issue-claim-sd-"]').checked = sd !== false;
    row.querySelector('input[id^="issue-claim-sd-"]').addEventListener('change', syncAlwaysDisclosedFromRows);
    row.querySelector('button').addEventListener('click', () => row.remove());
    issueClaimRows.appendChild(row);
  }

  function alwaysDisclosedList() {
    return issueAlwaysDisclosed.value.split(',').map(s => s.trim()).filter(Boolean);
  }

  // The Always visible input stores all paths. Row checkboxes represent only its top level
  // claims.
  function alwaysDisclosedFromRows() {
    const nested = alwaysDisclosedList().filter(p => p.indexOf('.') !== -1);
    const plain = [];
    issueClaimRows.querySelectorAll('.claim-row').forEach(row => {
      const key = row.querySelector('input[id^="issue-claim-key-"]').value.trim();
      const sd = row.querySelector('input[id^="issue-claim-sd-"]').checked;
      if (key && !sd) plain.push(key);
    });
    return plain.concat(nested);
  }

  function syncAlwaysDisclosedFromRows() {
    issueAlwaysDisclosed.value = alwaysDisclosedFromRows().join(', ');
  }

  function syncRowsFromAlwaysDisclosed() {
    const list = alwaysDisclosedList();
    issueClaimRows.querySelectorAll('.claim-row').forEach(row => {
      const key = row.querySelector('input[id^="issue-claim-key-"]').value.trim();
      row.querySelector('input[id^="issue-claim-sd-"]').checked = list.indexOf(key) === -1;
    });
  }

  // mdoc claim keys use namespace:element, matching the server format.
  function builderClaims() {
    const claims = {};
    issueClaimRows.querySelectorAll('.claim-row').forEach(row => {
      let key = row.querySelector('input[id^="issue-claim-key-"]').value.trim();
      if (!key) return;
      const ns = row.querySelector('input[id^="issue-claim-ns-"]').value.trim();
      if (ns && issueFormat.value === 'mdoc') key = ns + ':' + key;
      const rawVal = row.querySelector('input[id^="issue-claim-value-"]').value;
      let val = rawVal;
      try { val = JSON.parse(rawVal); } catch (e) { /* Leave non-JSON input as a string. */ }
      claims[key] = val;
    });
    return claims;
  }

  function fillClaimRows(claims) {
    issueClaimRows.textContent = '';
    claimRowCounter = 0;
    Object.keys(claims || {}).forEach(key => {
      const val = claims[key];
      let ns = '';
      let name = key;
      if (issueFormat.value === 'mdoc') {
        const sep = key.indexOf(':');
        if (sep > 0) {
          ns = key.slice(0, sep);
          name = key.slice(sep + 1);
        }
      }
      addClaimRow(ns, name, typeof val === 'string' ? val : JSON.stringify(val));
    });
    if (claimRowCounter === 0) addClaimRow('', '', '');
  }

  function updateIssueFormatFields() {
    const fmt = issueFormat.value;
    issueForm.querySelectorAll('[data-formats]').forEach(el => {
      el.hidden = el.dataset.formats.split(' ').indexOf(fmt) === -1;
    });
    issueClaimRows.classList.toggle('show-ns', fmt === 'mdoc');
    issueClaimRows.classList.toggle('show-sd', fmt === 'sdjwt');
    updateAlwaysDisclosedVisibility();
  }

  function updateAlwaysDisclosedVisibility() {
    const show = issueFormat.value === 'sdjwt' &&
      document.getElementById('issue-claims-mode-json').checked;
    issueAlwaysDisclosed.hidden = !show;
    issueForm.querySelector('label[for="issue-always-disclosed"]').hidden = !show;
  }

  // Saving under the name of another template replaces it.
  async function confirmTemplateName(name, current) {
    if (name === current) return true;
    let templates = [];
    try {
      templates = await loadTemplates(true);
    } catch (e) {
      return true;
    }
    if (!templates.some((tpl) => tpl.name === name)) return true;
    return window.confirm('Replace the template "' + name + '"?');
  }

  async function loadTemplates(force) {
    if (templatesCache && !force) return templatesCache;
    const resp = await fetch('api/templates');
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    templatesCache = await resp.json();
    return templatesCache;
  }

  async function fillIssueTemplateSelect() {
    let templates = [];
    try {
      templates = await loadTemplates(true);
    } catch (e) {
      return;
    }
    // The list also offers the credentials in the wallet. Picking one fills
    // the form with a template made from the credential.
    let credentials = [];
    try {
      const resp = await fetch('api/credentials');
      if (resp.ok) credentials = await resp.json();
    } catch (e) { /* The form still offers the templates. */ }
    const current = issueTemplateSelect.value;
    issueTemplateSelect.textContent = '';
    const none = document.createElement('option');
    none.value = '';
    none.textContent = '(none)';
    issueTemplateSelect.appendChild(none);
    const templateGroup = document.createElement('optgroup');
    templateGroup.label = 'Templates';
    templates.forEach(t => {
      const opt = document.createElement('option');
      opt.value = t.name;
      opt.textContent = t.name + (t.predefined ? ' (predefined)' : '');
      templateGroup.appendChild(opt);
    });
    issueTemplateSelect.appendChild(templateGroup);
    if (credentials.length) {
      const credentialGroup = document.createElement('optgroup');
      credentialGroup.label = 'Credentials in the wallet';
      credentials.forEach(cred => {
        const opt = document.createElement('option');
        opt.value = 'credential:' + cred.id;
        opt.dataset.credential = cred.id;
        const name = (cred.display && cred.display.name) || cred.vct || cred.doctype || cred.id;
        opt.textContent = name + ' (' + formatLabelFor(cred) + ', #' + cred.id.slice(0, 7) + ')';
        credentialGroup.appendChild(opt);
      });
      issueTemplateSelect.appendChild(credentialGroup);
    }
    issueTemplateSelect.value = current || '';
  }

  // applyCredentialTemplate fills the form from a credential in the wallet. Its
  // card images go into the image fields, because no template holds them.
  async function applyCredentialTemplate(id) {
    issueError.textContent = '';
    let tpl;
    try {
      const resp = await fetch('api/credentials/' + encodeURIComponent(id) + '/template');
      tpl = await resp.json();
      if (!resp.ok) {
        issueError.textContent = apiErrorText(tpl, resp);
        return;
      }
    } catch (e) {
      issueError.textContent = 'Request failed: ' + e.message;
      return;
    }
    const display = Object.assign({}, tpl.display);
    const images = { logo: display.logo, alt: display.logo_alt_text, background: display.background_image };
    delete display.logo;
    delete display.logo_alt_text;
    delete display.background_image;
    applyTemplateToForm(Object.assign({}, tpl, { display: display }));
    document.getElementById('issue-logo').value = images.logo || '';
    document.getElementById('issue-logo-alt').value = images.alt || '';
    document.getElementById('issue-bg-image').value = images.background || '';
    updateIssueImagePreviews();
    if (templateEditor) {
      const source = templateEditor.source;
      templateEditor.source = Object.assign({}, tpl, source ? { name: source.name } : {});
      if (!templateEditorName.value.trim() && display.name) {
        templateEditorName.value = display.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
      }
    }
  }

  // Send the template name so the server applies the template's images.
  let issueDisplayTemplate = '';
  // issueTemplateDisplay is the display of that template. issueTemplateImages names the
  // template images the card keeps. The form shows them as previews and keeps its own
  // fields for replacements.
  let issueTemplateDisplay = {};
  let issueTemplateImages = {};

  const ISSUE_IMAGE_FIELDS = [
    { input: 'issue-logo', preview: 'issue-logo-preview', remove: 'issue-logo-remove', key: 'logo' },
    { input: 'issue-bg-image', preview: 'issue-bg-image-preview', remove: 'issue-bg-image-remove', key: 'background_image' },
  ];

  // updateIssueImagePreviews shows each field's image, or the template's own image
  // while the field is empty.
  function updateIssueImagePreviews() {
    for (const f of ISSUE_IMAGE_FIELDS) {
      const input = document.getElementById(f.input);
      const preview = document.getElementById(f.preview);
      if (!input.dataset.placeholder) input.dataset.placeholder = input.placeholder;
      const value = input.value.trim();
      let src = '';
      if (value.startsWith('data:image/')) {
        src = value;
      } else if (!value && issueTemplateImages[f.key]) {
        src = 'api/templates/' + encodeURIComponent(issueDisplayTemplate) + '/display/' + f.key;
      }
      input.placeholder = !value && issueTemplateImages[f.key]
        ? 'The template\'s image. Upload a file, or paste a data URI or https link to replace it'
        : input.dataset.placeholder;
      preview.parentElement.hidden = !src;
      preview.hidden = false;
      if (src) preview.src = src; else preview.removeAttribute('src');
    }
  }
  for (const f of ISSUE_IMAGE_FIELDS) {
    document.getElementById(f.input).addEventListener('input', updateIssueImagePreviews);
    // A linked template image has no copy to preview. The × stays, so it can be removed.
    document.getElementById(f.preview).addEventListener('error', (e) => { e.target.hidden = true; });
    // The button removes the image the preview shows: the field's own image first,
    // then the template's.
    document.getElementById(f.remove).addEventListener('click', () => {
      const input = document.getElementById(f.input);
      if (input.value.trim()) input.value = '';
      else issueTemplateImages[f.key] = false;
      updateIssueImagePreviews();
    });
  }

  // Clear fields omitted by a new template to prevent values from mixing. Explicit form
  // values preserve user edits.
  function applyIssueTemplate(name) {
    const tpl = (templatesCache || []).find(t => t.name === name);
    if (tpl) applyTemplateToForm(tpl);
  }

  function applyTemplateToForm(tpl) {
    const display = tpl.display || {};
    issueDisplayTemplate = (display.logo || display.background_image) ? tpl.name : '';
    issueTemplateDisplay = display;
    issueTemplateImages = { logo: !!display.logo, background_image: !!display.background_image };
    if (tpl.format) issueFormat.value = tpl.format;
    updateIssueFormatFields();
    document.getElementById('issue-vct').value = tpl.vct || '';
    document.getElementById('issue-doctype').value = tpl.doctype || '';
    document.getElementById('issue-exp').value = tpl.exp || '';
    document.getElementById('issue-nbf').value = '';
    issueAlwaysDisclosed.value = (tpl.always_disclosed || []).join(', ');
    fillClaimRows(tpl.claims || {});
    syncRowsFromAlwaysDisclosed();
    issueClaimsTextarea.value = JSON.stringify(tpl.claims || {}, null, 2);
    applyTemplateDisplay(tpl.display || {});
  }

  // Keep template images when the user edits other display fields.
  function applyTemplateDisplay(display) {
    document.getElementById('issue-display-name').value = display.name || '';
    document.getElementById('issue-display-description').value = display.description || '';
    const bg = document.getElementById('issue-bg-color');
    bg.value = display.background_color || '';
    bg.dispatchEvent(new Event('input'));
    const text = document.getElementById('issue-text-color');
    text.value = display.text_color || '';
    text.dispatchEvent(new Event('input'));
    document.getElementById('issue-logo').value = '';
    document.getElementById('issue-logo-alt').value = '';
    document.getElementById('issue-bg-image').value = '';
    updateIssueImagePreviews();
  }

  function updateClaimsMode() {
    const jsonRadio = document.getElementById('issue-claims-mode-json');
    const jsonMode = jsonRadio.checked;
    if (jsonMode) {
      syncAlwaysDisclosedFromRows();
      issueClaimsTextarea.value = JSON.stringify(builderClaims(), null, 2);
    } else {
      const text = issueClaimsTextarea.value.trim();
      if (text) {
        try {
          const parsed = JSON.parse(text);
          if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            throw new Error('expected a JSON object');
          }
          fillClaimRows(parsed);
          syncRowsFromAlwaysDisclosed();
          issueError.textContent = '';
        } catch (e) {
          issueError.textContent = 'Claims must be valid JSON: ' + e.message;
          jsonRadio.checked = true;
          return;
        }
      }
    }
    issueClaimRows.hidden = jsonMode;
    document.getElementById('issue-add-claim').hidden = jsonMode;
    issueClaimsTextarea.hidden = !jsonMode;
    updateAlwaysDisclosedVisibility();
  }

  // catalogSchema reads the TS11 SchemaMeta fields of a form whose inputs are
  // named <prefix>-catalog-rulebook, -los, -binding and -trust.
  function catalogSchema(prefix) {
    const field = (name) => document.getElementById(prefix + '-catalog-' + name);
    const trust = field('trust').value.trim();
    return {
      rulebookURI: field('rulebook').value.trim(),
      attestationLoS: field('los').value,
      bindingType: field('binding').value,
      trustedAuthorities: trust ? [{ frameworkType: 'etsi_tl', value: trust, isLOTE: true }] : [],
    };
  }

  // The credential categories come from the registrar (GET
  // api/catalog/categories). A category sets the default level of security.
  let categories = [];
  const categoryOf = (id) => categories.find(c => c.id === id) || categories[categories.length - 1] || {};
  const categoryLevel = (id) => categoryOf(id).attestationLoS || (schemaOptions.attestationLoS[0] || {}).value || '';
  // The levels of security and holder bindings of a catalogue entry come
  // from the registrar (GET api/catalog/schema-options).
  let schemaOptions = { attestationLoS: [], bindingType: [] };
  const optionLabel = (field, value) => (schemaOptions[field].find(o => o.value === value) || {}).label || value;
  const defaultBinding = () => (schemaOptions.bindingType[0] || {}).value || '';
  async function loadSchemaOptions() {
    schemaOptions = await registrarRequest('GET', 'api/catalog/schema-options');
    const fill = (id, options, label) => {
      const select = document.getElementById(id);
      if (!select) return;
      const current = select.value || select.dataset.wanted || '';
      select.querySelectorAll('option[data-schema-option]').forEach(o => o.remove());
      options.forEach(o => {
        const option = document.createElement('option');
        option.value = o.value;
        option.textContent = label(o);
        option.dataset.schemaOption = '';
        select.appendChild(option);
      });
      if (current) select.value = current;
    };
    ['registrar', 'issue'].forEach(prefix => {
      fill(prefix + '-catalog-los', schemaOptions.attestationLoS, o => o.label);
      fill(prefix + '-catalog-binding', schemaOptions.bindingType, o => o.label);
    });
    // Appendix D.2 of OpenID4VCI 1.0 uses the same ISO/IEC 18045 values.
    fill('conf-key-attestation-select', schemaOptions.attestationLoS.slice().reverse(), o => o.label + ' (' + o.value + ')');
  }
  loadSchemaOptions().catch(() => { /* The selects keep their fixed options. */ });
  const categoryLabel = (id) => (categories.find(c => c.id === id) || {}).label || id;
  async function loadCategories() {
    categories = await registrarRequest('GET', 'api/catalog/categories');
    const entitlement = document.getElementById('registrar-entitlement');
    if (entitlement) {
      entitlement.innerHTML = '<option value="">From the attestation types</option>' +
        categories.map(c => '<option value="' + escHtml(c.entitlement) + '">' + escHtml(c.label) + ' provider</option>').join('');
    }
    ['registrar-catalog-category', 'issue-catalog-category'].forEach(selectID => {
      const select = document.getElementById(selectID);
      if (!select) return;
      const current = select.value || 'eaa';
      select.innerHTML = categories.map(c => '<option value="' + escHtml(c.id) + '">' + escHtml(c.description) + '</option>').join('');
      select.value = current;
    });
  }
  loadCategories().catch(() => { /* The category selects stay empty. */ });
  function linkCategoryLevel(prefix) {
    const category = document.getElementById(prefix + '-catalog-category');
    category.addEventListener('change', () => {
      document.getElementById(prefix + '-catalog-los').value = categoryLevel(category.value);
    });
  }
  // The trusted list field stays empty when the entry uses its category's
  // list, so the list follows the category.
  const ownCategoryList = (trust, category) => trust && trust.value.endsWith('trustlists/' + category);

  // catalogFields drives the "Add the template to the attestation catalogue"
  // checkbox and its fields in a form. entry() returns the catalogue fields
  // for the save request, or null when the box is unchecked.
  function catalogFields(prefix) {
    const box = document.getElementById(prefix + '-catalog');
    const fields = document.getElementById(prefix + '-catalog-fields');
    const field = (name) => document.getElementById(prefix + '-catalog-' + name);
    box.addEventListener('change', () => { fields.hidden = !box.checked; });
    return {
      reset() {
        box.checked = false;
        fields.hidden = true;
        field('name').value = '';
        field('category').value = 'eaa';
        field('rulebook').value = '';
        field('los').value = categoryLevel('eaa');
        field('binding').value = defaultBinding();
        field('trust').value = '';
      },
      // validate returns the first problem found in the browser. The server
      // checks the rest and refuses the whole save.
      validate(defaultName) {
        if (!box.checked) return '';
        if (!field('name').value.trim() && !defaultName) return 'The catalogue needs a name for the attestation';
        for (const name of ['rulebook', 'trust']) {
          const value = field(name).value.trim();
          if (value && !/^https?:\/\/\S+$/i.test(value)) {
            return (name === 'rulebook' ? 'The rulebook' : 'The trusted list') + ' must be an http or https URL';
          }
        }
        return '';
      },
      fill(entry) {
        box.checked = true;
        fields.hidden = false;
        const schema = entry.schema || {};
        field('name').value = entry.name || '';
        field('category').value = entry.category || 'eaa';
        field('rulebook').value = schema.rulebookURI || '';
        field('los').value = schema.attestationLoS || categoryLevel(field('category').value);
        field('binding').value = schema.bindingType || 'key';
        const trust = (schema.trustedAuthorities || [])[0];
        field('trust').value = trust && !ownCategoryList(trust, entry.category) ? trust.value : '';
      },
      entry(defaultName) {
        if (!box.checked) return null;
        return { name: field('name').value.trim() || defaultName, category: field('category').value, schema: catalogSchema(prefix) };
      },
    };
  }
  const issueCatalog = catalogFields('issue');
  linkCategoryLevel('issue');
  // The catalogue takes a template, so issuing offers it only with a
  // template name. The template editor always offers it.
  function syncIssueCatalog() {
    const show = issueForm.classList.contains('template-mode') ||
      document.getElementById('issue-save-template').value.trim() !== '';
    document.querySelectorAll('.issue-catalog-part').forEach((el) => { el.hidden = !show; });
    if (!show) issueCatalog.reset();
  }
  document.getElementById('issue-save-template').addEventListener('input', syncIssueCatalog);

  // Reset other fields when the format changes because their values may not apply.
  function resetIssueFields() {
    document.getElementById('issue-vct').value = '';
    document.getElementById('issue-doctype').value = '';
    document.getElementById('issue-exp').value = '';
    document.getElementById('issue-nbf').value = '';
    document.getElementById('issue-batch').value = '';
    document.getElementById('issue-binding').value = 'bound';
    document.getElementById('issue-save-template').value = '';
    issueCatalog.reset();
    syncIssueCatalog();
    document.getElementById('issue-status-list').value = 'auto';
    document.getElementById('issue-status-list-uri').value = '';
    document.getElementById('issue-status-list-uri').hidden = true;
    document.getElementById('issue-status-list-idx').value = '';
    document.getElementById('issue-status-list-idx').hidden = true;
    issueTemplateSelect.value = '';
    issueAlwaysDisclosed.value = '';
    issueDisplayTemplate = '';
    issueTemplateDisplay = {};
    issueTemplateImages = {};
    applyTemplateDisplay({});
    document.getElementById('issue-claims-mode-builder').checked = true;
    issueClaimsTextarea.value = '';
    issueError.textContent = '';
    updateIssueFormatFields();
    fillClaimRows({});
    updateClaimsMode();
  }

  // A wallet has a status list only when its serving configuration provides a URL.
  async function updateStatusListOption() {
    const autoOption = document.getElementById('issue-status-list-auto');
    try {
      const resp = await fetch('api/config');
      const config = await resp.json();
      const configured = Boolean(config.status_list_url);
      autoOption.disabled = !configured;
      autoOption.textContent = configured ? 'Wallet status list' : 'Wallet status list (not configured)';
      if (!configured && document.getElementById('issue-status-list').value === 'auto') {
        document.getElementById('issue-status-list').value = 'none';
      }
    } catch (e) {
      // Keep the default when configuration cannot be loaded.
    }
  }

  issueBtn.addEventListener('click', () => {
    setTemplateMode(null);
    issueForm.reset();
    resetIssueFields();
    issueOverlay.classList.add('active');
    fillIssueTemplateSelect();
    updateStatusListOption();
  });

  issueFormat.addEventListener('change', resetIssueFields);

  issueTemplateSelect.addEventListener('change', () => {
    const credential = issueTemplateSelect.selectedOptions[0] && issueTemplateSelect.selectedOptions[0].dataset.credential;
    if (credential) {
      applyCredentialTemplate(credential);
    } else if (issueTemplateSelect.value) {
      applyIssueTemplate(issueTemplateSelect.value);
    } else {
      const format = issueFormat.value;
      issueForm.reset();
      issueFormat.value = format;
      resetIssueFields();
    }
  });

  issueAlwaysDisclosed.addEventListener('change', syncRowsFromAlwaysDisclosed);

  document.getElementById('issue-status-list').addEventListener('change', () => {
    const custom = document.getElementById('issue-status-list').value === 'custom';
    document.getElementById('issue-status-list-uri').hidden = !custom;
    document.getElementById('issue-status-list-idx').hidden = !custom;
  });

  document.getElementById('issue-add-claim').addEventListener('click', () => addClaimRow('', ''));

  document.getElementById('issue-claims-mode-builder').addEventListener('change', updateClaimsMode);
  document.getElementById('issue-claims-mode-json').addEventListener('change', updateClaimsMode);

  document.getElementById('issue-cancel').addEventListener('click', () => {
    issueOverlay.classList.remove('active');
    if (templateEditor) {
      setTemplateMode(null);
      templatesOverlay.classList.add('active');
    }
  });

  function bindColorPicker(pickerId, textId) {
    const picker = document.getElementById(pickerId);
    const text = document.getElementById(textId);
    picker.addEventListener('input', () => { text.value = picker.value; });
    text.addEventListener('input', () => {
      if (/^#[0-9a-fA-F]{6}$/.test(text.value.trim())) picker.value = text.value.trim();
    });
  }
  bindColorPicker('issue-bg-color-picker', 'issue-bg-color');
  bindColorPicker('issue-text-color-picker', 'issue-text-color');

  // Both images travel base64-encoded in one request, which the wallet limits to 1 MB.
  const MAX_UPLOAD_BYTES = 350 * 1024;

  function bindImageUpload(fileId, textId) {
    document.getElementById(fileId).addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      if (file.size > MAX_UPLOAD_BYTES) {
        issueError.textContent = 'The image is too large. Choose one up to 350 KB.';
        e.target.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        document.getElementById(textId).value = reader.result;
        updateIssueImagePreviews();
      };
      reader.onerror = () => { issueError.textContent = 'Could not read the selected file.'; };
      reader.readAsDataURL(file);
    });
  }
  bindImageUpload('issue-logo-file', 'issue-logo');
  bindImageUpload('issue-bg-image-file', 'issue-bg-image');

  // issueRequestBody is the body of POST api/issue for the form's values. It
  // throws an Error with a message for the form.
  function issueRequestBody() {
    const body = { format: issueFormat.value };
    if (document.getElementById('issue-claims-mode-json').checked) {
      const claimsText = issueClaimsTextarea.value.trim();
      if (claimsText) {
        try {
          body.claims = JSON.parse(claimsText);
        } catch (e) {
          throw new Error('Claims must be valid JSON: ' + e.message);
        }
      }
    } else {
      const claims = builderClaims();
      if (Object.keys(claims).length > 0) body.claims = claims;
    }
    const vct = document.getElementById('issue-vct').value.trim();
    if (vct) body.vct = vct;
    const doctype = document.getElementById('issue-doctype').value.trim();
    if (doctype) body.doctype = doctype;
    const exp = document.getElementById('issue-exp').value.trim();
    if (exp) body.exp = exp;
    const nbf = document.getElementById('issue-nbf').value.trim();
    if (nbf) body.nbf = nbf;
    // Each batch copy uses a distinct holder key. The wallet rotates between copies during
    // presentation. A JWT VC has no batch and no holder binding choice.
    if (issueFormat.value !== 'jwt') {
      const batch = parseInt(document.getElementById('issue-batch').value, 10);
      if (batch >= 2) body.batch = batch;
      if (document.getElementById('issue-binding').value === 'unbound') body.unbound = true;
    }
    const statusListMode = document.getElementById('issue-status-list').value;
    if (statusListMode === 'none') {
      body.status_list_uri = '';
    } else if (statusListMode === 'custom') {
      body.status_list_uri = document.getElementById('issue-status-list-uri').value.trim();
      const idx = document.getElementById('issue-status-list-idx').value.trim();
      if (idx) body.status_list_idx = parseInt(idx, 10);
    }
    if (issueFormat.value === 'sdjwt') {
      const always = document.getElementById('issue-claims-mode-json').checked ? alwaysDisclosedList() : alwaysDisclosedFromRows();
      if (always.length > 0) body.always_disclosed = always;
    }
    const saveTemplate = document.getElementById('issue-save-template').value.trim();
    if (saveTemplate) body.save_as_template = saveTemplate;
    const catalogProblem = issueCatalog.validate(saveTemplate);
    if (catalogProblem) throw new Error(catalogProblem);
    const catalog = issueCatalog.entry(saveTemplate);
    if (catalog && !saveTemplate) throw new Error('Enter a template name to add the template to the catalogue');
    if (catalog) body.catalog = catalog;
    const signingKey = document.getElementById('issue-signing-key').value.trim();
    if (signingKey) body.signing_key = signingKey;
    const signingCert = document.getElementById('issue-signing-cert').value.trim();
    if (signingCert) body.signing_cert = signingCert;

    const display = {};
    const dName = document.getElementById('issue-display-name').value.trim();
    if (dName) display.name = dName;
    const dDesc = document.getElementById('issue-display-description').value.trim();
    if (dDesc) display.description = dDesc;
    const bgColor = document.getElementById('issue-bg-color').value.trim();
    if (bgColor) display.background_color = bgColor;
    const txtColor = document.getElementById('issue-text-color').value.trim();
    if (txtColor) display.text_color = txtColor;
    const logo = document.getElementById('issue-logo').value.trim();
    if (logo) display.logo = logo;
    const logoAlt = document.getElementById('issue-logo-alt').value.trim();
    if (logoAlt) display.logo_alt_text = logoAlt;
    const bgImage = document.getElementById('issue-bg-image').value.trim();
    if (bgImage) display.background_image = bgImage;
    // The server applies template display values beneath fields explicitly supplied by the
    // form. Without a removed template image the template's name is enough. Otherwise the
    // display carries the template images the card keeps.
    const removed = ISSUE_IMAGE_FIELDS.some(f => issueTemplateDisplay[f.key] && !issueTemplateImages[f.key]);
    if (issueDisplayTemplate && !removed) {
      body.display_template = issueDisplayTemplate;
    } else if (issueDisplayTemplate) {
      if (issueTemplateImages.logo && !display.logo) {
        display.logo = issueTemplateDisplay.logo;
        if (!display.logo_alt_text && issueTemplateDisplay.logo_alt_text) display.logo_alt_text = issueTemplateDisplay.logo_alt_text;
      }
      if (issueTemplateImages.background_image && !display.background_image) display.background_image = issueTemplateDisplay.background_image;
    }
    if (Object.keys(display).length > 0) body.display = display;

    return body;
  }

  issueForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    issueError.textContent = '';
    if (templateEditor) {
      await saveTemplateFromEditor();
      return;
    }

    let body;
    try {
      body = issueRequestBody();
    } catch (e) {
      issueError.textContent = e.message;
      return;
    }
    if (body.save_as_template && !(await confirmTemplateName(body.save_as_template))) return;

    issueSubmit.disabled = true;
    issueSubmit.textContent = 'Issuing…';
    try {
      const resp = await fetch('api/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const result = await resp.json();
      if (!resp.ok) {
        issueError.textContent = apiErrorText(result, resp);
        return;
      }
      issueOverlay.classList.remove('active');
      if (body.save_as_template) templatesCache = null;
      await loadCredentials();
      await loadLog();
    } catch (e) {
      issueError.textContent = 'Request failed: ' + e.message;
    } finally {
      issueSubmit.disabled = false;
      issueSubmit.textContent = 'Issue';
    }
  });

  const templatesOverlay = document.getElementById('templates-overlay');
  const templatesList = document.getElementById('templates-list');
  const templateError = document.getElementById('template-error');
  const templateEditorHead = document.getElementById('template-editor-head');
  const templateEditorName = document.getElementById('template-editor-name');
  const templateEditorJSON = document.getElementById('template-editor-json');
  const issueFormGrid = document.getElementById('issue-form-grid');

  // templateEditor is set while the issue dialog edits a template. source is
  // the original template. The saved template keeps the fields hidden in the
  // builder.
  let templateEditor = null;

  function setTemplateMode(editor) {
    templateEditor = editor;
    const on = editor !== null;
    issueForm.classList.toggle('template-mode', on);
    syncIssueCatalog();
    templateEditorHead.hidden = !on;
    document.getElementById('issue-title').textContent = on ? (editor.source ? 'Edit template' : 'New template') : 'Issue credential';
    document.getElementById('issue-hint').textContent = on ? 'JSON shows every template field.' : 'Only the format is required.';
    issueSubmit.textContent = on ? 'Save template' : 'Issue';
    document.getElementById('template-editor-mode-builder').checked = true;
    templateEditorJSON.hidden = true;
    issueFormGrid.hidden = false;
  }

  function openTemplateEditor(tpl) {
    issueForm.reset();
    resetIssueFields();
    setTemplateMode({ source: tpl || null });
    templateEditorName.value = tpl ? tpl.name : '';
    if (tpl) applyTemplateToForm(tpl);
    templatesOverlay.classList.remove('active');
    issueOverlay.classList.add('active');
    fillIssueTemplateSelect();
    templateEditorName.focus();
  }

  // templateFromBuilder reads the template from the builder fields.
  function templateFromBuilder() {
    const source = (templateEditor && templateEditor.source) || {};
    const doc = Object.assign({}, source);
    delete doc.name;
    delete doc.predefined;
    delete doc.configured;
    doc.format = issueFormat.value;
    const typeField = doc.format === 'mdoc' ? 'doctype' : 'vct';
    const type = document.getElementById(doc.format === 'mdoc' ? 'issue-doctype' : 'issue-vct').value.trim();
    // Setting the type in place keeps it near the top of the YAML.
    for (const field of ['vct', 'doctype']) {
      if (field !== typeField || !type) delete doc[field];
    }
    if (type) doc[typeField] = type;
    const exp = document.getElementById('issue-exp').value.trim();
    if (exp) doc.exp = exp; else delete doc.exp;
    if (document.getElementById('issue-claims-mode-json').checked) {
      doc.claims = JSON.parse(issueClaimsTextarea.value.trim() || '{}');
    } else {
      doc.claims = builderClaims();
    }
    const fromRows = !document.getElementById('issue-claims-mode-json').checked;
    const always = doc.format !== 'sdjwt' ? [] : fromRows ? alwaysDisclosedFromRows() : alwaysDisclosedList();
    if (always.length > 0) doc.always_disclosed = always; else delete doc.always_disclosed;
    const display = {};
    const field = (id) => document.getElementById(id).value.trim();
    const fields = {
      name: 'issue-display-name', description: 'issue-display-description',
      background_color: 'issue-bg-color', text_color: 'issue-text-color',
      logo: 'issue-logo', logo_alt_text: 'issue-logo-alt', background_image: 'issue-bg-image',
    };
    for (const [key, id] of Object.entries(fields)) {
      if (field(id)) display[key] = field(id);
    }
    // The form fills its fields from a template: the edited one, or the one
    // picked in the template select. It shows that template's images as
    // previews and leaves their fields empty. A preview image goes into the
    // saved template unless the user removed or replaced it.
    for (const f of ISSUE_IMAGE_FIELDS) {
      if (display[f.key] || !issueTemplateImages[f.key] || !issueTemplateDisplay[f.key]) continue;
      display[f.key] = issueTemplateDisplay[f.key];
      if (f.key === 'logo' && !display.logo_alt_text && issueTemplateDisplay.logo_alt_text) {
        display.logo_alt_text = issueTemplateDisplay.logo_alt_text;
      }
    }
    if (Object.keys(display).length > 0) doc.display = display; else delete doc.display;
    const defaultName = display.name || templateEditorName.value.trim();
    const catalog = issueCatalog.entry(defaultName);
    if (catalog) doc.catalog = catalog; else delete doc.catalog;
    return doc;
  }

  function templateFromJSON() {
    const doc = JSON.parse(templateEditorJSON.value);
    if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
      throw new Error('expected a JSON object');
    }
    return doc;
  }

  function updateTemplateEditorMode() {
    const json = document.getElementById('template-editor-mode-json').checked;
    issueError.textContent = '';
    try {
      if (json) {
        templateEditorJSON.value = JSON.stringify(templateFromBuilder(), null, 2);
      } else {
        const doc = templateFromJSON();
        templateEditor.source = Object.assign({}, doc, { name: templateEditorName.value.trim() });
        applyTemplateToForm(doc);
        issueCatalog.reset();
        if (doc.catalog) issueCatalog.fill(doc.catalog);
      }
    } catch (e) {
      issueError.textContent = 'Template must be valid JSON: ' + e.message;
      document.getElementById(json ? 'template-editor-mode-builder' : 'template-editor-mode-json').checked = true;
      return;
    }
    templateEditorJSON.hidden = !json;
    issueFormGrid.hidden = json;
  }
  document.getElementById('template-editor-mode-builder').addEventListener('change', updateTemplateEditorMode);
  document.getElementById('template-editor-mode-json').addEventListener('change', updateTemplateEditorMode);

  // templateSaveRequest is the name and document of PUT api/templates/{name}
  // for the editor's values. It throws an Error with a message for the form.
  function templateSaveRequest() {
    const name = templateEditorName.value.trim();
    if (!name) throw new Error('Template name is required');
    let doc;
    try {
      doc = document.getElementById('template-editor-mode-json').checked ? templateFromJSON() : templateFromBuilder();
    } catch (e) {
      throw new Error('Template must be valid JSON: ' + e.message);
    }
    if (!document.getElementById('template-editor-mode-json').checked) {
      const problem = issueCatalog.validate((doc.display && doc.display.name) || name);
      if (problem) throw new Error(problem);
    }
    return { name, doc };
  }

  async function saveTemplateFromEditor() {
    let name, doc;
    try {
      ({ name, doc } = templateSaveRequest());
    } catch (e) {
      issueError.textContent = e.message;
      if (!templateEditorName.value.trim()) templateEditorName.focus();
      return;
    }
    if (!(await confirmTemplateName(name, templateEditor && templateEditor.source ? templateEditor.source.name : null))) return;
    issueSubmit.disabled = true;
    try {
      const resp = await fetch('api/templates/' + encodeURIComponent(name), {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(doc)
      });
      const result = await resp.json();
      if (!resp.ok) {
        issueError.textContent = apiErrorText(result, resp);
        return;
      }
      templatesCache = null;
      setTemplateMode(null);
      issueOverlay.classList.remove('active');
      templatesOverlay.classList.add('active');
      await renderTemplatesList();
    } catch (e) {
      issueError.textContent = 'Request failed: ' + e.message;
    } finally {
      issueSubmit.disabled = false;
    }
  }

  // issueCommand is the API and CLI command for issuing with the form's values.
  function issueCommand(body) {
    const flags = [['--wallet'], ['--remote', eudiDialogs.remoteURL()]];
    // Linux takes at most 128 KiB in one argument. Large values go to files
    // first.
    const LARGE = 16 * 1024;
    const files = [];
    const steps = [];
    if (body.claims) {
      const claims = JSON.stringify(body.claims);
      if (claims.length > LARGE) {
        files.push('claims.json');
        steps.push('cat > claims.json' + eudiDialogs.heredoc(JSON.stringify(body.claims, null, 2)));
        flags.push(['--claims', '@claims.json']);
      } else {
        flags.push(['--claims', claims]);
      }
    }
    if (body.vct) flags.push(['--vct', body.vct]);
    if (body.doctype) flags.push(['--doc-type', body.doctype]);
    if (body.exp) flags.push(['--exp', body.exp]);
    if (body.nbf) flags.push(['--nbf', body.nbf]);
    if (body.batch) flags.push(['--batch', String(body.batch)]);
    if (body.unbound) flags.push(['--unbound']);
    if ('status_list_uri' in body) flags.push(['--status-list-uri', body.status_list_uri]);
    if (body.status_list_idx !== undefined) flags.push(['--status-list-idx', String(body.status_list_idx)]);
    if (body.always_disclosed) flags.push(['--always-disclosed', body.always_disclosed.join(',')]);
    if (body.save_as_template) flags.push(['--save-template', body.save_as_template]);
    const display = body.display || {};
    for (const [field, flag] of [['name', '--display-name'], ['description', '--display-description'],
      ['background_color', '--background-color'], ['text_color', '--text-color'], ['logo', '--logo'],
      ['logo_alt_text', '--logo-alt'], ['background_image', '--background-image']]) {
      const value = display[field];
      if (!value) continue;
      const image = /^data:image\/([a-z0-9.+-]+);base64,(.*)$/i.exec(value);
      if (image && value.length > LARGE) {
        const file = field.replace('_', '-') + '.' + image[1].replace('svg+xml', 'svg').replace('jpeg', 'jpg');
        files.push(file);
        steps.push('base64 -d > ' + file + eudiDialogs.heredoc(image[2].match(/.{1,76}/g).join('\n')));
        flags.push([flag, file]);
        continue;
      }
      flags.push([flag, value]);
    }
    if (body.display_template) flags.push(['--display-template', body.display_template]);
    if (body.catalog) flags.push(['--catalog', JSON.stringify(body.catalog)]);
    if (body.signing_key) flags.push(['--key', body.signing_key]);
    if (body.signing_cert) flags.push(['--cert', body.signing_cert]);
    const keyNote = body.signing_key ? 'The command contains the private signing key, so it ends up in your shell history.' : '';
    const notes = [];
    if (files.length) notes.push('The command first writes ' + files.join(', ') + ' to the current directory.');
    if (keyNote) notes.push(keyNote);
    return {
      curl: eudiDialogs.curl('POST', 'api/issue', body),
      note: keyNote,
      cli: (steps.length ? steps.join('\n') + '\n\n' : '') + eudiDialogs.cli('eudi issue ' + body.format, flags),
      cliNote: notes.join(' '),
    };
  }

  // templateCommand is the API and CLI command for saving the edited template.
  function templateCommand() {
    const { name, doc } = templateSaveRequest();
    return {
      curl: eudiDialogs.curl('PUT', 'api/templates/' + encodeURIComponent(name), doc),
      cli: eudiDialogs.cli('eudi templates import -', [['--name', name], ['--remote', eudiDialogs.remoteURL()]]) +
        eudiDialogs.heredoc(JSON.stringify(doc, null, 2)),
      yaml: eudiDialogs.yaml(doc),
      yamlNote: 'Save it as ' + name + '.yaml in the templates directory of --config or in the directory of --templates. The wallet reads it on every start.',
    };
  }

  eudiDialogs.setCommand(document.getElementById('issue-dialog'), () =>
    templateEditor ? templateCommand() : issueCommand(issueRequestBody()));

  async function renderTemplatesList() {
    let templates = [];
    try {
      templates = await loadTemplates(true);
    } catch (e) {
      templateError.textContent = 'Failed to load templates: ' + e.message;
      return;
    }
    templatesList.textContent = '';
    templates.forEach(tpl => {
      const row = document.createElement('div');
      row.className = 'template-row';
      row.id = 'template-row-' + tpl.name;
      row.dataset.templateName = tpl.name;
      row.dataset.predefined = tpl.predefined ? 'true' : 'false';
      row.dataset.configured = tpl.configured ? 'true' : 'false';

      const label = document.createElement('span');
      label.className = 'template-row-name';
      label.id = row.id + '-name';
      label.textContent = tpl.name;
      row.appendChild(label);

      const meta = document.createElement('span');
      meta.className = 'template-row-meta';
      meta.id = row.id + '-meta';
      meta.textContent = (tpl.format || 'any') + (tpl.predefined ? ' · predefined' : '') + (tpl.configured ? ' · from config' : '');
      row.appendChild(meta);

      // A configured template comes from the operator's files. Only a change
      // to those files edits or removes it.
      if (!tpl.configured) {
        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn btn-sm';
        editBtn.id = 'template-edit-' + tpl.name;
        editBtn.textContent = 'Edit';
        editBtn.addEventListener('click', () => openTemplateEditor(tpl));
        row.appendChild(editBtn);
      }

      if (!tpl.predefined && !tpl.configured) {
        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-sm';
        deleteBtn.id = 'template-delete-' + tpl.name;
        deleteBtn.textContent = 'Delete';
        deleteBtn.addEventListener('click', async () => {
          templateError.textContent = '';
          try {
            const resp = await fetch('api/templates/' + encodeURIComponent(tpl.name), { method: 'DELETE' });
            if (!resp.ok) {
              const result = await resp.json();
              templateError.textContent = apiErrorText(result, resp);
              return;
            }
            await renderTemplatesList();
          } catch (e) {
            templateError.textContent = 'Request failed: ' + e.message;
          }
        });
        row.appendChild(deleteBtn);
      }

      templatesList.appendChild(row);
    });
  }

  function openTemplates() {
    templateError.textContent = '';
    templatesOverlay.classList.add('active');
    renderTemplatesList();
  }
  document.getElementById('templates-link').addEventListener('click', (event) => {
    event.preventDefault();
    openTemplates();
  });

  document.getElementById('template-new').addEventListener('click', () => openTemplateEditor(null));

  document.getElementById('template-close').addEventListener('click', () => {
    templatesOverlay.classList.remove('active');
  });

  const transactionTemplatesOverlay = document.getElementById('transaction-templates-overlay');
  const transactionTemplatesList = document.getElementById('transaction-templates-list');
  const transactionTemplatesError = document.getElementById('transaction-templates-error');
  const transactionTemplateOverlay = document.getElementById('transaction-template-overlay');
  const transactionTemplateName = document.getElementById('transaction-template-name');
  const transactionTemplateDescription = document.getElementById('transaction-template-description');
  const transactionTemplateJSON = document.getElementById('transaction-template-json');
  const transactionTemplateWarnings = document.getElementById('transaction-template-warnings');
  const transactionTemplateError = document.getElementById('transaction-template-error');
  const transactionTemplateModeJSON = document.getElementById('transaction-template-mode-json');
  const transactionTemplateBuilder = document.getElementById('transaction-template-builder');
  const transactionTemplateJSONEditor = document.getElementById('transaction-template-json-editor');
  const transactionTemplateType = document.getElementById('transaction-template-type');
  const transactionTemplateCustomType = document.getElementById('transaction-template-custom-type');
  const transactionTemplateHashAlgs = document.getElementById('transaction-template-hash-algs');
  const transactionTemplateCredentialIDs = document.getElementById('transaction-template-credential-ids');
  const transactionTemplateFieldRows = document.getElementById('transaction-template-field-rows');
  const transactionTemplateFieldNames = document.getElementById('transaction-template-field-names');
  const transactionTemplateFieldsHint = document.getElementById('transaction-template-fields-hint');
  // Members defined by OpenID4VP 1.0 §5.1 for every type. TS12 v1.0.1 §4.2
  // adds payload, which holds the fields of a TS12 type.
  const TRANSACTION_DATA_MEMBERS = ['type', 'credential_ids', 'transaction_data_hashes_alg'];
  let transactionDataTypes = null;
  let transactionFieldCounter = 0;

  async function loadTransactionDataTypes() {
    if (transactionDataTypes) return transactionDataTypes;
    const resp = await fetch('api/transaction-data-types');
    const body = await resp.json();
    if (!resp.ok) throw new Error(apiErrorText(body, resp));
    transactionDataTypes = body;
    return body;
  }

  async function renderTransactionTemplatesList() {
    let templates;
    try {
      const resp = await fetch('api/transaction-templates');
      templates = await resp.json();
      if (!resp.ok) throw new Error(apiErrorText(templates, resp));
    } catch (e) {
      transactionTemplatesError.textContent = 'Failed to load transaction templates: ' + e.message;
      return;
    }
    transactionTemplatesList.textContent = '';
    templates.forEach(tpl => {
      const row = document.createElement('div');
      row.className = 'template-row';
      row.id = 'transaction-template-row-' + tpl.name;
      row.dataset.templateName = tpl.name;
      row.dataset.predefined = tpl.predefined ? 'true' : 'false';
      row.dataset.configured = tpl.configured ? 'true' : 'false';

      const label = document.createElement('span');
      label.className = 'template-row-name';
      label.id = row.id + '-name';
      label.textContent = tpl.name;
      row.appendChild(label);

      const meta = document.createElement('span');
      meta.className = 'template-row-meta';
      meta.id = row.id + '-meta';
      const notes = [(tpl.transaction_data && tpl.transaction_data.type) || ''];
      if (tpl.predefined) notes.push('predefined');
      if (tpl.configured) notes.push('from config');
      if (tpl.warnings && tpl.warnings.length) notes.push(tpl.warnings.length === 1 ? '1 warning' : tpl.warnings.length + ' warnings');
      meta.textContent = notes.join(' · ');
      row.appendChild(meta);

      // A configured template comes from the operator's files. Only a change
      // to those files edits or removes it.
      if (!tpl.configured) {
        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn btn-sm';
        editBtn.id = 'transaction-template-edit-' + tpl.name;
        editBtn.textContent = 'Edit';
        editBtn.addEventListener('click', () => openTransactionTemplateEditor(tpl));
        row.appendChild(editBtn);
      }

      if (!tpl.predefined && !tpl.configured) {
        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-sm';
        deleteBtn.id = 'transaction-template-delete-' + tpl.name;
        deleteBtn.textContent = 'Delete';
        deleteBtn.addEventListener('click', async () => {
          transactionTemplatesError.textContent = '';
          try {
            const resp = await fetch('api/transaction-templates/' + encodeURIComponent(tpl.name), { method: 'DELETE' });
            if (!resp.ok) {
              transactionTemplatesError.textContent = apiErrorText(await resp.json(), resp);
              return;
            }
            await renderTransactionTemplatesList();
          } catch (e) {
            transactionTemplatesError.textContent = 'Request failed: ' + e.message;
          }
        });
        row.appendChild(deleteBtn);
      }

      transactionTemplatesList.appendChild(row);
    });
  }

  function openTransactionTemplates() {
    transactionTemplatesError.textContent = '';
    transactionTemplatesOverlay.classList.add('active');
    renderTransactionTemplatesList();
  }
  document.getElementById('transaction-templates-link').addEventListener('click', (event) => {
    event.preventDefault();
    openTransactionTemplates();
  });
  document.getElementById('transaction-templates-close').addEventListener('click', () => {
    transactionTemplatesOverlay.classList.remove('active');
  });

  function showTransactionTemplateWarnings(warnings) {
    transactionTemplateWarnings.textContent = '';
    (warnings || []).forEach((text, i) => {
      const item = document.createElement('li');
      item.id = 'transaction-template-warning-' + i;
      item.textContent = text;
      transactionTemplateWarnings.appendChild(item);
    });
    transactionTemplateWarnings.hidden = !(warnings && warnings.length);
  }

  // transactionDataTypeInfo is the listed type, or null for a custom type.
  function transactionDataTypeInfo(type) {
    return (transactionDataTypes.types || []).find(t => t.type === type) || null;
  }

  function selectedTransactionDataType() {
    return transactionTemplateType.value || transactionTemplateCustomType.value.trim();
  }

  function isTS12Type(type) {
    const info = transactionDataTypeInfo(type);
    return Boolean(info && info.ts12);
  }

  const FIELD_PLACEHOLDERS = {
    string: 'text', number: 'number', integer: 'number', boolean: 'true or false',
    object: 'JSON object', array: 'JSON array',
  };

  function fieldPlaceholder(name) {
    const info = transactionDataTypeInfo(selectedTransactionDataType());
    const field = info && (info.fields || []).find(f => f.name === name);
    return (field && FIELD_PLACEHOLDERS[field.type]) || 'value (text or JSON)';
  }

  function addTransactionFieldRow(name, value) {
    const idx = transactionFieldCounter++;
    const row = document.createElement('div');
    row.className = 'claim-row transaction-template-field-row';
    row.id = 'transaction-template-field-row-' + idx;
    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'form-input transaction-template-field-name';
    nameInput.id = 'transaction-template-field-name-' + idx;
    nameInput.placeholder = 'field name';
    nameInput.setAttribute('aria-label', 'Field name');
    nameInput.setAttribute('list', 'transaction-template-field-names');
    nameInput.value = name || '';
    const valueInput = document.createElement('input');
    valueInput.type = 'text';
    valueInput.className = 'form-input transaction-template-field-value';
    valueInput.id = 'transaction-template-field-value-' + idx;
    valueInput.setAttribute('aria-label', 'Field value');
    valueInput.value = value || '';
    valueInput.placeholder = fieldPlaceholder(nameInput.value.trim());
    nameInput.addEventListener('input', () => { valueInput.placeholder = fieldPlaceholder(nameInput.value.trim()); });
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'btn btn-sm';
    remove.id = 'transaction-template-field-remove-' + idx;
    remove.title = 'Remove field';
    remove.textContent = '×';
    remove.addEventListener('click', () => row.remove());
    row.append(nameInput, valueInput, remove);
    transactionTemplateFieldRows.appendChild(row);
  }

  function transactionFieldNames() {
    return Array.from(transactionTemplateFieldRows.querySelectorAll('.transaction-template-field-name'), input => input.value.trim());
  }

  // updateTransactionTypeFields shows the custom type input and offers the
  // fields of the type.
  function updateTransactionTypeFields() {
    const custom = transactionTemplateType.value === '';
    transactionTemplateCustomType.hidden = !custom;
    const type = selectedTransactionDataType();
    const info = transactionDataTypeInfo(type);
    const fields = (info && info.fields) || [];
    transactionTemplateFieldNames.textContent = '';
    fields.forEach(f => {
      const option = document.createElement('option');
      option.value = f.name;
      transactionTemplateFieldNames.appendChild(option);
    });
    transactionTemplateFieldRows.querySelectorAll('.transaction-template-field-row').forEach(row => {
      row.querySelector('.transaction-template-field-value').placeholder = fieldPlaceholder(row.querySelector('.transaction-template-field-name').value.trim());
    });
    const required = fields.filter(f => f.required).map(f => f.name);
    transactionTemplateFieldsHint.textContent = isTS12Type(type)
      ? 'Each field goes into the payload.' + (required.length ? ' Required: ' + required.join(', ') + '.' : '')
      : 'Each field goes into the transaction data at the top level.';
  }

  // addRequiredTransactionFields adds a row for each required field of the
  // type without a row.
  function addRequiredTransactionFields() {
    const info = transactionDataTypeInfo(selectedTransactionDataType());
    const present = transactionFieldNames();
    ((info && info.fields) || []).filter(f => f.required && !present.includes(f.name)).forEach(f => addTransactionFieldRow(f.name, ''));
  }

  // changeTransactionType drops empty rows without a matching field in the new
  // type and adds its required fields. A filled row stays.
  function changeTransactionType() {
    const info = transactionDataTypeInfo(selectedTransactionDataType());
    const names = ((info && info.fields) || []).map(f => f.name);
    transactionTemplateFieldRows.querySelectorAll('.transaction-template-field-row').forEach(row => {
      const name = row.querySelector('.transaction-template-field-name').value.trim();
      if (!row.querySelector('.transaction-template-field-value').value.trim() && !names.includes(name)) row.remove();
    });
    addRequiredTransactionFields();
    updateTransactionTypeFields();
  }

  function fillTransactionTypeSelect() {
    transactionTemplateType.textContent = '';
    (transactionDataTypes.types || []).forEach(t => {
      const option = document.createElement('option');
      option.value = t.type;
      option.textContent = t.type;
      transactionTemplateType.appendChild(option);
    });
    const custom = document.createElement('option');
    custom.value = '';
    custom.textContent = 'Custom type';
    transactionTemplateType.appendChild(custom);
  }

  function fillTransactionHashAlgs(selected) {
    transactionTemplateHashAlgs.textContent = '';
    (transactionDataTypes.hash_algs || []).forEach(alg => {
      const label = document.createElement('label');
      label.className = 'form-checkbox';
      label.id = 'transaction-template-hash-alg-label-' + alg;
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.id = 'transaction-template-hash-alg-' + alg;
      box.value = alg;
      box.checked = selected.includes(alg);
      label.append(box, ' ' + alg);
      transactionTemplateHashAlgs.appendChild(label);
    });
  }

  function isStringList(value) {
    return Array.isArray(value) && value.length > 0 && value.every(v => typeof v === 'string');
  }

  // fieldText is the text of a field value in the builder, or null. A string
  // that parses as JSON would read back as another value.
  function fieldText(value) {
    if (typeof value !== 'string') return JSON.stringify(value);
    try {
      JSON.parse(value);
      return null;
    } catch (e) {
      return value;
    }
  }

  // builderProblem says why the builder can't show data, or returns '' when
  // it can.
  function builderProblem(data) {
    if (typeof data !== 'object' || data === null || Array.isArray(data)) return 'it is not a JSON object';
    if (typeof data.type !== 'string' || !data.type) return 'it has no type';
    if ('credential_ids' in data && !isStringList(data.credential_ids)) return 'credential_ids is not a list of strings';
    const algs = data.transaction_data_hashes_alg;
    if (algs !== undefined && !(isStringList(algs) && algs.every(alg => transactionDataTypes.hash_algs.includes(alg)))) {
      return 'transaction_data_hashes_alg contains an algorithm missing from the builder';
    }
    let fields = data;
    if (isTS12Type(data.type)) {
      const extra = Object.keys(data).filter(key => !TRANSACTION_DATA_MEMBERS.includes(key) && key !== 'payload');
      if (extra.length) return 'it has members next to payload (' + extra.join(', ') + ')';
      if ('payload' in data && (typeof data.payload !== 'object' || data.payload === null || Array.isArray(data.payload))) return 'payload is not a JSON object';
      fields = data.payload || {};
    }
    for (const [key, value] of Object.entries(fields)) {
      if (fields === data && TRANSACTION_DATA_MEMBERS.includes(key)) continue;
      if (fieldText(value) === null) return 'the field ' + key + ' is a string that reads as JSON';
    }
    return '';
  }

  function fillTransactionBuilder(data) {
    const listed = transactionDataTypeInfo(data.type) !== null;
    transactionTemplateType.value = listed ? data.type : '';
    transactionTemplateCustomType.value = listed ? '' : data.type;
    fillTransactionHashAlgs(data.transaction_data_hashes_alg || []);
    transactionTemplateCredentialIDs.value = (data.credential_ids || []).join(', ');
    transactionTemplateFieldRows.textContent = '';
    transactionFieldCounter = 0;
    const fields = isTS12Type(data.type)
      ? (data.payload || {})
      : Object.fromEntries(Object.entries(data).filter(([key]) => !TRANSACTION_DATA_MEMBERS.includes(key)));
    Object.entries(fields).forEach(([key, value]) => addTransactionFieldRow(key, fieldText(value)));
    updateTransactionTypeFields();
    if (transactionFieldCounter === 0) addTransactionFieldRow('', '');
  }

  // transactionDataFromBuilder reads the builder. It throws an Error with a
  // message for the form.
  function transactionDataFromBuilder() {
    const type = selectedTransactionDataType();
    if (!type) throw new Error('Enter the custom type');
    const data = { type };
    const ids = transactionTemplateCredentialIDs.value.split(',').map(id => id.trim()).filter(Boolean);
    if (ids.length) data.credential_ids = ids;
    const algs = Array.from(transactionTemplateHashAlgs.querySelectorAll('input:checked'), box => box.value);
    if (algs.length) data.transaction_data_hashes_alg = algs;
    const ts12 = isTS12Type(type);
    const fields = {};
    transactionTemplateFieldRows.querySelectorAll('.transaction-template-field-row').forEach(row => {
      const name = row.querySelector('.transaction-template-field-name').value.trim();
      if (!name) return;
      if (name in fields) throw new Error('The field ' + name + ' appears twice');
      if (!ts12 && TRANSACTION_DATA_MEMBERS.includes(name)) throw new Error('Set ' + name + ' above the fields');
      const raw = row.querySelector('.transaction-template-field-value').value;
      let value = raw;
      try { value = JSON.parse(raw); } catch (e) { /* Leave non-JSON input as a string. */ }
      fields[name] = value;
    });
    if (ts12) data.payload = fields; else Object.assign(data, fields);
    return data;
  }

  function setTransactionTemplateMode(json) {
    transactionTemplateModeJSON.checked = json;
    document.getElementById('transaction-template-mode-builder').checked = !json;
    transactionTemplateJSONEditor.hidden = !json;
    transactionTemplateBuilder.hidden = json;
  }

  function updateTransactionTemplateMode() {
    const json = transactionTemplateModeJSON.checked;
    transactionTemplateError.textContent = '';
    try {
      if (json) {
        transactionTemplateJSON.value = JSON.stringify(transactionDataFromBuilder(), null, 2);
      } else {
        const data = JSON.parse(transactionTemplateJSON.value.trim() || '{}');
        const problem = builderProblem(data);
        if (problem) throw new Error('The builder cannot show this transaction data, because ' + problem + '. Edit it as JSON');
        fillTransactionBuilder(data);
      }
    } catch (e) {
      transactionTemplateError.textContent = e instanceof SyntaxError ? 'Transaction data is not valid JSON: ' + e.message : e.message;
      setTransactionTemplateMode(!json);
      return;
    }
    setTransactionTemplateMode(json);
  }
  document.getElementById('transaction-template-mode-builder').addEventListener('change', updateTransactionTemplateMode);
  transactionTemplateModeJSON.addEventListener('change', updateTransactionTemplateMode);
  transactionTemplateType.addEventListener('change', changeTransactionType);
  transactionTemplateCustomType.addEventListener('change', changeTransactionType);
  document.getElementById('transaction-template-add-field').addEventListener('click', () => addTransactionFieldRow('', ''));

  async function openTransactionTemplateEditor(tpl) {
    transactionTemplatesError.textContent = '';
    try {
      await loadTransactionDataTypes();
    } catch (e) {
      transactionTemplatesError.textContent = 'Failed to load transaction data types: ' + e.message;
      return;
    }
    transactionTemplateError.textContent = '';
    transactionTemplateName.value = tpl ? tpl.name : '';
    transactionTemplateDescription.value = tpl ? (tpl.description || '') : '';
    fillTransactionTypeSelect();
    const data = tpl ? tpl.transaction_data : { type: transactionDataTypes.types[0].type, transaction_data_hashes_alg: ['sha-256'] };
    transactionTemplateJSON.value = JSON.stringify(data, null, 2);
    const fits = !builderProblem(data);
    if (fits) fillTransactionBuilder(data);
    if (fits && !tpl) {
      transactionTemplateFieldRows.textContent = '';
      transactionFieldCounter = 0;
      changeTransactionType();
    }
    setTransactionTemplateMode(!fits);
    showTransactionTemplateWarnings(tpl && tpl.warnings);
    transactionTemplatesOverlay.classList.remove('active');
    transactionTemplateOverlay.classList.add('active');
    transactionTemplateName.focus();
  }

  function closeTransactionTemplateEditor() {
    transactionTemplateOverlay.classList.remove('active');
    openTransactionTemplates();
  }

  // transactionTemplateRequest is the name and document of PUT
  // api/transaction-templates/{name}. It throws an Error with a message for
  // the form.
  function transactionTemplateRequest() {
    let data;
    if (transactionTemplateModeJSON.checked) {
      try {
        data = JSON.parse(transactionTemplateJSON.value.trim() || '{}');
      } catch (e) {
        throw new Error('Transaction data is not valid JSON: ' + e.message);
      }
    } else {
      data = transactionDataFromBuilder();
    }
    const doc = {};
    const description = transactionTemplateDescription.value.trim();
    if (description) doc.description = description;
    doc.transaction_data = data;
    return { name: transactionTemplateName.value.trim(), doc };
  }

  eudiDialogs.setCommand(document.getElementById('transaction-template-dialog'), () => {
    const { name, doc } = transactionTemplateRequest();
    return {
      curl: eudiDialogs.curl('PUT', 'api/transaction-templates/' + encodeURIComponent(name), doc),
      cli: eudiDialogs.cli('eudi templates transactions import -', [['--name', name], ['--remote', eudiDialogs.remoteURL()]]) +
        eudiDialogs.heredoc(JSON.stringify(doc, null, 2)),
      yaml: eudiDialogs.yaml(Object.assign({ name }, doc)),
      yamlNote: 'Save it in the transaction-templates directory of --config or in the file or directory of --transaction-templates. The wallet reads it on every start.',
    };
  });

  document.getElementById('transaction-template-new').addEventListener('click', () => openTransactionTemplateEditor(null));
  document.getElementById('transaction-template-cancel').addEventListener('click', closeTransactionTemplateEditor);

  document.getElementById('transaction-template-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    transactionTemplateError.textContent = '';
    let request;
    try {
      request = transactionTemplateRequest();
    } catch (e) {
      transactionTemplateError.textContent = e.message;
      return;
    }
    try {
      const resp = await fetch('api/transaction-templates/' + encodeURIComponent(request.name), {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request.doc),
      });
      const result = await resp.json();
      if (!resp.ok) {
        transactionTemplateError.textContent = apiErrorText(result, resp);
        return;
      }
      // A template may break TS12 on purpose. It is saved, and the editor
      // stays open to show why a wallet would refuse it.
      if (result.warnings && result.warnings.length) {
        showTransactionTemplateWarnings(result.warnings);
        return;
      }
      closeTransactionTemplateEditor();
    } catch (e) {
      transactionTemplateError.textContent = 'Request failed: ' + e.message;
    }
  });

  async function loadLog() {
    const loadId = ++logLoadId;
    logLoading.hidden = logLoaded;
    logError.hidden = true;
    try {
      const resp = await fetch('api/log?view=activity');
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const log = await resp.json();
      if (loadId !== logLoadId) return;
      renderLog(log);
      logLoaded = true;
    } catch (e) {
      if (loadId === logLoadId) logError.hidden = false;
      console.error('Failed to load log:', e);
    } finally {
      if (loadId === logLoadId) logLoading.hidden = true;
    }
  }

  document.getElementById('log-retry').addEventListener('click', loadLog);

  // Stop propagation so the drawer header does not toggle when this button is activated.
  const clearLogBtn = document.getElementById('clear-log-btn');
  clearLogBtn.addEventListener('keydown', (event) => event.stopPropagation());
  clearLogBtn.addEventListener('click', async (event) => {
    event.stopPropagation();
    try {
      await fetch('api/log', { method: 'DELETE' });
      await loadLog();
    } catch (e) {
      console.error('Failed to clear log:', e);
    }
  });

  const activityDrawer = document.getElementById('activity-drawer');
  const activityToggle = document.getElementById('activity-toggle');
  function setActivityCollapsed(collapsed) {
    activityDrawer.classList.toggle('collapsed', collapsed);
    activityToggle.setAttribute('aria-expanded', String(!collapsed));
    try { localStorage.setItem('activity-collapsed', collapsed ? '1' : '0'); } catch (e) { /* Storage may be unavailable in private browsing. */ }
  }
  try { if (localStorage.getItem('activity-collapsed') === '1') setActivityCollapsed(true); } catch (e) { /* Storage may be unavailable in private browsing. */ }
  const toggleActivity = () => setActivityCollapsed(!activityDrawer.classList.contains('collapsed'));
  activityToggle.addEventListener('click', toggleActivity);
  activityToggle.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggleActivity(); }
  });

  function renderLog(log) {
    if (!log || log.length === 0) {
      logContainer.querySelectorAll('.log-entry').forEach(el => el.remove());
      logEmpty.hidden = false;
      return;
    }
    logEmpty.hidden = true;
    const entries = document.createDocumentFragment();

    splitFindingGroups(combineRequestLogs(log)).reverse().forEach((entry, index) => {
      const el = document.createElement('div');
      el.id = 'log-entry-' + index;
      const view = activityView(entry);
      const hasDetails = view.payload || view.findings.length > 0 || view.presentations.length > 0 || view.tokens.length > 0 || Object.keys(view.details).length > 0;
      el.className = 'log-entry' + (hasDetails ? ' has-details' : '');
      el.dataset.testid = 'log-entry';
      el.dataset.event = entry.details?.event || '';
      el.dataset.action = entry.action;
      if (entry.details?.credential_id) el.dataset.credentialId = entry.details.credential_id;
      const time = new Date(entry.time).toLocaleTimeString();
      // Profile violations accepted in debug mode are warnings, separate from success and
      // failure.
      const warning = entry.severity === 'warning';
      const statusClass = warning ? 'warning' : (entry.success ? 'success' : 'failure');
      const statusLabel = warning ? '⚠ WARN' : (entry.success ? 'OK' : 'FAIL');
      let html = '<div class="log-header" id="' + el.id + '-header" data-testid="log-entry-toggle">' +
        '<span class="log-chevron" id="' + el.id + '-chevron">' + (hasDetails ? '▸' : '') + '</span>' +
        '<span class="log-time" id="' + el.id + '-time">' + time + '</span>' +
        '<span class="log-action ' + entry.action + '" id="' + el.id + '-action">' + escHtml(entry.action) + '</span>' +
        '<span class="log-detail" id="' + el.id + '-detail" title="' + escHtml(logTitle(view)) + '">' + escHtml(logTitle(view)) + '</span>' +
        logSpecsHtml(view.findings, el.id + '-specs') +
        '<span class="log-status ' + statusClass + '" id="' + el.id + '-status">' + statusLabel + '</span>' +
        '</div>';
      if (hasDetails) {
        html += '<div class="log-details" id="' + el.id + '-details">';
        if (view.findings.length) html += '<div class="log-findings findings-grouped" id="' + el.id + '-findings">' + findingItemsHtml(view.findings, el.id + '-findings', el.id + '-finding', false) + '</div>';
        if (Object.keys(view.details).length) html += renderLogDetails(view.details, el.id);
        if (view.payload) html += renderLogPayload(view.payload, view.decoderInput, view.presentations, view.credentials, view.tokens, el.id);
        else if (view.presentations.length || view.tokens.length) html += '<div class="log-payload-controls" id="' + el.id + '-controls">' + renderLogPresentations(view.presentations, el.id) + renderLogTokens(view.tokens, el.id) + '</div>';
        html += '</div>';
      }
      el.innerHTML = html;
      if (hasDetails) {
        el.querySelector('.log-header').addEventListener('click', () => {
          if (!String(window.getSelection())) el.classList.toggle('expanded');
        });
      }
      const payloadToggle = el.querySelector('.log-payload-toggle');
      if (payloadToggle) {
        const labels = logPayloadViewLabels(view.payload);
        let showWire = true;
        payloadToggle.addEventListener('click', () => {
          showWire = !showWire;
          el.querySelector('.log-payload > pre').textContent = logPayloadText(showWire ? view.payload.wire : view.payload.body);
          el.querySelector('.log-payload-view').textContent = showWire ? labels.wire : labels.plain;
          payloadToggle.textContent = showWire ? labels.showPlain : labels.showWire;
        });
      }
      entries.appendChild(el);
    });
    keepScrollPosition(() => {
      logContainer.querySelectorAll('.log-entry').forEach(el => el.remove());
      logContainer.appendChild(entries);
    });
  }

  const logKeyOrder = ['event', 'direction', 'source', 'method', 'url', 'status_code',
    'client_id', 'response_type', 'response_mode', 'response_uri', 'redirect_uri',
    'submission_uri', 'state', 'nonce'];

  function combineRequestLogs(log) {
    const entries = [];
    for (const entry of log) {
      if (entry.details?.event === 'presentation_request' && entry.success && typeof entry.payload?.body === 'string') {
        const index = entries.findLastIndex(candidate =>
          candidate.details?.event === 'request_object_fetch_response' && candidate.success &&
          !candidate.requestReceived && candidate.payload?.body === entry.payload.body);
        if (index !== -1) {
          const fetched = entries[index];
          entries[index] = {
            ...fetched,
            detail: entry.detail,
            details: { ...activityView(entry).details, ...fetched.details },
            requestReceived: true,
          };
          continue;
        }
      }
      entries.push(entry);
    }
    return entries;
  }

  function activityView(entry) {
    const details = { ...entry.details };
    const findings = entry.finding_details || [];
    if (findings.length) delete details.findings;
    const sentTokens = details.vp_token;
    delete details.sent_credentials;
    delete details.presented_credentials;
    let payload = entry.payload;
    let detail = entry.detail;
    let decoderInput;
    const event = details.event;
    if (event === 'presentation_response' || event === 'presentation_error_response') {
      // Entries before 3.5.0 name the result browser_api_result.
      const result = details.dc_api_result || details.browser_api_result;
      if (!payload && result) {
        if (typeof result.data?.response === 'string') {
          const body = {};
          for (const key of ['vp_token', 'id_token']) {
            if (details[key] !== undefined) body[key] = details[key];
          }
          payload = { label: 'Response', body: Object.keys(body).length ? { protocol: result.protocol, data: body } : null, encrypted: true, wire: result };
        } else {
          payload = { label: 'Response', body: result };
        }
      }
      if (!payload) {
        const body = {};
        for (const key of ['vp_token', 'id_token', 'state', 'error', 'error_description']) {
          if (details[key] !== undefined) body[key] = details[key];
        }
        if (Object.keys(body).length) payload = { label: 'Response parameters', body };
      }
      for (const key of ['vp_token', 'id_token', 'state', 'dc_api_result', 'browser_api_result', 'error', 'error_description']) delete details[key];
    } else if (event === 'presentation_request' || event === 'interactive_authorization_presentation_request' || event === 'request_object_fetch_response') {
      if (details.request_object) {
        if (payload && typeof payload.body === 'string') decoderInput = payload.body;
        payload ||= { label: 'Request object (decoded)', body: details.request_object };
        for (const key of Object.keys(details.request_object)) delete details[key];
        delete details.request_object;
      }
    }
    for (const [key, label] of [['response_body', 'Response'], ['request', 'Request'], ['response', 'Response'], ['metadata', 'Response']]) {
      if (details[key] !== undefined) {
        if (payload && !entry.payload) continue;
        payload ||= { label, body: details[key] };
        if (key === 'request' && typeof details[key] === 'object' && details[key] !== null) {
          for (const field of Object.keys(details[key])) delete details[field];
          delete details.proof_jwt;
          delete details.proof_attestation;
        }
        delete details[key];
      }
    }
    if (event === 'credential_imported') {
      detail = 'Imported credential' + (details.credential_id ? ' ' + details.credential_id : '');
      const raw = details.raw_credential || details.credential?.raw;
      if (!payload && typeof raw === 'string') payload = { label: 'Credential', body: raw };
      if (typeof payload?.body === 'string') {
        payload = { ...payload, label: 'Credential' };
        decoderInput = payload.body;
      }
      delete details.raw_credential;
      delete details.credential;
    }
    if (event === 'request_object_fetch_response' && typeof payload?.body === 'string') decoderInput = payload.body;
    if (!payload && event === 'verifier_response') payload = { label: 'Response', body: '' };
    if (!payload && details.method && details.url) {
      payload = { label: 'Request', body: details.method + ' ' + details.url };
    }
    if (payload && event === 'token_request') {
      for (const key of ['grant_type', 'pre-authorized_code', 'tx_code']) delete details[key];
    }
    if (payload && event === 'nonce_response') delete details.c_nonce;
    if (payload && event === 'notification_request') {
      delete details.notification_id;
      delete details.notification_event;
    }
    if (payload && event === 'authorization_response') delete details.callback_values;
    delete details.vp_token;
    const presentations = Object.entries(payload?.body?.vp_token || sentTokens || {}).flatMap(([queryID, tokens]) =>
      Array.isArray(tokens) ? tokens.flatMap((token, tokenIndex) =>
        typeof token === 'string' && token ? [{ queryID, token, tokenIndex }] : []) : []);
    const hasCredentials = event === 'credential_response' || event === 'deferred_credential_response' || event === 'credential_imported';
    let responseBody = payload?.body;
    if (hasCredentials && typeof responseBody === 'string') {
      try { responseBody = JSON.parse(responseBody); } catch (e) { responseBody = null; }
    }
    const credentials = hasCredentials && Array.isArray(responseBody?.credentials)
      ? responseBody.credentials.flatMap((credential, index) =>
        typeof credential?.credential === 'string' && credential.credential
          ? [{ token: credential.credential, index, id: credential.credential_id }] : [])
      : [];
    const copies = credentials.length > 1 ? ' (' + credentials.length + ' copies)' : '';
    if (event === 'credential_imported' && credentials.length) {
      detail = 'Imported credential' + copies;
      payload = { ...payload, label: 'Credential' + copies };
      decoderInput = undefined;
      details.primary_credential_id = details.credential_id;
      delete details.credential_id;
    } else if (copies) {
      detail += copies;
    }
    if (!decoderInput && !credentials.length && !presentations.length && !payload?.encrypted && isCompactJWT(payload?.body)) {
      decoderInput = payload.body.trim();
    }
    if (payload?.truncated) decoderInput = undefined;
    if (entry.details && entry.details.findings) delete details.event;
    const linked = new Set([decoderInput, ...presentations.map(p => p.token), ...credentials.map(c => c.token)]);
    const tokens = [...embeddedTokens(payload?.body), ...embeddedTokens(details)].filter(({ token }) => {
      if (linked.has(token)) return false;
      linked.add(token);
      return true;
    });
    return { payload, detail, details, findings, findingSubject: entry.finding_subject, presentations, credentials, decoderInput, tokens };
  }

  // embeddedTokens finds the JWTs and SD-JWTs inside a logged value, such as
  // request objects, proofs or registration certificates, with their path.
  function embeddedTokens(value, path = '') {
    if (typeof value === 'string') {
      if (isCompactJWT(value)) return [{ path, token: value.trim() }];
      // Response bodies are logged as text.
      if (!/^\s*[[{]/.test(value)) return [];
      try { return embeddedTokens(JSON.parse(value), path); } catch (e) { return []; }
    }
    if (Array.isArray(value)) return value.flatMap((item, i) => embeddedTokens(item, path + '[' + i + ']'));
    const signed = jwsJSONTokens(value, path);
    if (signed) return signed;
    if (typeof value === 'object' && value !== null) {
      return Object.entries(value).flatMap(([key, item]) => embeddedTokens(item, path ? path + '.' + key : key));
    }
    return [];
  }

  // jwsJSONTokens turns a JWS in JSON serialization (RFC 7515 §7.2), such as
  // a multisigned request object, into one compact JWS per signature.
  function jwsJSONTokens(value, path) {
    if (typeof value !== 'object' || value === null || typeof value.payload !== 'string') return null;
    const compact = (sig) => typeof sig?.protected === 'string' && typeof sig.signature === 'string'
      ? sig.protected + '.' + value.payload + '.' + sig.signature : '';
    if (Array.isArray(value.signatures)) {
      const tokens = value.signatures.flatMap((sig, i) => {
        const token = compact(sig);
        return isCompactJWT(token) ? [{ path: (path ? path + '.' : '') + 'signatures[' + i + ']', token }] : [];
      });
      return tokens.length ? tokens : null;
    }
    const token = compact(value);
    return isCompactJWT(token) ? [{ path, token }] : null;
  }

  function isCompactJWT(value) {
    return typeof value === 'string' && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(~[A-Za-z0-9_.~-]*)?$/.test(value.trim());
  }

  function logPayloadText(value) {
    if (typeof value === 'string') {
      try {
        return JSON.stringify(JSON.parse(value), null, 2);
      } catch (e) {
        return value;
      }
    }
    return JSON.stringify(value, null, 2);
  }

  function logPayloadViewLabels(payload) {
    return payload.encrypted
      ? { wire: 'Encrypted view', plain: 'Decrypted view', showWire: 'View encrypted', showPlain: 'View decrypted' }
      : { wire: 'Encoded view', plain: 'Decoded view', showWire: 'View encoded', showPlain: 'View decoded' };
  }

  function renderLogPayload(payload, decoderInput, presentations, credentials, tokens, idPrefix) {
    const hasWire = payload.wire !== undefined && payload.wire !== null;
    const canToggle = hasWire && payload.body != null;
    const labels = logPayloadViewLabels(payload);
    let html = '<section class="log-payload" id="' + idPrefix + '-payload"><div class="log-payload-heading"><div class="log-payload-label" id="' + idPrefix + '-payload-label">' + escHtml(payload.label) + '</div>';
    if (payload.encrypted || canToggle) {
      const view = hasWire ? labels.wire : (payload.body != null ? labels.plain : 'Encrypted on wire');
      const title = payload.encrypted ? ' title="Encrypted on the wire"' : '';
      html += '<span class="log-payload-view" id="' + idPrefix + '-payload-view"' + title + '>' + view + '</span>';
    }
    html += '</div>';
    let controls = '';
    if (canToggle) controls += '<button type="button" class="btn log-payload-toggle" id="' + idPrefix + '-payload-toggle" data-testid="log-payload-toggle" title="Switch the log display between the wire value and the readable value">' + labels.showPlain + '</button>';
    if (decoderInput) controls += renderLogDecoderLink(decoderInput, idPrefix + '-decoder-link');
    if (presentations.length) controls += renderLogPresentations(presentations, idPrefix);
    if (credentials.length) {
      controls += renderLogDecoderGroup(credentials.map(credential => ({
        token: credential.token,
        attributes: { 'credential-index': credential.index, ...(credential.id ? { 'credential-id': credential.id } : {}) },
      })), idPrefix + '-credential', 'Open in decoder', 'Copy');
    }
    controls += renderLogTokens(tokens, idPrefix);
    if (controls) html += '<div class="log-payload-controls" id="' + idPrefix + '-controls">' + controls + '</div>';
    const missing = payload.encrypted ? 'Plaintext unavailable' : 'No response body available';
    const value = hasWire ? payload.wire : payload.body;
    const body = value == null ? missing : (value === '' ? '(empty body)' : logPayloadText(value));
    html += '<pre id="' + idPrefix + '-payload-body">' + escHtml(body) + '</pre>';
    return html + '</section>';
  }

  function renderLogDecoderLink(value, id, label = 'Open in decoder', attributes = {}) {
    const data = Object.entries(attributes).map(([key, val]) => ' data-' + key + '="' + escHtml(String(val)) + '"').join('');
    return '<a class="btn log-decoder-link" id="' + id + '" data-testid="log-decoder-link"' + data + ' href="decoder/#credential=' + encodeURIComponent(value) +
      '" target="_blank" rel="noopener">' + escHtml(label) + '</a>';
  }

  // renderLogDecoderGroup shows one decoder button for tokens of one kind, such
  // as the copies of a batch. With several, a picker next to it chooses the token.
  function renderLogDecoderGroup(items, id, label, noun) {
    const link = renderLogDecoderLink(items[0].token, id, label, items[0].attributes);
    if (items.length === 1) return link;
    const options = items.map((item, n) =>
      '<option value="' + n + '" data-token="' + escHtml(item.token) + '" data-attributes="' + escHtml(JSON.stringify(item.attributes)) + '">' +
      (n + 1) + '/' + items.length + '</option>').join('');
    return '<span class="log-decoder-group" id="' + id + '-group">' + link +
      '<select class="log-decoder-pick" id="' + id + '-pick" data-testid="log-decoder-pick" aria-label="' + escHtml(noun + ' to open') + '">' + options + '</select></span>';
  }

  // A picker points its decoder button at the chosen token.
  logContainer.addEventListener('change', (event) => {
    const picker = event.target.closest('.log-decoder-pick');
    if (!picker) return;
    const option = picker.selectedOptions[0];
    const link = picker.parentElement.querySelector('.log-decoder-link');
    link.href = 'decoder/#credential=' + encodeURIComponent(option.dataset.token);
    for (const attribute of [...link.attributes]) {
      if (attribute.name.startsWith('data-') && attribute.name !== 'data-testid') link.removeAttribute(attribute.name);
    }
    for (const [key, value] of Object.entries(JSON.parse(option.dataset.attributes))) link.setAttribute('data-' + key, String(value));
  });

  function renderLogPresentations(presentations, idPrefix) {
    const queries = Map.groupBy(presentations, presentation => presentation.queryID);
    return [...queries].map(([queryID, tokens], n) => renderLogDecoderGroup(tokens.map(presentation => ({
      token: presentation.token,
      attributes: { 'query-id': queryID, 'token-index': presentation.tokenIndex },
    })), idPrefix + '-presentation-' + n, "Open '" + queryID + "' in decoder", 'Presentation')).join('');
  }

  // Tokens of one array, such as the key proofs of a batch, share a button.
  function renderLogTokens(tokens, idPrefix) {
    const arrays = Map.groupBy(tokens, token => token.path.replace(/\[\d+\]$/, ''));
    return [...arrays].map(([path, members], n) => renderLogDecoderGroup(members.map(token => ({
      token: token.token, attributes: { path: token.path },
    })), idPrefix + '-token-' + n, path ? "Open '" + path + "' in decoder" : 'Open in decoder', 'Token')).join('');
  }

  // splitFindingGroups puts the registration findings of an entry in a row of
  // their own. A user who doesn't work with the registrar can leave that row
  // collapsed.
  function splitFindingGroups(entries) {
    const rows = [];
    for (const entry of entries) {
      const findings = entry.finding_details || [];
      const registration = findings.filter(finding => findingGroup(finding) === 'registration');
      const protocol = findings.filter(finding => findingGroup(finding) === 'protocol');
      // The log shows the newest entry first. The protocol row comes last
      // here, so it shows above the registration row.
      if (registration.length) rows.push({ ...entry, finding_details: registration, payload: protocol.length ? undefined : entry.payload });
      if (protocol.length) rows.push(registration.length ? { ...entry, finding_details: protocol } : entry);
      if (!findings.length) rows.push(entry);
    }
    return rows;
  }

  // logTitle is the one-line text of an entry, such as "3 protocol findings
  // about the request" for a row of findings.
  function logTitle(view) {
    const count = view.findings.length;
    if (!count) return view.detail;
    let title = count + ' ' + findingGroup(view.findings[0]) + (count === 1 ? ' finding' : ' findings');
    if (view.findingSubject) title += ' about the ' + view.findingSubject.toLowerCase();
    return title;
  }

  // logSpecsHtml names the specification of each finding once. The exact
  // rules show in the expanded entry.
  function logSpecsHtml(findings, id) {
    const specs = [...new Set(findings.map(finding => finding.spec).filter(Boolean))];
    if (!specs.length) return '';
    return '<span class="log-specs" id="' + id + '">' + specs.map((spec, n) =>
      '<span class="finding-spec" id="' + id + '-' + n + '">' + escHtml(spec) + '</span>').join('') + '</span>';
  }

  function renderLogDetails(details, idPrefix) {
    const isObj = v => typeof v === 'object' && v !== null;
    const keys = Object.keys(details).sort((a, b) => {
      if (isObj(details[a]) !== isObj(details[b])) return isObj(details[a]) ? 1 : -1;
      const ia = logKeyOrder.indexOf(a), ib = logKeyOrder.indexOf(b);
      if (ia !== -1 || ib !== -1) return (ia === -1 ? logKeyOrder.length : ia) - (ib === -1 ? logKeyOrder.length : ib);
      return a.localeCompare(b);
    });
    let html = '<div class="log-fields" id="' + idPrefix + '-fields">';
    keys.forEach((key, n) => {
      const val = details[key];
      const field = idPrefix + '-field-' + n;
      html += '<span class="log-key" id="' + field + '-key">' + escHtml(key) + '</span>';
      if (isObj(val)) {
        html += '<span class="log-value" id="' + field + '-value"><pre id="' + field + '-json">' + escHtml(JSON.stringify(val, null, 2)) + '</pre></span>';
      } else {
        html += '<span class="log-value" id="' + field + '-value">' + escHtml(String(val)) + '</span>';
      }
    });
    html += '</div>';
    return html;
  }

  // The request ID lets a browser without cookies access its pending consent.
  function requestsURL() {
    return 'api/requests' +
      (openedForRequest ? '?request=' + encodeURIComponent(openedForRequest) : '');
  }

  // Hide the banner while a dialog covers it and refresh it when the dialog closes.
  function updatePendingBanner(requests) {
    const banner = document.getElementById('pending-banner');
    const pending = requests || [];
    if (pending.length === 0 || consentOverlay.classList.contains('active')) {
      banner.hidden = true;
      return;
    }
    // Unowned requests are available to all browsers. Label them separately from this
    // browser's requests.
    const claimed = pending.some((req) => req.mine);
    document.getElementById('pending-text').textContent = pending.length === 1
      ? (claimed ? 'A request is waiting for consent.' : 'A request from outside this browser is waiting for consent.')
      : pending.length + (claimed ? ' requests are waiting for consent.' : ' requests from outside this browser are waiting for consent.');
    banner.hidden = false;
  }

  async function refreshPendingBanner() {
    try {
      const resp = await fetch(requestsURL());
      const all = await resp.json();
      // Close consent answered elsewhere, but preserve this tab's dialog while its
      // submission is pending.
      if (consentRequestOpen && !consentSubmitting && consentRequestID != null &&
          !(all || []).some((req) => req.id === consentRequestID)) {
        closeConsentOverlay();
        return;
      }
      updatePendingBanner(reviewableRequests(all));
    } catch (e) {
      // Keep the current banner if refresh fails.
    }
  }

  // The server has already filtered requests by owner. Exclude the request currently shown
  // in a dialog.
  function reviewableRequests(requests) {
    return (requests || []).filter((req) => !(consentRequestOpen && req.id === consentRequestID));
  }

  document.getElementById('pending-review').addEventListener('click', async () => {
    try {
      const resp = await fetch(requestsURL());
      const requests = reviewableRequests(await resp.json());
      if (requests && requests.length > 0) {
        showConsentDialog(requests[0]);
        return;
      }
      updatePendingBanner(requests);
    } catch (e) {
      console.error('Failed to load pending requests:', e);
    }
  });

  async function loadPendingRequests() {
    try {
      const resp = await fetch(requestsURL());
      const requests = await resp.json();
      if (requests && requests.length > 0) {
        const own = requests.find((r) => r.id === openedForRequest) || requests.find((r) => r.mine);
        // Reconnecting must not reopen a dialog and reset a selection the user is editing.
        if (own && !consentRequestOpen) {
          showConsentDialog(own);
          return;
        }
        updatePendingBanner(reviewableRequests(requests));
        return;
      }
    } catch (e) {
      console.error('Failed to load pending requests:', e);
    }

    try {
      const resp = await fetch('api/error');
      presentError(await resp.json());
    } catch (e) {
      console.error('Failed to load last error:', e);
    }
  }

  function connectSSE() {
    const streamParams = new URLSearchParams({ tab: tabID });
    if (actingOwner) streamParams.set('owner', actingOwner);
    if (openedForRequest) streamParams.set('request', openedForRequest);
    const es = new EventSource('api/requests/stream?' + streamParams);
    es.addEventListener('consent', (event) => {
      try {
        const req = JSON.parse(event.data);
        if (req.updated) {
          if (consentRequestOpen && consentRequestID === req.id) updateConsentDialog(req);
          refreshPendingBanner();
          return;
        }
        if (req.mine) {
          showConsentDialog(req);
          return;
        }
        refreshPendingBanner();
      } catch (e) {
        console.error('SSE parse error:', e);
      }
    });
    let stateRefresh = null;
    es.addEventListener('state', () => {
      // Issuance saves several times. Combine nearby events into one refresh.
      clearTimeout(stateRefresh);
      stateRefresh = setTimeout(() => {
        loadCredentials();
        loadDeferred();
        loadLog();
        refreshPendingBanner();
      }, 300);
    });
    // Issuer sign-in returns through /callback, which resumes the waiting issuance.
    es.addEventListener('authorize', (event) => {
      try {
        const { url } = JSON.parse(event.data);
        if (isWebURL(url)) leavePage(url);
      } catch (e) {
        console.error('SSE authorize parse error:', e);
      }
    });
    es.addEventListener('wallet-error', (event) => {
      try {
        presentError(JSON.parse(event.data));
      } catch (e) {
        console.error('SSE wallet-error parse error:', e);
      }
    });
    es.addEventListener('open', () => {
      // SSE events are not replayed. A request created between the page load
      // and the opened stream comes from this fetch.
      document.body.dataset.requestStream = 'open';
      loadAppConfigPromise.then(loadPendingRequests);
    });
    es.onerror = () => {
      document.body.dataset.requestStream = 'closed';
      es.close();
      setTimeout(connectSSE, 3000);
    };
  }

  // Clear stored errors before a new flow so they cannot appear over its consent dialog.
  function expectError() {
    dropStoredError();
  }

  // Reading an error does not consume it. Clear dismissed errors to prevent them from
  // reappearing.
  function dropStoredError() {
    fetch('api/error', { method: 'DELETE' }).catch(() => {});
  }

  // An error from an earlier request must not replace an active consent dialog.
  let consentRequestOpen = false;
  // The Authorization Error Response codes of OpenID4VP 1.0 §8.5.
  const PRESENTATION_ERROR_CODES = [
    'access_denied', 'invalid_request', 'invalid_client', 'invalid_scope',
    'vp_formats_not_supported', 'invalid_request_uri_method', 'invalid_transaction_data', 'wallet_unavailable',
  ];
  // The Notification Request events of OpenID4VCI 1.0 §11.1.
  const NOTIFICATION_EVENTS = ['credential_accepted', 'credential_failure', 'credential_deleted'];

  // Ignore late fetch results for dialogs that have been replaced.
  let consentRequestID = null;
  // The submitting handler closes its own dialog after receiving the result. Background
  // reconciliation must leave it open.
  let consentSubmitting = false;
  // Firefox rejects pending fetches with a NetworkError as soon as the page
  // starts to navigate. The page then shows no error, since the navigation
  // ended the fetch and nothing failed.
  let leavingPage = false;
  // The back button can restore the page from the back/forward cache with
  // leavingPage still set.
  window.addEventListener('pageshow', () => { leavingPage = false; });

  // Closing a dialog makes any request it replaced available in the banner again.
  function closeConsentOverlay() {
    eudiDialogs.setCommand(consentDialog, null);
    consentRequestOpen = false;
    consentRequestID = null;
    consentOverlay.classList.remove('active');
    refreshPendingBanner();
  }

  function presentError(err) {
    if (!err || !err.message) return;
    if (consentRequestOpen) {
      dropStoredError();
      return;
    }
    showErrorDialog(err.message, err.detail, err.findings, err.finding_details);
  }

  // Go errors wrap their causes as "context: context: cause". The last part says
  // what went wrong. A very short last part reads better with the one before it,
  // as in "lookup example.invalid: no such host".
  function errorCause(detail) {
    const parts = String(detail).split(': ');
    if (parts.length < 2) return '';
    let cause = parts[parts.length - 1];
    if (cause.length < 20) cause = parts[parts.length - 2] + ': ' + cause;
    return cause.charAt(0).toUpperCase() + cause.slice(1);
  }

  // A wrapped error shows its cause. The full chain stays one click away.
  function errorDetailHtml(detail, id) {
    const cause = errorCause(detail);
    if (!cause) return '<pre class="error-detail" id="' + id + '">' + escHtml(detail) + '</pre>';
    return '<div class="dialog-message error-cause" id="' + id + '-cause">' + escHtml(cause) + '</div>' +
      '<details class="error-more" id="' + id + '-more"><summary id="' + id + '-more-toggle">Technical details</summary>' +
      '<pre class="error-detail" id="' + id + '">' + escHtml(detail) + '</pre></details>';
  }

  // showFlowError shows the error the wallet stored for this browser, so a
  // failed flow looks the same however the page learns of it. Without one it
  // shows the API answer.
  async function showFlowError(message, result, resp) {
    try {
      const stored = await (await fetch('api/error')).json();
      if (stored && stored.message) {
        presentError(stored);
        return;
      }
    } catch (e) { /* The API answer below still explains the failure. */ }
    showAPIError(message, result, resp);
  }

  // showAPIError shows a failed API call. A refusal lists its findings.
  function showAPIError(message, result, resp) {
    showErrorDialog(message, apiErrorText(result, resp), result && result.findings, result && result.finding_details);
  }

  const findingGroups = [['protocol', 'Protocol'], ['registration', 'Registration and certificates']];

  function findingGroup(finding) {
    return finding.group === 'registration' ? 'registration' : 'protocol';
  }

  // findingRefHtml cites the rule of a finding, or its full citation when that
  // says more. With a URL the rule links to the published text, and the rest of
  // the citation stays plain.
  function findingRefHtml(finding, id) {
    const citation = finding.citation || finding.rule;
    if (!citation) return '';
    if (!finding.url) return '<span class="finding-ref" id="' + id + '">' + escHtml(citation) + '</span>';
    const rest = citation.slice(finding.rule.length);
    const linked = citation.startsWith(finding.rule) && (rest === '' || rest.startsWith(' ') || rest.startsWith(',')) ? finding.rule : citation;
    return '<span class="finding-ref" id="' + id + '"><a href="' + escHtml(finding.url) + '" target="_blank" rel="noopener noreferrer" id="' + id + '-link">' +
      escHtml(linked) + '</a>' + escHtml(citation.slice(linked.length)) + '</span>';
  }

  // findingItemsHtml lists findings by group. Items are numbered
  // itemPrefix-0, itemPrefix-1 and so on in the order shown.
  function findingItemsHtml(details, idPrefix, itemPrefix, titled = true) {
    let html = '';
    let n = 0;
    for (const [group, title] of findingGroups) {
      const members = details.filter(finding => findingGroup(finding) === group);
      if (!members.length) continue;
      const groupID = idPrefix + '-' + group;
      html += '<div class="findings-group" id="' + groupID + '">' +
        (titled ? '<div class="findings-group-title" id="' + groupID + '-title">' + title + '</div>' : '') + '<ul id="' + groupID + '-list">';
      for (const finding of members) {
        const item = itemPrefix + '-' + n++;
        html += '<li class="finding" id="' + item + '"><span class="finding-text" id="' + item + '-text">' + escHtml(finding.text) + '</span>';
        html += findingRefHtml(finding, item + '-ref');
        html += '</li>';
      }
      html += '</ul></div>';
    }
    return html;
  }

  // A refusal lists its findings one by one. The full error text stays one
  // click away.
  function showErrorDialog(message, detail, findings, findingDetails) {
    if (leavingPage) return;
    eudiDialogs.setCommand(consentDialog, null);
    consentRequestOpen = false;
    const active = document.activeElement;
    const opener = active && active !== document.body && !consentDialog.contains(active) ? active : lastPageFocus;
    consentOverlay.classList.add('active');

    // The title takes the focus. A key typed for another field then can't
    // dismiss an unread error.
    var html = '<div class="dialog-title" id="error-title" tabindex="-1" style="color:var(--red)">Error</div>' +
      '<div class="dialog-message" id="error-message">' + escHtml(message) + '</div>';

    if (findingDetails && findingDetails.length) {
      html += '<div class="error-findings findings-grouped" id="error-findings">' + findingItemsHtml(findingDetails, 'error-findings', 'error-finding') + '</div>';
    } else if (findings && findings.length) {
      html += '<ul class="error-findings" id="error-findings">' +
        findings.map((f, i) => '<li id="error-finding-' + i + '">' + escHtml(f) + '</li>').join('') + '</ul>';
    }
    if (findings && findings.length) {
      if (detail) {
        html += '<details class="error-more" id="error-detail-more"><summary id="error-detail-more-toggle">Technical details</summary>' +
          '<pre class="error-detail" id="error-detail">' + escHtml(detail) + '</pre></details>';
      }
    } else if (detail) {
      html += errorDetailHtml(detail, 'error-detail');
    }

    html += '<div class="consent-buttons">' +
      '<button class="btn btn-primary" id="error-dismiss" data-dialog-close>Dismiss</button>' +
    '</div>';

    consentDialog.innerHTML = html;
    const dismiss = document.getElementById('error-dismiss');
    dismiss.addEventListener('click', () => {
      closeConsentOverlay();
      fetch('api/error', { method: 'DELETE' }).catch(() => {});
      loadLog();
      if (opener && opener.isConnected && opener.offsetParent !== null) opener.focus();
    });
    document.getElementById('error-title').focus();
  }

  // Links and redirects built from data accept only web URLs. javascript: and data:
  // URLs could execute content in the wallet origin.
  function isWebURL(url) {
    if (!url) return false;
    try {
      const scheme = new URL(url, window.location.href).protocol;
      return scheme === 'http:' || scheme === 'https:';
    } catch (e) {
      return false;
    }
  }

  // OpenID4VP 1.0 §8.2: the wallet follows a redirect_uri from the verifier, both after
  // an Authorization Response and after an Authorization Error Response.
  function followVerifierRedirect(result) {
    if (!result.redirect_uri) return false;
    if (!isWebURL(result.redirect_uri)) {
      console.error('refusing to navigate to', result.redirect_uri);
      return false;
    }
    // The page navigates away, so only the console keeps the error.
    if (result.error) console.warn('wallet error before the redirect:', result.error);
    leavePage(result.redirect_uri);
    return true;
  }

  function leavePage(url) {
    leavingPage = true;
    window.location.href = url;
  }

  function showSubmissionResult(result) {
    if (!result.error && followVerifierRedirect(result)) return;
    eudiDialogs.setCommand(consentDialog, null);

    consentOverlay.classList.add('active');

    var isSuccess = result.status_code && result.status_code < 400 && !result.error;
    var titleColor = isSuccess ? 'var(--green)' : 'var(--red)';
    var titleText = isSuccess ? 'Success' : 'Verifier Error';

    var html = '<div class="dialog-title" id="result-title" style="color:' + titleColor + '">' + titleText + ' (HTTP ' + (result.status_code || '?') + ')</div>';

    if (result.error) {
      var errorBody = result.error;
      try {
        var parsed = JSON.parse(errorBody);
        errorBody = JSON.stringify(parsed, null, 2);
      } catch (e) { /* Keep values that cannot be decoded unchanged. */ }
      html += '<pre class="error-detail" id="result-detail">' + escHtml(errorBody) + '</pre>';
    }

    html += '<div class="consent-buttons">' +
      '<button class="btn btn-primary" id="result-dismiss" data-dialog-close>Dismiss</button>' +
    '</div>';

    consentDialog.innerHTML = html;
    document.getElementById('result-dismiss').addEventListener('click', () => {
      closeConsentOverlay();
      loadLog();
    });
  }


  // On a narrow screen a consent credential folds to a summary. The user opens
  // it for the card and the full claim list.
  function consentFoldSummary(id, format, name, countText, names, warnings, open, namesAreKeys, display) {
    const preview = claimNamesPreview(names);
    const logo = display && display.logo_uri
      ? '<img class="credential-logo" id="' + id + '-fold-logo" src="' + escHtml(display.logo_uri) + '" alt="">'
      : '';
    return '<button type="button" class="consent-fold-summary" id="' + id + '-fold" aria-expanded="' + open + '" aria-controls="' + id + '-fold-body">' +
        '<span class="card-face consent-fold-face" id="' + id + '-fold-face" aria-hidden="true">' + logo + '<span class="face-name">' + escHtml(name) + '</span></span>' +
        '<span class="consent-fold-title">' + (format ? '<span class="format-badge format-badge-row" id="' + id + '-fold-format">' + escHtml(format) + '</span>' : '') +
          '<span class="consent-fold-name" id="' + id + '-fold-name">' + escHtml(name) + '</span></span>' +
        '<span class="consent-fold-count" id="' + id + '-fold-count">' + escHtml(countText) + '</span>' +
        (preview ? '<span class="consent-fold-names' + (namesAreKeys ? ' mono' : '') + '" id="' + id + '-fold-names">' + escHtml(preview) + '</span>' : '') +
        (warnings.length ? '<span class="consent-fold-warn" id="' + id + '-fold-warn"><span class="ico-warn" aria-hidden="true"></span>' + escHtml(warnings.join(' · ')) + '</span>' : '') +
        '<span class="consent-fold-chevron" aria-hidden="true"></span>' +
      '</button>';
  }

  function claimNamesPreview(names) {
    return names.slice(0, 3).join(', ') + (names.length > 3 ? ' +' + (names.length - 3) : '');
  }

  // An mdoc claim key carries its namespace before the colon.
  function shortClaimName(key) {
    return key.slice(key.lastIndexOf(':') + 1);
  }

  // Offer previews have no credential yet, so signature, status and holder binding checks
  // do not apply.
  function offerCardHtml(cred) {
    const fmt = cred.format ? formatLabelFor(cred) : '';
    const typeLabel = cred.vct || cred.doctype || cred.id;
    const display = cred.display || {};
    const prefix = 'offer-credential-' + domID(cred.id);
    const logoImg = display.logo_uri
      ? '<img class="credential-logo" id="' + prefix + '-logo" src="' + escHtml(display.logo_uri) + '" alt="' + escHtml(display.logo_alt_text || '') + '">'
      : '';
    const faceBadge = fmt ? '<span class="format-badge format-badge-face" id="' + prefix + '-face-format">' + fmt + '</span>' : '';
    const rowBadge = fmt ? '<span class="format-badge format-badge-row" id="' + prefix + '-format">' + fmt + '</span>' : '';
    const faceName = cred.name || typeLabel;
    const nameHtml = '<span class="credential-name" id="' + prefix + '-name">' + escHtml(faceName) + '</span>';
    const typeMeta = cred.name
      ? '<div class="cred-meta"><span class="cred-meta-item"><span class="cred-meta-k" id="' + prefix + '-meta-type-key">type</span> <span class="mono" id="' + prefix + '-meta-type">' + escHtml(typeLabel) + '</span></span></div>'
      : '';
    const card = '<div class="credential-card">' +
        '<div class="card-face" id="' + prefix + '-face">' + faceBadge + logoImg + '<div class="face-name" id="' + prefix + '-face-name">' + escHtml(faceName) + '</div></div>' +
        '<div class="credential-info" id="' + prefix + '-info">' +
          '<div class="credential-type cred-hdr">' + rowBadge + nameHtml + '</div>' +
          typeMeta +
          (cred.description
            ? '<div class="offer-description" id="offer-description-' + domID(cred.id) + '">' + linkifyText(cred.description, 'offer-description-' + domID(cred.id)) + '</div>' +
              '<button type="button" class="link-btn offer-description-toggle" id="offer-description-' + domID(cred.id) + '-toggle" aria-expanded="false">More</button>'
            : '') +
        '</div>' +
      '</div>';
    let claims = '';
    if (cred.claims && cred.claims.length > 0) {
      claims = '<div class="cl-hd" id="' + prefix + '-claims-title">↗ You will receive<span class="cl-count" id="' + prefix + '-claims-count">' + cred.claims.length +
          ' claim' + (cred.claims.length === 1 ? '' : 's') + '</span></div>' +
        '<div class="consent-claims offer-claims" id="' + prefix + '-claims">' + cred.claims.map((claim, i) => {
          const row = prefix + '-claim-' + i;
          const label = (cred.claim_display_names || {})[claim];
          const path = '<span class="consent-claim-name mono" id="' + row + '">' + escHtml(claim).replace(/\./g, '.<wbr>') + '</span>';
          return label
            ? '<div class="consent-claim offer-claim-labeled"><span class="offer-claim-label" id="' + row + '-label">' + escHtml(label) + '</span>' + path + '</div>'
            : '<div class="consent-claim">' + path + '</div>';
        }).join('') + '</div>';
    }
    const claimNames = (cred.claims || []).map(claim => (cred.claim_display_names || {})[claim] || shortClaimName(claim));
    const countText = 'You will receive ' + claimNames.length + ' claim' + (claimNames.length === 1 ? '' : 's');
    return '<div class="consent-credential consent-fold" id="' + prefix + '" data-config-id="' + domID(cred.id) + '">' +
      consentFoldSummary(prefix, fmt, faceName, countText, claimNames, [], false, false, display) +
      '<div class="consent-fold-body" id="' + prefix + '-fold-body">' + card + claims + '</div></div>';
  }

  // The More button only shows for a description longer than two lines. A
  // folded description has no height, so it is measured once it shows.
  function hideMoreForShortDescriptions(root) {
    root.querySelectorAll('.offer-description').forEach(desc => {
      if (desc.offsetParent === null || desc.classList.contains('offer-description-open')) return;
      desc.nextElementSibling.hidden = desc.scrollHeight <= desc.clientHeight + 1;
    });
  }

  // A long issuer description stays at two lines until the user opens it.
  document.addEventListener('click', (event) => {
    const toggle = event.target.closest('.offer-description-toggle');
    if (!toggle) return;
    const open = toggle.getAttribute('aria-expanded') !== 'true';
    toggle.previousElementSibling.classList.toggle('offer-description-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.textContent = open ? 'Less' : 'More';
  });

  function renderOfferDetails(req) {
    const details = req.offer_details || {};
    let html = '';

    const facts = [];
    if (details.grant) facts.push(['Flow', details.grant]);
    if (facts.length > 0) {
      html += '<div class="offer-facts" id="offer-facts">' + facts.map(([k, v], i) =>
        '<div id="offer-fact-' + i + '"><span class="offer-fact-name" id="offer-fact-' + i + '-name">' + escHtml(k) + '</span>' +
        '<span class="offer-fact-value" id="offer-fact-' + i + '-value">' + escHtml(v) + '</span></div>'
      ).join('') + '</div>';
    }

    // The issuer sends the transaction code separately. Collect it before approving the
    // offer.
    if (details.tx_code) {
      const numeric = details.tx_code_input_mode !== 'text';
      html += '<div class="offer-tx-code" id="offer-tx-code">' +
        '<label for="offer-tx-code-input" id="offer-tx-code-label">Transaction code</label>' +
        '<input type="text" id="offer-tx-code-input" autocomplete="one-time-code"' +
        (numeric ? ' inputmode="numeric" pattern="[0-9]*"' : '') +
        (details.tx_code_length ? ' maxlength="' + escHtml(details.tx_code_length) + '"' : '') +
        ' placeholder="' + escHtml(details.tx_code_hint || 'code from the issuer') + '">' +
        (details.tx_code_description
          ? '<p class="dialog-hint" id="offer-tx-code-description">' + escHtml(details.tx_code_description) + '</p>'
          : '') +
      '</div>';
    }

    if (details.resolve_error) {
      html += '<p class="dialog-message" id="offer-resolve-error">The wallet could not fetch the offer, so it does not know the issuer yet. Approve to try again.</p>' +
        errorDetailHtml(details.resolve_error, 'offer-resolve-error-detail');
      return html;
    }

    const credentials = details.credentials || [];
    if (credentials.length === 0) {
      (req.offer_configs || []).forEach((cfg, i) => {
        html += '<div class="consent-credential" id="offer-config-' + i + '"><div class="consent-credential-header">' +
          '<span id="offer-config-' + i + '-name" style="font-size:12px;font-weight:600;">' + escHtml(cfg) + '</span>' +
          '</div></div>';
      });
      return html;
    }

    credentials.forEach(cred => { html += offerCardHtml(cred); });

    if (details.metadata_error) {
      html += '<p class="dialog-hint" id="offer-metadata-error">Issuer metadata unavailable. ' +
        'Showing only offer details.</p>';
    }
    return html;
  }

  const CONSENT_API_NOTE = 'API and CLI clients cannot answer consent requests because this wallet disables API consent. ';

  // Set by the open dialog. It takes new answers and keeps the user's selection.
  let updateConsentDialog = () => {};

  function showConsentDialog(req) {
    consentRequestOpen = true;
    consentRequestID = req.id;
    consentSubmitting = false;
    dropStoredError();
    consentOverlay.classList.add('active');
    refreshPendingBanner();

    const isIssuance = req.type === 'issuance';

    let options = !isIssuance && req.credential_options &&
      (req.credential_options.queries || []).length > 0 ? req.credential_options : null;
    const selection = { editing: false, setChoices: [], picks: {}, claims: {}, claimSets: {}, showNonMatching: {}, showClaimSets: {}, unfolded: {} };
    let submitting = false;
    // The error response the user can send instead of a presentation. The
    // one-shot error override of POST api/next-error fills it in.
    const preset = req.next_error || null;
    const errorChoice = {
      open: !!preset,
      code: preset ? (PRESENTATION_ERROR_CODES.includes(preset.error) ? preset.error : '') : 'access_denied',
      custom: preset && !PRESENTATION_ERROR_CODES.includes(preset.error) ? preset.error : '',
      description: preset ? preset.error_description || '' : '',
    };
    // The event the wallet sends to the issuer's Notification Endpoint
    // (OpenID4VCI 1.0 §11.1). The one-shot override of
    // POST api/next-notification or the notification of POST api/offers
    // fills it in.
    const presetNotification = req.notification || null;
    const notificationChoice = {
      open: !!presetNotification,
      event: presetNotification ? presetNotification.event : 'credential_failure',
      description: presetNotification ? presetNotification.event_description || '' : '',
    };
    const notificationDiscards = () => notificationChoice.open && notificationChoice.event !== 'credential_accepted';
    // The edit screen hides the error choice, so Deny then sends no error.
    const sendsError = () => !isIssuance && !selection.editing && errorChoice.open;
    // An optional set answered only by non-matching credentials starts skipped,
    // because auto-accept skips it too.
    function defaultSetChoices(opts) {
      return (opts.sets || []).map(set =>
        set.optional && (set.unmatched || []).length === set.options.length ? -1 : 0);
    }
    // A credential used for two queries shares one merged disclosure selection.
    function defaultClaims() {
      const claims = {};
      options.queries.forEach(q => q.candidates.concat(q.non_matching || []).forEach(c => {
        const kept = claims[c.credential_id] || [];
        Object.keys(c.claims || {}).forEach(key => {
          if (!kept.includes(key)) kept.push(key);
        });
        claims[c.credential_id] = kept;
      }));
      return claims;
    }
    // A query with multiple: true presents every candidate unless the user
    // withholds some. Any other query presents its first candidate. A query with
    // only non-matching credentials has no automatic pick.
    function defaultPicks(q) {
      if (q.candidates.length === 0) return [];
      return q.multiple ? q.candidates.map(c => c.credential_id) : [q.candidates[0].credential_id];
    }
    if (options) {
      selection.setChoices = defaultSetChoices(options);
      options.queries.forEach(q => { selection.picks[q.id] = defaultPicks(q); });
      selection.claims = defaultClaims();
    }
    updateConsentDialog = (updated) => {
      if (submitting || !options) return;
      req.matched_credentials = updated.matched_credentials;
      // A choice is an index into the options of a set, so it ends with them.
      const setsChanged = JSON.stringify(options.sets) !== JSON.stringify(updated.credential_options.sets);
      options = updated.credential_options;
      if (setsChanged) selection.setChoices = defaultSetChoices(options);
      options.queries.forEach(q => {
        if (!(selection.picks[q.id] || []).length) selection.picks[q.id] = defaultPicks(q);
      });
      selection.claims = { ...defaultClaims(), ...selection.claims };
      renderDialog();
    };

    function queryById(id) { return options.queries.find(q => q.id === id); }
    function activeQueryIds() {
      if (!options.sets || options.sets.length === 0) return options.queries.map(q => q.id);
      const ids = [];
      options.sets.forEach((set, i) => {
        const choice = selection.setChoices[i];
        if (choice === -1) return;
        (set.options[choice] || []).forEach(id => { if (!ids.includes(id)) ids.push(id); });
      });
      return ids;
    }
    function activeCandidates(qid) {
      const q = queryById(qid);
      const picked = q.candidates.concat(q.non_matching || [])
        .filter(c => selection.picks[qid].includes(c.credential_id));
      if (picked.length > 0) return picked;
      return q.candidates.length > 0 ? [q.candidates[0]] : [];
    }
    function nonMatchingLabel(n) {
      return n + ' non-matching';
    }
    // A credential counts once, and only when it matches no query.
    function nonMatchingCount() {
      const matching = new Set(options.queries.flatMap(q => q.candidates.map(c => c.credential_id)));
      return new Set(options.queries.flatMap(q => (q.non_matching || []).map(c => c.credential_id))
        .filter(id => !matching.has(id))).size;
    }
    function hasAlternatives() {
      if (!options) return false;
      if ((options.sets || []).some(s => s.options.length > 1 || s.optional)) return true;
      return options.queries.some(q => q.candidates.length > 1 || (q.non_matching || []).length > 0);
    }
    function unansweredQueries() {
      return options ? activeQueryIds().filter(qid => activeCandidates(qid).length === 0) : [];
    }
    // A query that sets multiple sends all its candidates, so they are not alternatives.
    function alternativeCount() {
      let n = 0;
      (options.sets || []).forEach(s => { n += s.options.length - 1 + (s.optional ? 1 : 0); });
      options.queries.forEach(q => { if (!q.multiple) n += q.candidates.length - 1; });
      return n;
    }
    function multipleNote(qid) {
      const q = queryById(qid);
      if (!q.multiple || q.candidates.length < 2) return '';
      const sent = activeCandidates(qid).length;
      return '<div class="consent-multiple-note" id="consent-multiple-' + domID(qid) + '">' +
        'The verifier accepts several credentials. The wallet sends ' + sent + ' of ' + q.candidates.length + ' matching credentials.</div>';
    }
    // The dialog offers every claim_sets option satisfied by the picked
    // credentials. The first is the automatic choice.
    function claimSetOptions(qid) {
      const picked = activeCandidates(qid);
      if (picked.length === 0) return [];
      return (picked[0].claim_sets || []).filter(set =>
        picked.every(c => (c.claim_sets || []).some(other => other.index === set.index)));
    }
    function chosenClaimSet(mc) {
      const index = selection.claimSets[mc.query_id];
      if (index === undefined) return null;
      return (mc.claim_sets || []).find(set => set.index === index) || null;
    }
    // After the picks change, keep a claim set choice only while every picked
    // credential satisfies it, and disclose its claims on each of them.
    function syncClaimSetChoice(qid) {
      const index = selection.claimSets[qid];
      if (index === undefined) return;
      if (!claimSetOptions(qid).some(set => set.index === index)) {
        delete selection.claimSets[qid];
        const defaults = defaultClaims();
        activeCandidates(qid).forEach(c => {
          selection.claims[c.credential_id] = defaults[c.credential_id].slice();
        });
        return;
      }
      activeCandidates(qid).forEach(c => {
        selection.claims[c.credential_id] = c.claim_sets.find(set => set.index === index).keys.slice();
      });
    }
    // The note says which claim set the wallet sends, and the credential below
    // lists the claims of that set. Show all claim sets lists the other
    // matching sets.
    function claimSetPicker(qid) {
      const sets = claimSetOptions(qid);
      if (sets.length < 2) return '';
      const current = selection.claimSets[qid] === undefined ? sets[0].index : selection.claimSets[qid];
      const position = Math.max(1, sets.findIndex(set => set.index === current) + 1);
      const open = Boolean(selection.showClaimSets[qid]);
      const id = 'consent-claim-set-' + domID(qid);
      let html = '<div class="consent-multiple-note consent-claim-set" id="consent-claim-set-row-' + domID(qid) + '">' +
        '<span id="' + id + '-current">The verifier accepts ' + sets.length + ' claim sets. The wallet sends ' +
          (position === 1 ? 'the first' : 'set ' + position) + '.</span> ' +
        '<button type="button" class="link-btn consent-claim-set-toggle" id="consent-show-claim-sets-' + domID(qid) + '" data-query="' + escHtml(qid) + '" aria-expanded="' + open + '" aria-controls="' + id + '">' +
          (open ? 'Hide claim sets' : 'Show all claim sets') + '</button>';
      if (open) {
        html += '<div class="consent-claim-set-options" role="radiogroup" id="' + id + '" aria-labelledby="' + id + '-current">' +
          sets.map((set, i) =>
            '<label class="consent-claim-set-option" id="' + id + '-' + set.index + '-label">' +
              '<input type="radio" name="' + id + '" id="' + id + '-' + set.index + '" value="' + set.index + '" data-query="' + escHtml(qid) + '"' + (set.index === current ? ' checked' : '') + '>' +
              '<span class="consent-claim-set-text">' +
                '<span class="consent-claim-set-name">Set ' + (i + 1) + (i === 0 ? ' (auto)' : '') + '</span> ' +
                '<span class="consent-claim-set-keys">' + set.keys.map((key, k) =>
                  '<span class="consent-claim-set-key">' + escHtml(key) + (k < set.keys.length - 1 ? ',' : '') + '</span>').join(' ') + '</span>' +
              '</span>' +
            '</label>').join('') +
          '</div>';
      }
      return html + '</div>';
    }
    function isAutoSelection() {
      const defaultChoices = defaultSetChoices(options);
      return Object.keys(selection.claimSets).length === 0 &&
        selection.setChoices.every((c, i) => c === defaultChoices[i]) &&
        options.queries.every(q => {
          const auto = defaultPicks(q);
          const picks = selection.picks[q.id];
          return picks.length === auto.length && auto.every(id => picks.includes(id));
        });
    }
    // Load full credentials when Edit opens. Show the request summary while they load.
    let loadingCandidates = false;
    function candidateIds() {
      const ids = [];
      const add = id => { if (id && !ids.includes(id)) ids.push(id); };
      if (options) {
        options.queries.forEach(q => q.candidates.concat(q.non_matching || []).forEach(c => add(c.credential_id)));
      } else if (req.matched_credentials) {
        req.matched_credentials.forEach(mc => add(mc.credential_id));
      }
      return ids;
    }
    function ensureCandidateDetails() {
      if (loadingCandidates) return;
      const ids = candidateIds().filter(id => !candidateDetails.has(id));
      if (ids.length === 0) return;
      loadingCandidates = true;
      loadCandidateDetails(ids).then(loaded => {
        loadingCandidates = false;
        if (loaded && consentRequestOpen && consentRequestID === req.id) renderDialog();
      });
    }

    // Keep the authenticated identifier separate from the self-asserted display name.
    function whoBlock() {
      let name, cid, chip = '', logoHtml = '';
      if (isIssuance) {
        const d = req.offer_details || {};
        name = d.resolve_error ? 'Offer not fetched' : (d.issuer_name || '');
        cid = d.resolve_error ? (d.offer_uri || req.client_id || '') : (d.issuer || req.client_id || '');
        if (d.issuer_logo) {
          logoHtml = '<img class="who-logo" id="consent-who-logo" src="' + escHtml(d.issuer_logo) + '" alt="' + escHtml((name || 'Issuer') + ' logo') + '">';
        }
      } else {
        name = req.registered_name || req.client_name || '';
        cid = req.client_id || '';
        const auth = req.client_auth;
        if (auth) {
          chip = auth.signed
            ? '<span class="who-chip who-ok" id="consent-who-auth" title="Signature matches the supplied key. Signer trust is unchecked.">✓ Signed</span>'
            : '<span class="who-chip who-bad" id="consent-who-auth" title="' + escHtml(auth.detail || 'Unsigned request. The sender is not authenticated.') + '">✗ Not authenticated</span>';
        }
      }
      const idLine = '<span class="mono" id="consent-who-id">' + escHtml(cid) + '</span>';
      let nameHtml, sub;
      if (name) {
        nameHtml = '<span class="who-name" id="consent-who-name">' + escHtml(name) + '</span>';
        sub = '<div class="who-cid" id="offer-issuer-origin">' + idLine + '</div>';
      } else {
        nameHtml = '<span class="who-name mono" id="offer-issuer-origin">' + escHtml(cid) + '</span>';
        sub = '';
      }
      return '<div class="who" id="consent-who">' + logoHtml + '<div class="who-text"><div class="who-nm">' + nameHtml + chip + '</div>' + sub + '</div></div>';
    }

    // Debug mode continues after failed checks. They stay one collapsed line
    // under the verifier or the issuer, so the dialog stays readable.
    function findingsBlock() {
      const details = req.finding_details || [];
      const findings = req.findings || [];
      const count = details.length || findings.length;
      if (count === 0) return '';
      const subject = isIssuance ? 'this issuer' : 'this verifier';
      const list = details.length
        ? '<div class="findings-grouped" id="consent-findings-list">' + findingItemsHtml(details, 'consent-findings', 'consent-finding') + '</div>'
        : '<ul id="consent-findings-list">' + findings.map((f, i) => '<li id="consent-finding-' + i + '">' + escHtml(f) + '</li>').join('') + '</ul>';
      return '<details class="consent-findings" id="consent-findings">' +
        '<summary id="consent-findings-summary"><span class="ico-warn" aria-hidden="true"></span>' +
        count + (count === 1 ? ' finding about ' : ' findings about ') + subject + '</summary>' + list +
        '</details>';
    }

    function headerHtml() {
      let html = '<div class="consent-title" id="consent-title">' + (isIssuance ? 'Credential offer' : 'Presentation request') + '</div>' +
        whoBlock() + findingsBlock();

      // Verifier purposes come from registration certificates in verifier_info (OpenID4VP
      // 1.0 §5.1).
      // ARF RPA_10: show the privacy policy with the intended use.
      const policies = isIssuance ? [] : (req.privacy_policies || []);
      const policyLinks = '<span class="consent-privacy-policies" id="consent-privacy-policies">' +
        policies.filter(isWebURL).map((url, idx) => '<a id="consent-privacy-policy-' + idx + '" href="' + escHtml(pageHref(url)) + '" title="' + escHtml(url) +
          '" target="_blank" rel="noopener noreferrer">' + (policies.length > 1 ? 'Privacy policy ' + (idx + 1) : 'Privacy policy') + ' ↗</a>').join('') +
        '</span>';
      const purposes = isIssuance ? [] : (req.purposes || []);
      purposes.forEach((text, idx) => {
        html += '<div class="consent-purpose" id="consent-purpose-' + idx + '">' +
          '<span class="consent-purpose-label consent-purpose-head" id="consent-purpose-' + idx + '-label">Purpose' +
          (idx === 0 && policies.length > 0 ? policyLinks : '') + '</span>' + escHtml(text) + '</div>';
      });
      if (purposes.length === 0 && policies.length > 0) {
        html += '<div class="consent-purpose" id="consent-privacy-policy-block">' + policyLinks + '</div>';
      }
      return html + transactionDataHtml();
    }

    // presentedFirst is the first selected credential for the query.
    function presentedFirst(qid) {
      if (options) return activeQueryIds().includes(qid) ? activeCandidates(qid)[0] : undefined;
      return (req.matched_credentials || []).find(m => m.query_id === qid);
    }

    // boundCredential is the credential bound to entry. The wallet binds an
    // entry to the first query in credential_ids whose credential has a Key
    // Binding JWT, else to the first answered query (ADR-0031).
    function boundCredential(entry) {
      let bound;
      for (const qid of entry.credential_ids || []) {
        const match = presentedFirst(qid);
        if (!match) continue;
        if (match.key_binding) { bound = match; break; }
        if (!bound) bound = match;
      }
      return bound && bound.credential_id;
    }

    // transactionLabels are the UI labels for entry from the SCA Attestation
    // it binds to (EUDI TS12 v1.0.1 §3.3.1).
    function transactionLabels(entry) {
      if (entry.delegate_payload) return {};
      const labels = (req.transaction_labels || {})[boundCredential(entry)];
      return (labels && labels[entry.type]) || {};
    }

    // transactionParameters are the payload parameters of the entry at idx,
    // with names and levels from the bound SCA Attestation.
    function transactionParameters(entry, idx) {
      if (entry.delegate_payload) return [];
      const entries = (req.transaction_claims || {})[boundCredential(entry)];
      return (entries && entries[idx]) || [];
    }

    // Levels 1 and 2 are on the main screen, level 1 prominently. Level 3 is
    // behind the details, and level 4 is left out (EUDI TS12 v1.0.1 §3.3.1).
    // Members of one object, such as the name and the account of the payee,
    // form a group. first is an extra row before the parameters.
    function transactionParametersHtml(params, id, first = '') {
      if (!params.length && !first) return '';
      const parent = param => JSON.stringify((param.path || []).slice(0, -1));
      const startsGroup = (param, i) => i === 0 ? !!first : parent(param) === '[]' || parent(param) !== parent(params[i - 1]);
      return '<dl class="consent-transaction-params" id="' + id + '">' + first + params.map((param, i) =>
        '<div class="consent-transaction-param' + (param.visualisation === 1 ? ' prominent' : '') + (startsGroup(param, i) ? ' group-start' : '') + '" id="' + id + '-' + i + '">' +
          '<dt' + (param.description ? ' title="' + escHtml(param.description) + '"' : '') + '>' + escHtml(param.name) + '</dt>' +
          '<dd>' + escHtml(String(param.value)) + '</dd></div>').join('') + '</dl>';
    }

    // A button takes the label of the transactions only when they all have
    // the same one.
    function transactionButtonLabel(element) {
      const entries = (req.transaction_data || []).filter(entry => !entry.delegate_payload);
      const texts = entries.map(entry => transactionLabels(entry)[element]);
      return texts.length > 0 && texts.every(text => text && text === texts[0]) ? texts[0] : '';
    }

    // The presentation authorizes each transaction (OpenID4VP 1.0 §8.4). The
    // block shows the members defined by the transaction data type.
    function transactionDataHtml() {
      return (req.transaction_data || []).map((entry, idx) => {
        const members = Object.assign({}, entry.data);
        for (const key of ['type', 'credential_ids', 'transaction_data_hashes_alg']) delete members[key];
        const id = 'consent-transaction-' + idx;
        const labels = transactionLabels(entry);
        const params = transactionParameters(entry, idx);
        const main = params.filter(param => param.visualisation <= 2);
        const more = params.filter(param => param.visualisation === 3);
        // The wallet's own sentence only stands in for the parameters of the
        // main screen.
        const summary = entry.delegate_payload ? delegateSummaryHTML(entry)
          : main.length ? transactionParametersHtml(main, id + '-params')
          : escHtml(ts12Summary(entry.type, entry.data && entry.data.payload));
        const tagTitle = entry.delegate_payload
          ? 'Delegate SD-JWT is experimental. It follows draft-ietf-oauth-delegate-sd-jwt-00. Its behavior can change in any release.'
          : 'Transaction data is experimental. It follows OpenID4VP 1.0 §5.1 and EUDI TS12 v1.0.1. Its behavior can change in any release.';
        return '<div class="consent-purpose consent-transaction" id="' + id + '">' +
          '<span class="consent-purpose-label" id="' + id + '-label">' + escHtml(labels.transaction_title || 'Transaction to authorize') + ' ' +
            '<span class="experimental-tag" id="' + id + '-tag" title="' + tagTitle + '">Experimental</span></span>' +
          (summary ? '<div class="consent-transaction-summary" id="' + id + '-summary">' + summary + '</div>' : '') +
          (labels.security_hint ? '<div class="consent-transaction-hint" id="' + id + '-hint">' + escHtml(labels.security_hint) + '</div>' : '') +
          (Object.keys(members).length ?
            '<details class="consent-transaction-details" id="' + id + '-details"' + (summary ? '' : ' open') + '>' +
              '<summary id="' + id + '-details-summary">Transaction data</summary>' +
              (entry.delegate_limits && entry.delegate_limits.length ?
                '<div class="delegation-fields consent-transaction-limits" id="' + id + '-limits">' + entry.delegate_limits.map((limit, i) =>
                  '<div class="delegation-field-label" id="' + id + '-limit-' + i + '-label">' + escHtml(limit.name) + '</div>' +
                  '<div class="delegation-field-value" id="' + id + '-limit-' + i + '">' + delegateLimitHTML(limit) + '</div>').join('') + '</div>' : '') +
              transactionParametersHtml(more, id + '-more', entry.delegate_payload ? '' :
                '<div class="consent-transaction-param"><dt>Type</dt><dd class="mono" id="' + id + '-type">' + escHtml(entry.type || '(no type)') + '</dd></div>') +
              (entry.delegate_payload ? '' :
                '<pre class="consent-transaction-data" id="' + id + '-data" tabindex="0">' + escHtml(JSON.stringify(members, null, 2)) + '</pre>') +
              (entry.delegate_key_thumbprint ?
                '<div class="consent-transaction-note" id="' + id + '-delegate-key">Delegate key <span class="mono break-anywhere">' + escHtml(entry.delegate_key_thumbprint) + '</span></div>' : '') +
            '</details>' : '') +
        '</div>';
      }).join('');
    }

    // ts12Summary reads the payload of an SCA transaction type of EUDI TS12
    // v1.0.1 §4.3 as one sentence. It is empty for other types and for
    // payloads with missing members.
    function ts12Summary(type, payload) {
      if (!payload || typeof payload !== 'object') return '';
      const text = v => (typeof v === 'string' ? v.trim() : '');
      switch (type) {
        case 'urn:eudi:sca:payment:1': {
          const payee = text(payload.payee && payload.payee.name);
          if (!payee || typeof payload.amount !== 'number' || !text(payload.currency)) return '';
          let amount;
          try {
            amount = new Intl.NumberFormat('en', { style: 'currency', currency: payload.currency }).format(payload.amount);
          } catch (e) {
            amount = payload.amount + ' ' + payload.currency;
          }
          return 'Pay ' + amount + ' to ' + payee + (payload.recurrence ? ' repeatedly' : '');
        }
        case 'urn:eudi:sca:login_risk_transaction:1': {
          const action = text(payload.action);
          if (!action) return '';
          return text(payload.service) ? text(payload.service) + ': ' + action : action;
        }
        case 'urn:eudi:sca:account_access:1': {
          const aisp = payload.aisp || {};
          const name = text(aisp.brand_name) || text(aisp.legal_name);
          return name ? 'Give ' + name + ' access to your account data' : 'Give access to your account data';
        }
        case 'urn:eudi:sca:emandate:1': {
          const purpose = text(payload.purpose);
          const creditor = text(payload.creditor_id);
          let line = 'Sign a direct debit mandate';
          if (creditor) line += ' for creditor ' + creditor;
          return purpose ? line + ': ' + purpose : line;
        }
      }
      return '';
    }

    // Allow required claims to be unchecked so developers can test verifier behavior.
    // Keep warnings visible without hover because touch screens have no hover state.
    function warnMarker(hint, id) {
      return '<span class="consent-claim-hint" id="' + id + '-hint"><span class="consent-claim-warn" id="' + id + '-warn" aria-hidden="true">⚠</span>' + escHtml(hint) + '</span>';
    }

    // The claims in always are sent in any case, so their checkboxes are fixed.
    function sharedClaimKeys(claims, kept, always) {
      const fixed = always || [];
      return Object.keys(claims || {}).filter(k => fixed.includes(k) || (kept ? kept.includes(k) : true));
    }

    function claimChecklist(credID, claims, kept, emptyArrays, missing, always) {
      const keys = Object.keys(claims || {});
      const fixed = always || [];
      const sharedKeys = sharedClaimKeys(claims, kept, always);
      const isShared = k => sharedKeys.includes(k);
      const shared = sharedKeys.length;
      const empties = emptyArrays || [];
      const missingList = missing || [];
      const total = keys.length + missingList.length;
      let rows = '';
      const prefix = 'consent-credential-' + credID;
      keys.forEach((key, i) => {
        // Selecting an array without its selectively disclosable elements reveals an empty
        // array.
        const empty = empties.includes(key);
        const val = empty ? '[]'
          : (typeof claims[key] === 'object' ? JSON.stringify(claims[key]) : String(claims[key]));
        const row = prefix + '-claim-' + i;
        const warn = empty ? warnMarker('Empty array disclosed. Use a null or index path for the values.', row) : '';
        const isFixed = fixed.includes(key);
        const fixedTitle = isFixed ? ' title="The issuer did not make this claim selectively disclosable, so it is always sent."' : '';
        rows += '<label class="consent-claim' + (isFixed ? ' consent-claim-fixed' : '') + '" id="' + row + '"' + fixedTitle + '>' +
          '<input type="checkbox" id="' + row + '-input"' + (isShared(key) ? ' checked' : '') + (isFixed ? ' disabled' : '') + ' data-cred="' + credID + '" data-claim="' + escHtml(key) + '">' +
          '<span class="consent-claim-name mono" id="' + row + '-name">' + escHtml(key) + '</span>' +
          '<span class="consent-claim-value mono" id="' + row + '-value">' + escHtml(val) + '</span>' + warn +
          (isFixed ? '<span class="consent-claim-fixed-tag" id="' + row + '-fixed">always sent</span>' : '') +
        '</label>';
      });
      // Debug mode includes missing claims so the mismatch remains visible.
      missingList.forEach((path, i) => {
        const row = prefix + '-missing-' + i;
        rows += '<div class="consent-claim consent-claim-missing" id="' + row + '">' +
          '<input type="checkbox" id="' + row + '-input" disabled aria-hidden="true">' +
          '<span class="consent-claim-name mono" id="' + row + '-name">' + escHtml(path) + '</span>' +
          '<span class="consent-claim-value mono" id="' + row + '-value">(not disclosed)</span>' +
          warnMarker('Not provided by the selected credential.', row) +
        '</div>';
      });
      if (total === 0) {
        return '<div class="cl-hd" id="' + prefix + '-claims-title">↗ Shared with the verifier<span class="cl-count" id="' + prefix + '-claims-count">no fields</span></div>' +
          '<div class="consent-claims-empty" id="consent-claims-empty-' + credID + '">None of the requested claims is in this credential. Only its always-disclosed claims are sent.</div>';
      }
      return '<div class="cl-hd" id="' + prefix + '-claims-title">↗ Shared with the verifier<span class="cl-count" id="' + prefix + '-claims-count">' +
          shared + ' of ' + total + ' field' + (total === 1 ? '' : 's') + '</span></div>' +
        '<div class="consent-claims" id="' + prefix + '-claims">' + rows + '</div>';
    }

    // Match details contain only requested claims. Use them until full credential details
    // arrive.
    function credentialCardHtml(mc) {
      const detail = candidateDetails.get(mc.credential_id);
      const cred = detail || {
        id: mc.credential_id, format: mc.format, vct: mc.vct, doctype: mc.doctype, claims: mc.claims,
      };
      const body = credentialCardBody(cred, 'summary-');
      const kept = options ? selection.claims[mc.credential_id] : null;
      const claimSet = options ? chosenClaimSet(mc) : null;
      const claims = claimSet ? claimSet.claims : mc.claims;
      const missing = claimSet ? [] : (mc.missing_claims || []);
      const shared = sharedClaimKeys(claims, kept, mc.always_disclosed);
      const total = Object.keys(claims || {}).length + missing.length;
      const warnings = [];
      if (missing.length) warnings.push(missing.length + (missing.length === 1 ? ' requested field missing' : ' requested fields missing'));
      if (!claimSet && (mc.empty_array_claims || []).some(key => shared.includes(key))) warnings.push('Empty array disclosed');
      if (mc.untrusted_authority) warnings.push('Issuer not trusted by the verifier');
      if (mc.revoked_certificates && mc.revoked_certificates.length) warnings.push('Certificate revoked');
      if (mc.unbound) warnings.push('No holder binding');
      if (mc.mismatches && mc.mismatches.length) warnings.push('Does not match the query');
      const id = 'consent-credential-' + mc.credential_id;
      const name = (cred.display && cred.display.name) || cred.vct || cred.doctype || cred.format;
      return '<div class="consent-credential consent-fold' + (selection.unfolded[mc.credential_id] ? ' consent-fold-open' : '') + '" id="' + id + '" data-credential-id="' + mc.credential_id + '" data-vct="' + escHtml(mc.vct || '') + '" data-doctype="' + escHtml(mc.doctype || '') + '">' +
        consentFoldSummary(id, formatLabelFor(cred), name, sharedCountText(shared.length, total), shared.map(shortClaimName), warnings, !!selection.unfolded[mc.credential_id], true, cred.display) +
        '<div class="consent-fold-body" id="' + id + '-fold-body">' +
        '<div class="credential-card' + (cred.batch ? ' batch' : '') + '">' + body.html + '</div>' +
        untrustedAuthorityNote(mc, 'consent-untrusted-' + mc.credential_id) + revokedCertificateNote(mc) + unboundNote(mc) + mismatchNote(mc, 'consent-mismatch-' + mc.query_id + '-' + mc.credential_id) +
        (claimSet
          ? claimChecklist(mc.credential_id, claimSet.claims, kept, null, null, mc.always_disclosed)
          : claimChecklist(mc.credential_id, mc.claims, kept, mc.empty_array_claims, mc.missing_claims, mc.always_disclosed)) +
      '</div></div>';
    }

    function sharedCountText(shared, total) {
      return total === 0 ? 'Shares no fields' : 'Shares ' + shared + ' of ' + total + ' field' + (total === 1 ? '' : 's');
    }

    // Debug mode offers credentials that fail trusted_authorities. Explain the mismatch
    // before consent.
    function untrustedAuthorityNote(mc, id) {
      if (!mc || !mc.untrusted_authority) return '';
      return '<div class="consent-untrusted" role="note" id="' + domID(id) + '">⚠ Issuer not in the verifier\'s trusted authorities. Allowed in debug mode.</div>';
    }

    function revokedCertificateNote(mc) {
      const names = mc.revoked_certificates || [];
      if (!names.length) return '';
      return '<div class="consent-untrusted" role="note" id="' + domID('consent-revoked-' + mc.credential_id) + '">⚠ Revoked certificate: ' + names.map(escHtml).join(', ') + '. Verifiers that check the CRL will reject this credential.</div>';
    }

    // Debug mode offers a credential without holder binding to a query that
    // requires it (OpenID4VP 1.0 §6.1).
    function unboundNote(mc) {
      if (!mc || !mc.unbound) return '';
      return '<div class="consent-untrusted" role="note" id="consent-unbound-' + domID(mc.credential_id) + '">⚠ No holder binding, but the query requires one. Sent anyway in debug mode.</div>';
    }


    // The wallet sends a non-matching credential when the user picks it. List every
    // reason so the expected verifier error is clear.
    function mismatchNote(mc, id) {
      if (!mc || !mc.mismatches || mc.mismatches.length === 0) return '';
      return '<div class="consent-mismatch" role="note" id="' + domID(id) + '">' +
        '<span class="consent-mismatch-title" id="' + domID(id) + '-title">⚠ Does not match the query.</span>' +
        '<ul>' + mc.mismatches.map((r, i) => '<li id="' + domID(id) + '-reason-' + i + '">' + escHtml(r) + '</li>').join('') + '</ul></div>';
    }
    function unansweredNote(qid) {
      const query = options.queries.find(q => q.id === qid);
      const obtainable = (query && query.obtainable) || [];
      return '<div class="consent-unanswered" role="note" id="consent-unanswered-' + domID(qid) + '">' +
        'No credential matches <span class="query-chip" id="consent-unanswered-' + domID(qid) + '-query">' + escHtml(qid) + '</span>. ' +
        (obtainable.length ? ((query.non_matching || []).length ? 'An issuer may offer it. You can also choose a non-matching credential under Edit.' : 'An issuer may offer it.') : ((query && query.non_matching) || []).length ? 'Debug mode can send a non-matching one. Choose it under Edit.' : '') +
        (obtainable.length ? '<div class="consent-obtain" id="consent-obtain-' + domID(qid) + '">' +
          '<button type="button" class="btn btn-sm" id="consent-obtain-' + domID(qid) + '-button" data-obtain="' + escHtml(obtainable.map(o => o.id).join(' ')) + '">Look in the attestation catalogue</button></div>' : '') +
        '</div>';
    }
    // A query with one possible answer shows its credential without a selector.
    function candidateRowHtml(qid, c, i, multi, selectable) {
      const picked = selection.picks[qid].includes(c.credential_id);
      const nonMatching = !!(c.mismatches && c.mismatches.length);
      // Full credential details are needed to show claims beyond those requested.
      const detail = candidateDetails.get(c.credential_id);
      const body = credentialCardBody(detail || {
        id: c.credential_id, format: c.format, vct: c.vct, doctype: c.doctype, claims: c.claims,
      }, 'candidate-' + escHtml(qid) + '-');
      const rowID = 'consent-candidate-' + escHtml(qid) + '-' + c.credential_id;
      const label = escHtml(c.vct || c.doctype || c.format);
      return '<div class="candidate' + (picked ? ' selected' : '') + (nonMatching ? ' nonmatching' : '') + (selectable ? '' : ' fixed') + '" id="consent-candidate-' + domID(qid) + '-' + c.credential_id + '" data-query="' + escHtml(qid) + '" data-cred="' + c.credential_id + '"' + (nonMatching ? ' data-non-matching="true"' : '') +
          (selectable ? ' tabindex="0" role="' + (multi ? 'checkbox' : 'radio') + '" aria-checked="' + picked + '" aria-label="' + label + '"' : '') + '>' +
        '<div class="candidate-row">' +
          (selectable ? '<input type="' + (multi ? 'checkbox' : 'radio') + '" id="' + rowID + '-input" name="consent-pick-' + escHtml(qid) + '"' + (picked ? ' checked' : '') + ' tabindex="-1" aria-hidden="true" aria-label="' + label + '">' : '') +
          '<div class="credential-card' + (detail && detail.batch ? ' batch' : '') + '">' + body.html + '</div>' +
          '<div class="candidate-actions">' +
            (!nonMatching && (multi || i === 0) ? '<span class="auto-chip" id="' + rowID + '-auto">auto</span>' : '') +
            (nonMatching ? '<span class="mismatch-chip" id="consent-mismatch-chip-' + domID(qid) + '-' + c.credential_id + '">no match</span>' : '') +
            // Open decoding in another tab to preserve pending consent.
            '<a class="btn btn-sm candidate-decode" id="consent-decode-' + domID(qid) + '-' + c.credential_id + '"' +
              ' href="decoder/?id=' + encodeURIComponent(c.credential_id) + '" target="_blank" rel="noopener"' +
              ' title="Open in decoder">Show</a>' +
          '</div>' +
        '</div>' + untrustedAuthorityNote(c, rowID + '-untrusted') + unboundNote(c) +
        mismatchNote(c, 'consent-mismatch-' + qid + '-' + c.credential_id) + '</div>';
    }

    function editScreenHtml() {
      let html = headerHtml() +
        '<div class="consent-selection-row" id="consent-selection-edit-row">Selection' +
        (isAutoSelection() ? '' : '<button class="link-btn" id="consent-selection-reset">reset to auto</button>') +
        '<button class="btn" id="consent-selection-done">Done</button></div>';

      (options.sets || []).forEach((set, i) => {
        if (set.options.length === 1 && !set.optional) return;
        html += '<div class="consent-sets" id="consent-set-' + i + '" data-set="' + i + '"><span class="consent-section-label" id="consent-set-' + i + '-label">The verifier accepts one of</span>';
        set.options.forEach((opt, j) => {
          html += '<label class="consent-set-option" id="consent-set-' + i + '-option-' + j + '-label">' +
            '<input type="radio" id="consent-set-' + i + '-option-' + j + '" name="consent-set-' + i + '" value="' + j + '"' + (selection.setChoices[i] === j ? ' checked' : '') + '>' +
            opt.map((id, k) => '<span class="query-chip" id="consent-set-' + i + '-option-' + j + '-query-' + k + '">' + escHtml(id) + '</span>').join(' + ') +
            ((set.unmatched || []).includes(j)
              ? ' <span class="mismatch-chip" id="consent-set-' + i + '-option-' + j + '-nomatch">no match</span>'
              : (j === 0 ? ' <span class="auto-chip" id="consent-set-' + i + '-option-' + j + '-auto">auto</span>' : '')) +
          '</label>';
        });
        if (set.optional) {
          // A presentation needs at least one credential, so the last selected set cannot
          // be skipped.
          const othersAnswered = selection.setChoices.some((c, j) => j !== i && c !== -1);
          html += '<label class="consent-set-option" id="consent-set-' + i + '-none-label">' +
            '<input type="radio" id="consent-set-' + i + '-none" name="consent-set-' + i + '" value="-1"' +
            (selection.setChoices[i] === -1 ? ' checked' : '') +
            (othersAnswered ? '' : ' disabled') +
            '><span class="query-chip" id="consent-set-' + i + '-none-query">none</span></label>';
        }
        html += '</div>';
      });

      activeQueryIds().forEach(qid => {
        const q = queryById(qid);
        // A query that sets multiple accepts any number of its candidates, at least one.
        const multi = !!q.multiple;
        const others = q.non_matching || [];
        const selectable = multi || q.candidates.length + others.length > 1;
        html += '<div class="consent-credential" id="consent-query-' + domID(qid) + '" data-query-id="' + domID(qid) + '"' +
          (multi ? ' data-multiple="true" role="group" aria-label="Credentials answering ' : (selectable ? ' role="radiogroup"' : ' role="group"') + ' aria-label="Credential answering ') + escHtml(qid) + '">' +
          '<div class="consent-credential-header" id="consent-query-' + domID(qid) + '-header">' +
            '<span class="query-id-label" id="consent-query-' + domID(qid) + '-label">' + escHtml(qid) + '</span>' +
            '<span class="candidate-count" id="consent-query-' + domID(qid) + '-count">' + (q.candidates.length === 0 ? 'no credential matches' : q.candidates.length +
              (q.candidates.length === 1 ? ' credential matches' : ' of your credentials match')) +
              (multi ? ' · send one or more' : '') + '</span>' +
          '</div>';
        q.candidates.forEach((c, i) => { html += candidateRowHtml(qid, c, i, multi, selectable); });
        if (others.length > 0) {
          // A picked non-matching credential, or no matching one, keeps the rows open.
          const forced = others.some(c => selection.picks[qid].includes(c.credential_id)) || q.candidates.length === 0;
          const open = forced || selection.showNonMatching[qid];
          if (forced) {
            html += '<div class="consent-nonmatching-label" id="consent-nonmatching-label-' + domID(qid) + '">' +
              others.length + (others.length === 1 ? ' credential does not match' : ' credentials do not match') + '</div>';
          } else {
            html += '<button type="button" class="link-btn consent-nonmatching-toggle" id="consent-show-nonmatching-' + domID(qid) + '" data-query="' + escHtml(qid) + '" aria-expanded="' + open + '">' +
              (open ? 'Hide ' : 'Show ') + nonMatchingLabel(others.length) + '</button>';
          }
          if (open) others.forEach((c, i) => { html += candidateRowHtml(qid, c, i, multi, selectable); });
        }
        html += '</div>';
      });

      return html;
    }

    function wireSelectionHandlers() {
      consentDialog.querySelectorAll('[data-credential-id], .candidate[data-cred]').forEach(el => {
        const id = el.dataset.credentialId || el.dataset.cred;
        const detail = candidateDetails.get(id);
        applyConsentDisplay(el, detail && detail.display);
      });
      if (isIssuance && req.offer_details) {
        const byId = {};
        (req.offer_details.credentials || []).forEach(c => { byId[domID(c.id)] = c.display; });
        consentDialog.querySelectorAll('[data-config-id]').forEach(el => {
          applyConsentDisplay(el, byId[el.dataset.configId]);
        });
      }

      const edit = document.getElementById('consent-edit-selection');
      if (edit) edit.addEventListener('click', () => { selection.editing = true; renderDialog(); });
      const done = document.getElementById('consent-selection-done');
      if (done) done.addEventListener('click', () => { selection.editing = false; renderDialog(); });
      const reset = document.getElementById('consent-selection-reset');
      if (reset) reset.addEventListener('click', () => {
        selection.setChoices = defaultSetChoices(options);
        selection.claimSets = {};
        options.queries.forEach(q => { selection.picks[q.id] = defaultPicks(q); });
        selection.claims = defaultClaims();
        renderDialog();
      });
      consentDialog.querySelectorAll('.consent-sets input[type="radio"]').forEach(radio => {
        radio.addEventListener('change', () => {
          const setIdx = Number(radio.closest('.consent-sets').dataset.set);
          selection.setChoices[setIdx] = Number(radio.value);
          renderDialog();
        });
      });
      consentDialog.querySelectorAll('.candidate:not(.fixed)').forEach(el => {
        const choose = () => {
          const qid = el.dataset.query;
          const picks = selection.picks[qid];
          if (queryById(qid).multiple) {
            const idx = picks.indexOf(el.dataset.cred);
            // A presentation answers the query with at least one credential.
            if (idx >= 0 && picks.length === 1) return;
            if (idx >= 0) picks.splice(idx, 1); else picks.push(el.dataset.cred);
            syncClaimSetChoice(qid);
            renderDialog();
          } else if (picks[0] !== el.dataset.cred) {
            selection.picks[qid] = [el.dataset.cred];
            syncClaimSetChoice(qid);
            renderDialog();
          }
        };
        el.addEventListener('click', choose);
        el.addEventListener('keydown', e => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(); }
        });
      });
      // Stop link clicks from selecting the row. Selection would redraw the dialog before
      // navigation completes.
      consentDialog.querySelectorAll('.candidate-decode').forEach(link => {
        link.addEventListener('click', e => e.stopPropagation());
        link.addEventListener('keydown', e => e.stopPropagation());
      });
      consentDialog.querySelectorAll('.consent-nonmatching-toggle').forEach(btn => {
        btn.addEventListener('click', () => {
          const qid = btn.dataset.query;
          selection.showNonMatching[qid] = btn.getAttribute('aria-expanded') !== 'true';
          renderDialog();
        });
      });
      consentDialog.querySelectorAll('.consent-claim-set-toggle').forEach(btn => {
        btn.addEventListener('click', () => {
          const qid = btn.dataset.query;
          selection.showClaimSets[qid] = btn.getAttribute('aria-expanded') !== 'true';
          renderDialog();
        });
      });
      consentDialog.querySelectorAll('.consent-claim-set-options input[type="radio"]').forEach(radio => {
        radio.addEventListener('change', () => {
          const qid = radio.dataset.query;
          const index = Number(radio.value);
          if (index === claimSetOptions(qid)[0].index) delete selection.claimSets[qid];
          else selection.claimSets[qid] = index;
          // Changing the claim set discloses all of its claims again.
          activeCandidates(qid).forEach(c => {
            const set = (c.claim_sets || []).find(other => other.index === index);
            if (set) selection.claims[c.credential_id] = set.keys.slice();
          });
          renderDialog();
        });
      });
      if (options) {
        consentDialog.querySelectorAll('.consent-claim input[type="checkbox"]').forEach(cb => {
          cb.addEventListener('change', () => {
            const kept = selection.claims[cb.dataset.cred];
            const idx = kept.indexOf(cb.dataset.claim);
            if (cb.checked && idx < 0) kept.push(cb.dataset.claim);
            if (!cb.checked && idx >= 0) kept.splice(idx, 1);
          });
        });
      }

      // A narrow screen cuts a long identifier to one line. A tap shows all of it.
      const who = document.getElementById('consent-who');
      if (who) who.addEventListener('click', e => {
        if (!e.target.closest('a, button')) who.classList.toggle('who-open');
      });
      consentDialog.querySelectorAll('.consent-fold-summary').forEach(btn => {
        btn.addEventListener('click', () => {
          const fold = btn.closest('.consent-fold');
          const open = !fold.classList.contains('consent-fold-open');
          fold.classList.toggle('consent-fold-open', open);
          btn.setAttribute('aria-expanded', String(open));
          if (fold.dataset.credentialId) selection.unfolded[fold.dataset.credentialId] = open;
          if (open) hideMoreForShortDescriptions(fold);
        });
      });

      consentDialog.querySelectorAll('.consent-credential').forEach(credEl => {
        const countEl = credEl.querySelector('.cl-count');
        const boxes = credEl.querySelectorAll('.consent-claims input[type="checkbox"]');
        if (!countEl || boxes.length === 0) return;
        const total = boxes.length;
        const foldCount = credEl.querySelector('.consent-fold-count');
        const foldNames = credEl.querySelector('.consent-fold-names');
        const update = () => {
          const checked = [...boxes].filter(b => b.checked);
          countEl.textContent = checked.length + ' of ' + total + ' field' + (total === 1 ? '' : 's');
          if (foldCount) foldCount.textContent = sharedCountText(checked.length, total);
          if (foldNames) foldNames.textContent = claimNamesPreview(checked.map(b => shortClaimName(b.dataset.claim)));
        };
        boxes.forEach(b => b.addEventListener('change', update));
      });
    }

    function renderDialog() {
    // Redrawing during submission would create another enabled Approve button.
    if (submitting) return;
    let html = headerHtml();

    if (isIssuance) {
      html += renderOfferDetails(req);
    }

    if (!isIssuance) {
      ensureCandidateDetails();
    }

    if (!isIssuance && options) {
      if (hasAlternatives()) {
        const n = alternativeCount();
        const others = nonMatchingCount();
        const unanswered = unansweredQueries().length;
        html += '<div class="consent-selection-row" id="consent-selection-row">' +
          (unanswered > 0 && isAutoSelection()
            ? unanswered + (unanswered === 1 ? ' query needs' : ' queries need') + ' a pick' +
              (others > 0 ? ' · ' + nonMatchingLabel(others) : '')
            : isAutoSelection()
              ? 'Auto-selected' + (n > 0 ? ' · ' + n + (n === 1 ? ' alternative' : ' alternatives') : '') +
                (others > 0 ? ' · ' + nonMatchingLabel(others) : '')
              : 'Your selection') +
          '<button class="btn" id="consent-edit-selection">Edit</button></div>';
      }
      activeQueryIds().forEach(qid => {
        if (activeCandidates(qid).length === 0) {
          html += unansweredNote(qid);
          return;
        }
        html += multipleNote(qid);
        html += claimSetPicker(qid);
        activeCandidates(qid).forEach(c => { html += credentialCardHtml(c); });
      });
    } else if (!isIssuance && req.matched_credentials && req.matched_credentials.length > 0) {
      req.matched_credentials.forEach(mc => { html += credentialCardHtml(mc); });
    }

    if (options && selection.editing) {
      html = editScreenHtml();
    }

    const offersError = !isIssuance && !selection.editing;
    if (offersError) html += errorFieldsHtml();
    if (isIssuance) html += notificationFieldsHtml();

    html += '<div class="consent-buttons">' +
      (offersError ? errorToggleHtml() : '') +
      (isIssuance ? notificationToggleHtml() : '') +
      '<span class="consent-decision">' +
      '<button class="btn btn-danger" id="consent-deny">' + escHtml(sendsError() ? 'Send error' : transactionButtonLabel('denial_action_label') || 'Deny') + '</button>' +
      '<button class="btn btn-primary" id="consent-approve">' + escHtml(notificationDiscards() ? 'Approve and discard' : transactionButtonLabel('affirmative_action_label') || 'Approve') + '</button>' +
      '</span>' +
    '</div>';

    // A redraw replaces the focused control. Its replacement takes the focus
    // and the typed transaction code.
    const focusedID = consentDialog.contains(document.activeElement) ? document.activeElement.id : '';
    const typedTxCode = document.getElementById('offer-tx-code-input')?.value;
    consentDialog.innerHTML = html;
    const txCodeInput = document.getElementById('offer-tx-code-input');
    if (txCodeInput && typedTxCode) txCodeInput.value = typedTxCode;
    const refocus = focusedID && document.getElementById(focusedID);
    if (refocus) refocus.focus();
    hideMoreForShortDescriptions(consentDialog);
    wireSelectionHandlers();
    if (unansweredQueries().length > 0) {
      const approve = document.getElementById('consent-approve');
      approve.disabled = true;
      approve.title = 'Pick a credential for every query first';
      if (!selection.editing) {
        approve.setAttribute('aria-describedby', unansweredQueries().map(qid => 'consent-unanswered-' + qid).join(' '));
      }
    }

    document.getElementById('consent-approve').addEventListener('click', async () => {
      // Validate the transaction code before sending an offer that might only be redeemed
      // once.
      const txCodeField = document.getElementById('offer-tx-code-input');
      if (txCodeField && !txCodeField.value.trim()) {
        txCodeField.classList.add('input-error');
        txCodeField.focus();
        return;
      }
      if (txCodeField) txCodeField.classList.remove('input-error');

      const approveBtn = document.getElementById('consent-approve');
      const denyBtn = document.getElementById('consent-deny');
      submitting = true;
      consentSubmitting = true;
      approveBtn.disabled = true;
      approveBtn.textContent = 'Submitting…';
      expectError();
      denyBtn.disabled = true;

      try {
        const approveBody = approveRequestBody();
        const resp = await fetch(approveURL(req.id, '/approve'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...tabHeaders },
          body: JSON.stringify(approveBody)
        });
        const result = await resp.json();
        // A nested presentation can replace the issuance dialog before approval returns.
        // Do not update the replacement with the earlier result.
        if (consentRequestID !== req.id) return;
        if (!resp.ok) {
          showAPIError('This request could not be answered', result, resp);
          return;
        }
        if (isIssuance) {
          if (result.pending) {
            closeConsentOverlay();
            await loadDeferred();
            await loadLog();
            return;
          }
          if (result.error || (result.status_code && result.status_code >= 400)) {
            showErrorDialog('Credential issuance failed', result.error || ('HTTP ' + result.status_code), result.findings, result.finding_details);
            return;
          }
          closeConsentOverlay();
          await loadCredentials();
          await loadLog();
          return;
        }
        showSubmissionResult(result);
      } catch (e) {
        submitting = false;
        console.error('Approve failed:', e);
        if (consentRequestID !== req.id) return;
        showErrorDialog('Approve request failed', e.message);
      } finally {
        consentSubmitting = false;
      }
    });

    wireErrorChoice();
    wireNotificationChoice();

    document.getElementById('consent-deny').addEventListener('click', async () => {
      // A deny without a body sends the preset error, so a closed choice
      // sends an empty object.
      let denyInit = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' };
      if (sendsError()) {
        const code = errorChoice.code || errorChoice.custom.trim();
        if (!code) {
          const custom = document.getElementById('consent-error-custom');
          custom.classList.add('input-error');
          custom.focus();
          return;
        }
        denyInit = {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ error: code, error_description: errorChoice.description.trim() }),
        };
      }
      consentSubmitting = true;
      try {
        const resp = await fetch(approveURL(req.id, '/deny'), denyInit);
        const result = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          showAPIError('This request could not be denied', result, resp);
          return;
        }
        if (followVerifierRedirect(result)) return;
      } catch (e) {
        showErrorDialog('Deny request failed', e.message);
        return;
      } finally {
        consentSubmitting = false;
      }
      closeConsentOverlay();
      await loadLog();
    });
    }


    // The toggle sits in the button row, so a closed choice costs no height.
    function errorToggleHtml() {
      return '<button type="button" class="link-btn consent-error-toggle" id="consent-error-toggle" aria-expanded="' + errorChoice.open + '" aria-controls="consent-error-fields">' +
        (errorChoice.open ? 'Send no error' : 'Answer with an error') + '</button>';
    }

    function errorFieldsHtml() {
      let html = '';
      if (errorChoice.open) {
        html += '<div class="consent-error-fields" id="consent-error-fields">' +
          '<label class="form-label" for="consent-error-code">Error</label>' +
          '<select class="form-input" id="consent-error-code">' +
          PRESENTATION_ERROR_CODES.map(code =>
            '<option value="' + code + '"' + (errorChoice.code === code ? ' selected' : '') + '>' + code + '</option>').join('') +
          '<option value=""' + (errorChoice.code === '' ? ' selected' : '') + '>Other code</option>' +
          '</select>';
        if (errorChoice.code === '') {
          html += '<label class="form-label" for="consent-error-custom">Code</label>' +
            '<input class="form-input" id="consent-error-custom" autocomplete="off" spellcheck="false" value="' + escHtml(errorChoice.custom) + '">';
        }
        html += '<label class="form-label" for="consent-error-description">Description</label>' +
          '<input class="form-input" id="consent-error-description" autocomplete="off" placeholder="Optional" value="' + escHtml(errorChoice.description) + '">';
        const hints = [];
        if (req.dc_api) hints.push('The Digital Credentials API carries only the error code.');
        if (preset) hints.push('Set by the error override of POST /api/next-error.');
        if (hints.length) html += '<p class="form-hint">' + hints.join(' ') + '</p>';
        html += '</div>';
      }
      return html;
    }

    function notificationToggleHtml() {
      return '<button type="button" class="link-btn consent-error-toggle" id="consent-notification-toggle" aria-expanded="' + notificationChoice.open + '" aria-controls="consent-notification-fields">' +
        (notificationChoice.open ? 'Send credential_accepted' : 'Choose the notification') + '</button>';
    }

    function notificationFieldsHtml() {
      if (!notificationChoice.open) return '';
      const endpoint = req.offer_details && req.offer_details.notification_endpoint;
      let html = '<div class="consent-error-fields" id="consent-notification-fields">' +
        '<label class="form-label" for="consent-notification-event">Tell the issuer</label>' +
        '<select class="form-input" id="consent-notification-event">' +
        NOTIFICATION_EVENTS.map(event =>
          '<option value="' + event + '"' + (notificationChoice.event === event ? ' selected' : '') + '>' + event + '</option>').join('') +
        '</select>' +
        '<label class="form-label" for="consent-notification-description">Description</label>' +
        '<input class="form-input" id="consent-notification-description" autocomplete="off" placeholder="Optional" value="' + escHtml(notificationChoice.description) + '">';
      const hints = [];
      if (notificationDiscards()) hints.push('The wallet receives the credential and does not keep it.');
      if (!endpoint) hints.push('This issuer has no Notification Endpoint, so the wallet sends nothing.');
      if (presetNotification) hints.push('Set by the notification override or the API call.');
      if (hints.length) html += '<p class="form-hint">' + hints.join(' ') + '</p>';
      return html + '</div>';
    }

    function wireNotificationChoice() {
      const toggle = document.getElementById('consent-notification-toggle');
      if (!toggle) return;
      toggle.addEventListener('click', () => { notificationChoice.open = !notificationChoice.open; renderDialog(); });
      const event = document.getElementById('consent-notification-event');
      if (event) event.addEventListener('change', () => { notificationChoice.event = event.value; renderDialog(); });
      const description = document.getElementById('consent-notification-description');
      if (description) description.addEventListener('input', () => { notificationChoice.description = description.value; });
    }

    function wireErrorChoice() {
      const toggle = document.getElementById('consent-error-toggle');
      if (!toggle) return;
      toggle.addEventListener('click', () => { errorChoice.open = !errorChoice.open; renderDialog(); });
      const code = document.getElementById('consent-error-code');
      if (code) code.addEventListener('change', () => { errorChoice.code = code.value; renderDialog(); });
      const custom = document.getElementById('consent-error-custom');
      if (custom) custom.addEventListener('input', () => {
        errorChoice.custom = custom.value;
        custom.classList.remove('input-error');
      });
      const description = document.getElementById('consent-error-description');
      if (description) description.addEventListener('input', () => { errorChoice.description = description.value; });
    }

    // approveRequestBody is the body of POST api/requests/{id}/approve with the
    // dialog's choices. With alternatives the dialog has no claim checkboxes,
    // so the body uses the tracked selection.
    function approveRequestBody() {
      if (isIssuance) {
        const txCodeInput = document.getElementById('offer-tx-code-input');
        const body = txCodeInput ? { tx_code: txCodeInput.value.trim() } : {};
        if (notificationChoice.open) {
          body.notification = { event: notificationChoice.event };
          const description = notificationChoice.description.trim();
          if (description) body.notification.event_description = description;
        } else if (presetNotification) {
          // An approval without a notification sends the preset.
          body.notification = { event: 'credential_accepted' };
        }
        return body;
      }
      const selected = {};
      if (options) {
        activeQueryIds().forEach(qid => {
          activeCandidates(qid).forEach(c => {
            selected[c.credential_id] = selection.claims[c.credential_id].slice();
          });
        });
      } else {
        consentDialog.querySelectorAll('input[type="checkbox"]').forEach(cb => {
          if (cb.checked) {
            const credId = cb.dataset.cred;
            const claim = cb.dataset.claim;
            if (!selected[credId]) selected[credId] = [];
            selected[credId].push(claim);
          }
        });
      }
      const body = { selected_claims: selected };
      if (options) {
        body.picks = {};
        activeQueryIds().forEach(qid => {
          const ids = activeCandidates(qid).map(c => c.credential_id);
          body.picks[qid] = queryById(qid).multiple ? ids : ids[0];
        });
        body.set_choices = selection.setChoices.slice();
        const claimSets = {};
        activeQueryIds().forEach(qid => {
          if (selection.claimSets[qid] !== undefined) claimSets[qid] = selection.claimSets[qid];
        });
        if (Object.keys(claimSets).length > 0) body.claim_sets = claimSets;
      }
      return body;
    }

    // The command answers the newest pending request of this type with the
    // dialog's choices. A later request takes the same choices when it offers
    // the same credentials. ?request= lets a caller without this browser's
    // session answer it.
    eudiDialogs.setCommand(consentDialog, () => {
      const kind = { presentation: 'presentation request', issuance: 'credential offer', issuance_presentation: 'presentation request during issuance' }[req.type] || 'consent request';
      const find = 'REQUEST_ID="${REQUEST_ID:-$(curl -sS ' + eudiDialogs.shellQuote(eudiDialogs.walletURL('api/requests')) +
        " | jq -r '[.[] | select(.type == \"" + req.type + "\")] | sort_by(.created_at) | last | .id // empty')}\"\n" +
        ': "${REQUEST_ID:?no pending ' + kind + '}"';
      // The URL stays in single quotes. Only the variable is spliced in.
      const answer = (action, body) => eudiDialogs.curl('POST', 'api/requests/REQUEST_ID/' + action + '?request=REQUEST_ID', body)
        .replace(/REQUEST_ID/g, "'\"$REQUEST_ID\"'");
      const remote = ['--remote', eudiDialogs.remoteURL()];
      return {
        curl: '# The newest pending ' + kind + '. Set REQUEST_ID to answer another one.\n' + find +
          '\n\n# Approve\n' + answer('approve', approveRequestBody()) +
          '\n\n# Deny\n' + answer('deny'),
        note: (consentAPI ? '' : CONSENT_API_NOTE) + 'The command needs jq. It answers the newest request from an API call, the CLI or a test. Requests opened in a browser are visible only in that browser. To answer this request, set REQUEST_ID=' + req.id + '.',
        cli: '# Approve the newest pending ' + kind + '\n' +
          eudiDialogs.cli('eudi wallet requests approve', [['--type', req.type], ['--body', '-'], remote]) +
          eudiDialogs.heredoc(JSON.stringify(approveRequestBody(), null, 2)) + '\n\n# Deny it\n' +
          eudiDialogs.cli('eudi wallet requests deny', [['--type', req.type], remote]),
        cliNote: (consentAPI ? '' : CONSENT_API_NOTE) + 'Without an id, the command answers the newest request from an API call, the CLI or a test. Requests opened in a browser are visible only in that browser. To answer this request, put its id ' + req.id + ' after approve or deny.',
      };
    });
    renderDialog();
  }

  // Escape text and both quote characters because shared wallet values also appear in
  // attributes.
  function escHtml(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // domID turns a value into an element id. Ids built from data hold only
  // these characters, so an id can't carry markup after the DOM decodes it.
  function domID(value) {
    return String(value).replace(/[^A-Za-z0-9_-]/g, '_');
  }

  // Escape descriptions and link only HTTP or HTTPS URLs. Escape href values to prevent
  // injected attributes.
  function linkifyText(s, idPrefix) {
    let n = 0;
    return escHtml(s).replace(/https?:\/\/[^\s<>"']+/g, function (url) {
      return '<a href="' + pageHref(url) + '" id="' + idPrefix + '-link-' + (n++) + '" target="_blank" rel="noopener">' + url + '</a>';
    });
  }

  // Chrome, Edge and Brave install extensions from the Chrome Web Store. The
  // extension sets eudiDevDigitalCredentials once it is installed.
  function offerChromeWebStore() {
    const chromium = (navigator.userAgentData?.brands || []).some((b) => b.brand === 'Chromium');
    return chromium && !window.eudiDevDigitalCredentials;
  }

  // The public demo news opens once per content version. A consent link
  // never opens the news, so the news can't cover the request.
  const newsOverlay = document.getElementById('news-overlay');
  async function showNews(id) {
    const link = document.getElementById('news-link');
    const open = async () => {
      const resp = await fetch('api/news');
      if (!resp.ok) return;
      const content = document.getElementById('news-content');
      content.innerHTML = (await resp.json()).html;
      content.querySelectorAll('*').forEach((el, i) => { if (!el.id) el.id = 'news-content-' + i; });
      content.querySelectorAll('.chrome-web-store').forEach((el) => { el.hidden = !offerChromeWebStore(); });
      newsOverlay.classList.add('active');
      try { localStorage.setItem('news-seen', id); } catch (e) { /* Storage may be unavailable in private browsing. */ }
    };
    link.hidden = false;
    link.addEventListener('click', (event) => {
      event.preventDefault();
      open();
    });
    let seen = '';
    try { seen = localStorage.getItem('news-seen') || ''; } catch (e) { /* Storage may be unavailable in private browsing. */ }
    if (seen !== id && !openedForRequest && !actingOwner) open();
  }
  document.getElementById('news-close').addEventListener('click', () => {
    newsOverlay.classList.remove('active');
  });

  let demoMode = false;
  // When consentAPI is false, API and CLI snippets cannot answer consent requests.
  let consentAPI = true;
  // protectedParties are registrations that public demo visitors can't
  // change.
  let protectedParties = new Set();
  // Wait for configuration before deciding to open consent automatically. The public demo uses
  // different ownership rules.
  // The server owns the limits and defaults of these fields.
  function applyFormDefaults(defaults) {
    const limit = (id, max) => { const el = document.getElementById(id); if (el && max) el.maxLength = max; };
    limit('issue-display-name', defaults.display_name_max);
    limit('issue-display-description', defaults.display_description_max);
    limit('issue-logo-alt', defaults.display_alt_text_max);
    const fill = (id, value, max) => {
      const el = document.getElementById(id);
      if (!el || !value) return;
      if (!el.value) el.value = value;
      el.placeholder = max ? 'Go duration, at most ' + max : el.placeholder;
    };
    fill('registrar-country', defaults.country);
    fill('registrar-registration-validity', defaults.registration_validity, defaults.registration_validity_max);
    fill('registrar-access-validity', defaults.access_validity, defaults.access_validity_max);
  }

  let publishedBaseURL = '';

  // pageHref turns a URL under the published base URL into a path relative to
  // the page. The published base URL can point to another listener or certificate
  // (ADR-0019). The leading "./" keeps a rest such as "//host" or "javascript:"
  // a path under the page (RFC 3986 §4.2).
  function pageHref(url) {
    if (!publishedBaseURL || !url.startsWith(publishedBaseURL + '/')) return url;
    return './' + url.slice(publishedBaseURL.length + 1);
  }

  async function loadAppConfig() {
    try {
      const resp = await fetch('api/config');
      const config = await resp.json();
      publishedBaseURL = (config.base_url || '').replace(/\/+$/, '');
      if (config.version) window.EUDI_VERSION = config.version;
      window.eudiFooter(config);
      if (config.news_id) {
        showNews(config.news_id);
      }
      if (config.tls_listener === false) {
        // An external TLS terminator does not use the wallet's TLS certificate, so hide
        // that download.
        document.getElementById('tls-row-label').hidden = true;
        document.getElementById('tls-row').hidden = true;
      }
      // --no-builtins leaves the demo pages out. A hint stays visible when the
      // theme sets one of its links.
      ['actions-hint', 'howto-demo-hint', 'howto-extension-demo-hint'].forEach((id) => {
        const hint = document.getElementById(id);
        const links = Array.from(hint.querySelectorAll('a'));
        const shown = links.filter((link) => !config.no_builtins || link.hasAttribute('data-theme-link'));
        links.forEach((link) => { link.hidden = !shown.includes(link); });
        hint.querySelectorAll('.hint-separator').forEach((separator) => { separator.hidden = shown.length < links.length; });
        hint.hidden = shown.length === 0;
      });
      applyFormDefaults(config.form_defaults || {});
      demoMode = !!(config.demo && config.demo.enabled);
      consentAPI = Boolean(config.consent_api);
      protectedParties = new Set(config.protected_relying_parties || []);
      renderAutoAccept(!!config.auto_accept);
      renderConformance(config);
      ['conf-mode-select', 'conf-tls-select', 'conf-haip-input', 'conf-arf-input', 'conf-encrypted-input', 'conf-experimental-input', 'conf-transaction-data-input', 'conf-delegate-sd-jwt-input', 'conf-openid-federation-input', 'conf-vci-version-select', 'conf-key-attestation-select', 'conf-proof-key-select', 'conf-vci-client-id'].forEach((id) => {
        const el = document.getElementById(id);
        if (el && !el.dataset.wired) {
          el.dataset.wired = '1';
          el.addEventListener('change', onConformanceChange);
        }
      });
      const confReset = document.getElementById('conf-reset');
      if (confReset && !confReset.dataset.wired) {
        confReset.dataset.wired = '1';
        confReset.addEventListener('click', resetConformance);
      }
      if (config.demo && config.demo.enabled) {
        demoMode = true;
        const note = document.getElementById('demo-note');
        const schedule = describeReset(config.demo);
        note.textContent = schedule
          ? 'Public demo, resets ' + schedule
          : 'Public demo, shared state';
        const bannerReset = document.getElementById('demo-banner-reset');
        bannerReset.textContent = schedule
          ? 'state resets ' + schedule
          : 'state is shared and never reset automatically';
        note.hidden = false;
        document.querySelectorAll('.issue-signing-field').forEach((el) => { el.hidden = true; });
        document.getElementById('clear-log-btn').hidden = true;
        if (!localStorage.getItem('demo-banner-dismissed')) {
          document.getElementById('demo-banner').hidden = false;
        }
        document.getElementById('demo-banner-dismiss').addEventListener('click', () => {
          localStorage.setItem('demo-banner-dismissed', '1');
          document.getElementById('demo-banner').hidden = true;
        });
        document.getElementById('demo-banner-cli-link').addEventListener('click', (event) => {
          event.preventDefault();
          cliOverlay.classList.add('active');
        });
      }
    } catch (e) {
      // The footer can load without optional server details.
    }
  }

  function renderAutoAccept(enabled) {
    const toggle = document.getElementById('auto-accept-toggle');
    toggle.hidden = demoMode && !enabled;
    toggle.disabled = demoMode;
    toggle.classList.toggle('btn-primary', enabled);
    toggle.setAttribute('aria-pressed', enabled ? 'true' : 'false');
    toggle.dataset.enabled = enabled ? '1' : '0';
    toggle.title = enabled
      ? 'This wallet approves every presentation and offer without asking.'
      : 'This wallet asks for consent before presenting or accepting.';
    if (!demoMode) {
      toggle.title += ' Click to change.';
    }
    if (!toggle.dataset.wired) {
      toggle.dataset.wired = '1';
      toggle.addEventListener('click', async () => {
        if (toggle.disabled) return;
        const next = toggle.dataset.enabled !== '1';
        try {
          const resp = await fetch('api/config/auto-accept', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: next }),
          });
          if (resp.ok) renderAutoAccept(next);
        } catch (e) {
          console.error('Changing auto-accept failed:', e);
        }
      });
    }
  }

  // Conformance settings apply to the wallet process. The public demo displays them without
  // allowing changes.
  let conformanceDefaults = { validation_mode: 'debug', require_haip: false, require_arf: false, require_encrypted_request: false, vci_version: '1.0', key_attestation_level: '', key_attestation_proof_key: 'kid' };

  function effectiveConformance() {
    return {
      mode: conformanceDefaults.validation_mode === 'strict' ? 'strict' : 'debug',
      tls: conformanceDefaults.tls_verify_override == null ? 'auto' : String(conformanceDefaults.tls_verify_override),
      haip: !!conformanceDefaults.require_haip,
      arf: !!conformanceDefaults.require_arf,
      encrypted: !!conformanceDefaults.require_encrypted_request,
      vciVersion: conformanceDefaults.vci_version === '1.1' ? '1.1' : '1.0',
      keyAttestationLevel: conformanceDefaults.key_attestation_level || '',
      proofKey: conformanceDefaults.key_attestation_proof_key || 'kid',
      vciClientID: conformanceDefaults.vci_client_id || '',
    };
  }

  function applyConformanceToControls() {
    const eff = effectiveConformance();
    const mode = document.getElementById('conf-mode-select');
    const tls = document.getElementById('conf-tls-select');
    const haip = document.getElementById('conf-haip-input');
    const arf = document.getElementById('conf-arf-input');
    const enc = document.getElementById('conf-encrypted-input');
    const vci = document.getElementById('conf-vci-version-select');
    const level = document.getElementById('conf-key-attestation-select');
    if (arf) { arf.checked = eff.arf; arf.disabled = demoMode; }
    if (tls) { tls.value = eff.tls; tls.disabled = demoMode; }
    if (mode) { mode.value = eff.mode === 'strict' ? 'strict' : 'debug'; mode.disabled = demoMode; }
    if (haip) { haip.checked = eff.haip; haip.disabled = demoMode; }
    if (enc) { enc.checked = eff.encrypted; enc.disabled = demoMode; }
    const on = experimentalFeatures.filter((setting) => {
      const input = experimentalInput(setting);
      input.checked = !!conformanceDefaults[setting];
      input.disabled = demoMode;
      return input.checked;
    });
    const experimental = document.getElementById('conf-experimental-input');
    experimental.checked = on.length > 0 && on.length === experimentalFeatures.length;
    experimental.indeterminate = on.length > 0 && !experimental.checked;
    experimental.disabled = demoMode;
    document.getElementById('transaction-templates-tag').hidden = !conformanceDefaults.transaction_data;
    if (vci) { vci.value = eff.vciVersion; vci.disabled = demoMode; }
    if (level) { level.dataset.wanted = eff.keyAttestationLevel; level.value = eff.keyAttestationLevel; level.disabled = demoMode; }
    const proofKey = document.getElementById('conf-proof-key-select');
    if (proofKey) { proofKey.value = eff.proofKey; proofKey.disabled = demoMode; }
    const clientID = document.getElementById('conf-vci-client-id');
    if (clientID) { clientID.value = eff.vciClientID; clientID.disabled = demoMode; }
    // The demo cannot change the client ID, so it shows only a fixed one.
    const clientIDRow = document.getElementById('conf-vci-client-id-row');
    if (clientIDRow) clientIDRow.hidden = demoMode && !eff.vciClientID;
    renderConformanceHints();
  }

  const CONFORMANCE_HINTS = {
    'conf-mode': { strict: 'Refuse', debug: 'Warn and continue' },
    'conf-tls': { auto: 'Verify in strict mode only', true: '', false: '' },
  };

  function renderConformanceHints() {
    for (const [id, hints] of Object.entries(CONFORMANCE_HINTS)) {
      const select = document.getElementById(id + '-select');
      const hint = document.getElementById(id + '-hint');
      if (select && hint) hint.textContent = hints[select.value] || '';
    }
  }

  function currentControlValues() {
    const mode = document.getElementById('conf-mode-select');
    const tls = document.getElementById('conf-tls-select');
    const haip = document.getElementById('conf-haip-input');
    const arf = document.getElementById('conf-arf-input');
    const enc = document.getElementById('conf-encrypted-input');
    const vci = document.getElementById('conf-vci-version-select');
    const level = document.getElementById('conf-key-attestation-select');
    const proofKey = document.getElementById('conf-proof-key-select');
    const clientID = document.getElementById('conf-vci-client-id');
    const experimental = {};
    experimentalFeatures.forEach((setting) => {
      experimental[setting] = experimentalInput(setting).checked;
    });
    return Object.assign(experimental, {
      validation_mode: mode ? mode.value : undefined,
      tls_verify_override: !tls || tls.value === 'auto' ? null : tls.value === 'true',
      require_haip: haip ? haip.checked : undefined,
      require_arf: arf ? arf.checked : undefined,
      require_encrypted_request: enc ? enc.checked : undefined,
      vci_version: vci ? vci.value : undefined,
      key_attestation_level: level ? level.value : undefined,
      key_attestation_proof_key: proofKey ? proofKey.value : undefined,
      vci_client_id: clientID ? clientID.value.trim() : undefined,
    });
  }

  async function setServerConformance(values) {
    try {
      const resp = await fetch('api/config/conformance', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(values),
      });
      if (resp.ok) conformanceDefaults = Object.assign({}, conformanceDefaults, await resp.json());
    } catch (e) { /* Keep the selected values if saving fails. */ }
    applyConformanceToControls();
  }

  function onConformanceChange(event) {
    // The ARF builds on HAIP, so turning the ARF checks on turns HAIP on too.
    if (event && event.target && event.target.id === 'conf-arf-input' && event.target.checked) {
      const haip = document.getElementById('conf-haip-input');
      if (haip) haip.checked = true;
    }
    if (event && event.target && event.target.id === 'conf-experimental-input') {
      experimentalFeatures.forEach((setting) => {
        experimentalInput(setting).checked = event.target.checked;
      });
    }
    renderConformanceHints();
    if (demoMode) return;
    setServerConformance(currentControlValues());
  }

  function resetConformance() {
    if (demoMode) return;
    fetch('api/crl/fault', { method: 'DELETE' }).then(loadCRLFault).catch(() => {});
    fetch('api/config/conformance', { method: 'DELETE' })
      .then((r) => (r.ok ? r.json() : null))
      .then((c) => { if (c) conformanceDefaults = Object.assign({}, conformanceDefaults, c); applyConformanceToControls(); })
      .catch(() => { applyConformanceToControls(); });
  }

  const experimentalFeatures = ['transaction_data', 'delegate_sd_jwt', 'openid_federation'];

  function experimentalInput(setting) {
    return document.getElementById('conf-' + setting.replace(/_/g, '-') + '-input');
  }

  function renderConformance(config) {
    conformanceDefaults = config || conformanceDefaults;
    applyConformanceToControls();
    const set = (id, text, state) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = text;
      el.classList.toggle('conf-on', state === 'on');
      el.classList.toggle('conf-off', state === 'off');
    };
    set('conf-transcript', config.session_transcript === 'iso' ? 'ISO 18013-7' : 'OpenID4VP', 'neutral');
    set('conf-format', config.preferred_format || 'None',
      config.preferred_format ? 'neutral' : 'off');
    const intro = document.getElementById('conf-intro');
    if (intro) intro.hidden = !demoMode;
    const reset = document.getElementById('conf-reset');
    if (reset) reset.hidden = demoMode;
    document.getElementById('conf-tab-faults').hidden = demoMode;
  }

  function describeReset(demo) {
    if (demo.reset_daily_at) return 'daily at ' + demo.reset_daily_at;
    const secs = demo.reset_interval_seconds || 0;
    return secs > 0 ? 'every ' + formatInterval(secs) : null;
  }

  function formatInterval(secs) {
    if (secs % 3600 === 0) {
      const h = secs / 3600;
      return h === 1 ? 'hour' : h + ' hours';
    }
    const m = Math.round(secs / 60);
    return m + ' minutes';
  }

  const TRUSTED_LIST_CA = 'trusted-list-ca';
  let trustEntityLists = [];
  // The provider popup lists the entity lists of the latest trust state.
  let trustLoaded = Promise.resolve();

  function trustRemoveButton(id, label, entity) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-danger btn-sm trust-remove';
    button.id = id;
    button.title = 'Remove';
    button.setAttribute('aria-label', 'Remove ' + label);
    button.innerHTML = '&times;';
    button.addEventListener('click', async () => {
      await changeTrust('DELETE', 'api/trust/entities/' + encodeURIComponent(entity), null, document.getElementById('trust-error'));
      document.getElementById('trust-title').focus();
    });
    return button;
  }

  function addedEntityList(id, entities) {
    const list = document.createElement('ul');
    list.className = 'trust-added';
    list.id = id;
    entities.forEach(e => {
      const item = document.createElement('li');
      item.id = 'trust-entity-' + domID(e.id);
      const name = document.createElement('span');
      name.id = item.id + '-name';
      name.textContent = e.name;
      item.append(name, trustRemoveButton(item.id + '-remove', e.name, e.id));
      list.appendChild(item);
    });
    return list;
  }

  // Issuance can add trusted lists, so refresh links when credentials change.
  // The browser blocks a window opened after an await, so it opens first.
  async function openListInDecoder(source) {
    const decoder = window.open('', '_blank');
    try {
      const resp = await fetch(source);
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.error_description || 'The list answered ' + resp.status);
      }
      decoder.location = 'decoder/#credential=' + encodeURIComponent((await resp.text()).trim());
    } catch (e) {
      decoder.close();
      showErrorDialog('Reading the trusted list failed', e.message);
    }
  }

  // A refresh rebuilds the menus, so the copy result is kept by menu.
  const trustListCopyResults = new Map();

  function trustListMenu(prefix, url, source, extra = []) {
    const menu = document.createElement('details');
    menu.className = 'trust-list-menu';
    menu.id = prefix + '-menu';
    menu.innerHTML = '<summary class="btn btn-sm" id="' + prefix + '-menu-toggle" data-testid="trust-list-menu">Actions</summary><div class="trust-list-menu-items" id="' + prefix + '-menu-items"></div>';
    menu.firstElementChild.textContent = trustListCopyResults.get(prefix) || 'Actions';
    // The menu of the last row opens below the scrolled part of the dialog.
    menu.addEventListener('toggle', () => {
      if (menu.open) menu.lastElementChild.scrollIntoView({ block: 'nearest' });
    });
    const addMenuItem = (label, id, run) => {
      const item = document.createElement('button');
      item.type = 'button';
      item.id = prefix + '-' + id;
      item.dataset.testid = 'trust-list-' + id;
      item.textContent = label;
      item.addEventListener('click', () => {
        menu.open = false;
        run();
      });
      menu.lastElementChild.appendChild(item);
    };
    addMenuItem('Copy URL', 'copy', async () => {
      const show = (text) => {
        const toggle = document.getElementById(prefix + '-menu-toggle');
        if (toggle) toggle.textContent = text;
      };
      let result = 'Copied!';
      try {
        await navigator.clipboard.writeText(url);
      } catch (e) {
        result = 'Copy failed';
      }
      trustListCopyResults.set(prefix, result);
      show(result);
      setTimeout(() => {
        trustListCopyResults.delete(prefix);
        show('Actions');
      }, 2000);
    });
    addMenuItem('Open in decoder', 'decode', () => openListInDecoder(source));
    extra.forEach(([label, id, run]) => addMenuItem(label, id, run));
    return menu;
  }

  document.addEventListener('click', (event) => {
    document.querySelectorAll('.trust-list-menu[open]').forEach((menu) => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });

  async function loadTrustLists() {
    const row = document.getElementById('trust-list-links');
    const error = document.getElementById('trust-error');
    let lists = [];
    let state = {};
    try {
      const doc = await (await fetch('api/trustlists')).json();
      lists = (doc && doc.trust_lists) || [];
      state = await registrarRequest('GET', 'api/trust');
    } catch (e) {
      error.textContent = e.message;
    }
    // A refresh would close the open menu.
    if (document.querySelector('.trust-list-menu[open]')) return;
    trustEntityLists = state.entity_lists || [];
    const added = state.entities || [];
    row.querySelectorAll('.trust-items').forEach(el => el.remove());

    const groups = new Map();
    lists.forEach(entry => {
      const category = entry.category || 'Other';
      if (!groups.has(category)) groups.set(category, []);
      groups.get(category).push(entry);
    });

    const list = document.createElement('dl');
    list.className = 'trust-items';
    list.id = 'trust-items';
    const group = (title, slug) => {
      const term = document.createElement('dt');
      term.id = 'trust-group-' + slug;
      term.textContent = title;
      const detail = document.createElement('dd');
      detail.id = 'trust-group-' + slug + '-lists';
      list.append(term, detail);
      return detail;
    };
    [...groups.keys()].sort().forEach(category => {
      const detail = group(category, domID(category.toLowerCase()));
      groups.get(category).forEach(entry => {
        const url = entry.advertised_url || entry.url ||
          (entry.path ? window.location.origin + entry.path : '');
        if (!isWebURL(url)) return;
        const prefix = (entry.file ? 'trust-file-list-' : 'trust-list-') + domID(entry.id || 'list');
        const links = document.createElement('span');
        links.className = 'trust-links';
        links.id = prefix;
        const link = document.createElement('a');
        link.id = prefix + '-link';
        // entry.path is the path of the list on the page origin.
        link.href = entry.path || url;
        link.textContent = entry.id || 'trusted list';
        link.title = url;
        links.appendChild(link);
        if (entry.entityName) {
          const name = document.createElement('span');
          name.className = 'trust-list-name';
          name.id = prefix + '-name';
          name.textContent = entry.entityName;
          links.appendChild(name);
        }
        // The index path already includes the public prefix, so it must not resolve against <base href>.
        const menu = trustListMenu(prefix, url, entry.path || url);
        links.appendChild(menu);
        detail.appendChild(links);
        if (entry.description) {
          const desc = document.createElement('span');
          desc.className = 'trust-item-hint';
          desc.id = prefix + '-hint';
          desc.textContent = entry.description;
          detail.appendChild(desc);
        }
        const mine = added.filter(e => e.list === entry.id);
        if (mine.length > 0) detail.appendChild(addedEntityList(prefix + '-added', mine));
      });
    });

    const operators = added.filter(e => e.list === TRUSTED_LIST_CA);
    const external = state.lists || [];
    if (operators.length > 0 || external.length > 0) {
      const detail = group('External lists', 'external');
      const items = document.createElement('div');
      items.id = 'trust-external-lists';
      external.forEach((l, i) => {
        const prefix = 'trust-external-' + i;
        const row = document.createElement('div');
        row.className = 'trust-links';
        row.id = prefix;
        // Some URLs pass the wallet's check, but the browser refuses them. Every
        // visitor sees this dialog, so such a URL must not break it.
        const web = isWebURL(l.url);
        let address = l.url;
        const link = document.createElement(web ? 'a' : 'span');
        link.id = prefix + '-url';
        link.title = l.url;
        if (web) {
          const target = new URL(l.url);
          link.href = l.url;
          link.target = '_blank';
          link.rel = 'noopener';
          address = target.host + (target.pathname === '/' ? '' : target.pathname) + target.search;
        }
        link.textContent = l.name || address;
        row.appendChild(link);
        const removable = !l.via && !l.configured;
        row.appendChild(trustListMenu(prefix, l.url, 'api/trust/lists/document?url=' + encodeURIComponent(l.url),
          removable ? [['Remove', 'remove', async () => {
            await changeTrust('DELETE', 'api/trust/lists?url=' + encodeURIComponent(l.url), null, document.getElementById('trust-error'));
            document.getElementById('trust-title').focus();
          }]] : []));
        items.appendChild(row);
        if (l.name) {
          const line = document.createElement('span');
          line.className = 'trust-item-hint';
          line.id = prefix + '-location';
          line.textContent = address;
          items.appendChild(line);
        }
        const notes = [];
        if (l.via) notes.push('From ' + l.via + '.');
        else if (l.configured) notes.push('Set with --trusted-list.');
        if (!l.error && l.type && !l.direct) notes.push('Applies only to attestation types linked to this list in the catalogue.');
        if (notes.length > 0) {
          const note = document.createElement('span');
          note.className = 'trust-item-hint';
          note.id = prefix + '-hint';
          note.textContent = notes.join(' ');
          items.appendChild(note);
        }
        if (l.error) {
          const failure = document.createElement('span');
          failure.className = 'trust-list-error';
          failure.id = prefix + '-error';
          failure.textContent = 'Not used: ' + l.error;
          items.appendChild(failure);
        }
      });
      detail.appendChild(items);
      if (operators.length > 0) {
        const label = document.createElement('span');
        label.className = 'trust-item-hint';
        label.id = 'trust-operators-label';
        label.textContent = 'CAs of list operators (trusted-list-ca)';
        detail.append(label, addedEntityList('trust-operators', operators));
      }
    }
    row.appendChild(list);
  }

  async function changeTrust(method, path, body, error) {
    error.textContent = '';
    try {
      await registrarRequest(method, path, body);
      await loadTrustLists();
      return true;
    } catch (e) {
      error.textContent = e.message;
      return false;
    }
  }

  const trustOverlay = document.getElementById('trust-overlay');
  const trustProviderOverlay = document.getElementById('trust-provider-overlay');
  const trustExternalOverlay = document.getElementById('trust-external-overlay');
  function openTrustPopup(popup, focus) {
    popup.querySelector('.form-error').textContent = '';
    trustOverlay.classList.remove('active');
    popup.classList.add('active');
    document.getElementById(focus).focus();
  }
  function closeTrustPopup(popup, opener) {
    popup.classList.remove('active');
    trustOverlay.classList.add('active');
    document.getElementById(opener).focus();
  }
  async function openProviderPopup(list) {
    await trustLoaded;
    const select = document.getElementById('trust-entity-list');
    select.innerHTML = trustEntityLists.map(id => '<option value="' + escHtml(id) + '" id="trust-entity-list-' + domID(id) + '">' +
      escHtml(id === TRUSTED_LIST_CA ? TRUSTED_LIST_CA + ' (CA of a list operator, for external lists)' : id) + '</option>').join('');
    if (list) select.value = list;
    openTrustPopup(trustProviderOverlay, 'trust-entity-list');
  }
  document.getElementById('trust-add-provider').addEventListener('click', () => openProviderPopup());
  document.getElementById('trust-external-add-operator').addEventListener('click', () => {
    trustExternalOverlay.classList.remove('active');
    openProviderPopup(TRUSTED_LIST_CA);
  });
  document.getElementById('trust-add-list').addEventListener('click', () => openTrustPopup(trustExternalOverlay, 'trust-list-url'));
  document.getElementById('trust-provider-cancel').addEventListener('click', () => closeTrustPopup(trustProviderOverlay, 'trust-add-provider'));
  document.getElementById('trust-external-cancel').addEventListener('click', () => closeTrustPopup(trustExternalOverlay, 'trust-add-list'));
  document.getElementById('trust-provider-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const ca = document.getElementById('trust-entity-ca');
    const name = document.getElementById('trust-entity-name');
    if (await changeTrust('POST', 'api/trust/entities', {
      list: document.getElementById('trust-entity-list').value,
      name: name.value.trim(),
      certificates: ca.value,
    }, document.getElementById('trust-provider-error'))) {
      ca.value = '';
      name.value = '';
      closeTrustPopup(trustProviderOverlay, 'trust-add-provider');
    }
  });
  document.getElementById('trust-external-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const input = document.getElementById('trust-list-url');
    if (await changeTrust('POST', 'api/trust/lists', { url: input.value.trim() }, document.getElementById('trust-external-error'))) {
      input.value = '';
      closeTrustPopup(trustExternalOverlay, 'trust-add-list');
    }
  });
  document.getElementById('trust-link').addEventListener('click', (event) => {
    event.preventDefault();
    document.getElementById('trust-error').textContent = '';
    trustLoaded = loadTrustLists();
    trustOverlay.classList.add('active');
    document.getElementById('trust-title').focus();
  });
  document.getElementById('trust-close').addEventListener('click', () => {
    trustOverlay.classList.remove('active');
    document.getElementById('trust-link').focus();
  });

  const registrarValue = id => document.getElementById(id).value.trim();

  async function registrarRequest(method, path, body) {
    const resp = await fetch(path, {
      method: method,
      headers: body ? { 'Content-Type': 'application/json', 'Accept': 'application/json' } : { 'Accept': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const result = resp.status === 204 ? {} : await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(apiErrorText(result, resp));
    return result;
  }

  function wireCopyButton(button, field) {
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(field.value !== undefined ? field.value : field.textContent);
        button.textContent = 'Copied';
        setTimeout(() => { button.textContent = 'Copy'; }, 1200);
      } catch (e) { /* The clipboard API may be unavailable. */ }
    });
  }

  // Element IDs contain the registrar identifier, so tests can find a party by
  // the identifier from the API response.

  // A service provider counts as a verifier even before it has intended uses.
  const SERVICE_PROVIDER_ENTITLEMENT = 'https://uri.etsi.org/19475/Entitlement/Service_Provider';
  function serviceRoles(service) {
    const roles = [];
    if ((service.intendedUses || []).length > 0 || (service.entitlements || []).includes(SERVICE_PROVIDER_ENTITLEMENT)) roles.push('verifier');
    if ((service.providesAttestations || []).length > 0) roles.push('issuer');
    return roles;
  }
  function relyingPartyRoles(rp) {
    const roles = (rp.services || []).flatMap(serviceRoles);
    return ['verifier', 'issuer'].filter(role => roles.includes(role));
  }

  // A provided attestation has a type field. A registered credential has its
  // type in its DCQL meta.
  function registeredCredentialType(credential) {
    const meta = credential.meta || {};
    return credential.type || meta.doctype_value || (meta.vct_values || [])[0] || credential.format;
  }

  function registeredClaims(credential) {
    const type = registeredCredentialType(credential);
    // Show mdoc claims as the dialog expects them: element, or
    // namespace:element.
    return (credential.claims || []).map(c => {
      const path = c.path || [];
      if (credential.format !== FORMATS.MDOC || path.length !== 2) return path.join('.');
      return path[0] === type ? path[1] : path[0] + ':' + path[1];
    });
  }

  function registeredCredentialSummary(credential) {
    const type = registeredCredentialType(credential);
    const claims = registeredClaims(credential);
    return claims.length > 0 ? type + ': ' + claims.join(', ') : type;
  }

  // A registered credential is one line: its type, its format and its number
  // of claims. The claims open on click, so the list stays short for a
  // verifier with many credentials.
  function registeredCredentialItem(credential, id) {
    const type = registeredCredentialType(credential);
    const claims = registeredClaims(credential).join(', ');
    const count = (credential.claims || []).length;
    const head = '<span class="registrar-credential-type" id="' + id + '-type">' + escHtml(type) + '</span>' +
      '<span class="registrar-credential-meta" id="' + id + '-meta">' + escHtml(credential.format || '') +
      (count > 0 ? ' · ' + count + (count === 1 ? ' claim' : ' claims') : '') + '</span>';
    if (count === 0) return '<li id="' + id + '">' + head + '</li>';
    return '<li id="' + id + '"><details id="' + id + '-details"><summary id="' + id + '-summary">' + head + '</summary>' +
      '<div class="registrar-credential-claims" id="' + id + '-claims">' + escHtml(claims) + '</div></details></li>';
  }

  function registeredCredentialList(credentials, listID, itemID) {
    return '<ul class="registrar-use-credentials" id="' + listID + '">' +
      credentials.map((c, i) => registeredCredentialItem(c, itemID + '-' + i)).join('') +
      '</ul>';
  }

  const registrarPartiesOverlay = document.getElementById('registrar-parties-overlay');
  const registrarPartyList = document.getElementById('registrar-party-list');

  // Each intended use shows the status of its registration certificates like a
  // credential card: no certificate yet, active, or revoked on the registrar's
  // status list.
  let registrarStatuses = [];
  // The registrar keeps the current certificate, so its value comes from the
  // status list entries.
  function storedInfo(identifier, matches, field) {
    const current = registrarStatuses.filter(s => s.identifier === identifier && matches(s) && !s.superseded && s[field]);
    return current.length > 0 ? current[current.length - 1][field] : undefined;
  }
  // A superseded certificate was revoked for good, and its reason says what
  // changed. Only a new certificate helps then.
  function certificateStatus(entries) {
    if (entries.length === 0) return { status: 'none' };
    const current = entries.filter(s => !s.superseded);
    if (current.length === 0) {
      const reason = entries[entries.length - 1].reason;
      return { status: reason === 'expired' ? 'expired' : 'outdated', reason: reason };
    }
    if (current.every(s => s.expires && s.expires * 1000 < Date.now())) return { status: 'expired' };
    return { status: current.some(s => !s.revoked) ? 'active' : 'revoked' };
  }
  function intendedUseStatus(identifier, intendedUse) {
    return certificateStatus(registrarStatuses.filter(s => s.identifier === identifier && s.intendedUse === intendedUse));
  }
  // A provider certificate covers a service and has no intended use (ARF
  // RPRC_13).
  function providerStatus(identifier, serviceIdentifier) {
    return certificateStatus(registrarStatuses.filter(s => s.identifier === identifier && !s.intendedUse && (s.service || '') === serviceIdentifier));
  }
  const entitlementLabel = (uri) => {
    const category = categories.find(c => c.entitlement === uri);
    return category ? category.label + ' provider' : '';
  };
  // kind is use for a verifier registration certificate and provider for an
  // issuer one.
  function statusBadge(kind, { status, reason }) {
    const subject = kind === 'use' ? 'intended use' : 'service';
    switch (status) {
      case 'none': return ['status-none ico-circle', 'No certificate', 'No registration certificate for this ' + subject + '.'];
      case 'active': return ['status-active ico-dot', 'Active', 'Not revoked.'];
      case 'revoked': return ['status-revoked ico-block', 'Revoked', 'Revoked on the registrar\'s status list.'];
      case 'expired': return ['status-revoked ico-block', 'Expired', 'Expired. Issue a new one.'];
    }
    const changed = {
      entitlements: 'Entitlements changed',
      attestations: 'Attestation types changed',
    }[reason] || 'Registered details changed';
    return ['status-revoked ico-block', 'Revoked', changed + '. Revoked for good. Issue a new one.'];
  }
  // Revoking or activating applies to a certificate that is still current.
  const revocable = (status) => status === 'active' || status === 'revoked';

  // The list re-renders after an action and replaces the clicked button. The
  // next render focuses the element with its ID, or the dialog title when the
  // action removed it.
  let registrarFocusID = null;
  async function registrarAction(button, action) {
    const error = document.getElementById(registrarDetail ? 'registrar-cert-error' : 'registrar-parties-error');
    error.textContent = '';
    button.disabled = true;
    try {
      await action();
      registrarFocusID = button.id;
      await loadRegistrarParties();
    } catch (e) {
      registrarFocusID = null;
      error.textContent = e.message;
      button.disabled = false;
      button.focus();
    }
  }

  function relyingPartySearchText(rp) {
    const parts = [rp.tradeName].concat((rp.legalPerson || {}).legalName || [], (rp.identifier || []).map(id => id.identifier));
    (rp.services || []).forEach(service => {
      parts.push(service.serviceTradeName);
      (service.providesAttestations || []).forEach(a => parts.push(registeredCredentialSummary(a)));
      (service.intendedUses || []).forEach(use => {
        (use.purpose || []).forEach(p => parts.push(p.content));
        (use.credentials || []).forEach(c => parts.push(registeredCredentialSummary(c)));
      });
    });
    return parts.filter(Boolean).join('\n').toLowerCase();
  }

  // The register holds at most a few hundred relying parties, so the dialog
  // loads them once and searches and pages them here. The TS05 search API has
  // no free-text parameter.
  const REGISTRAR_PAGE_SIZE = 10;
  let registrarPage = 0;
  const registrarSearch = document.getElementById('registrar-search');

  // The newest registrations come first. Each entry keeps its search text, so
  // typing does not rebuild it.
  let registrarEntries = [];
  function registrarEntriesInRole() {
    const filter = document.querySelector('input[name="registrar-filter"]:checked').value;
    return registrarEntries.filter(entry => filter === 'all' || relyingPartyRoles(entry.rp).includes(filter));
  }

  function renderRegistrarSuggestions() {
    const suggestions = new Set();
    registrarEntriesInRole().forEach(({ rp }) => {
      if (rp.tradeName) suggestions.add(rp.tradeName);
      (rp.identifier || []).forEach(id => suggestions.add(id.identifier));
    });
    const datalist = document.getElementById('registrar-search-suggestions');
    datalist.innerHTML = '';
    Array.from(suggestions).sort().forEach(value => datalist.appendChild(new Option(value, value)));
  }

  function providerRow(identifier, prefix, service) {
    const servicePrefix = prefix + '-service-' + domID(service.serviceIdentifier || 'default');
    const certStatus = providerStatus(identifier, service.serviceIdentifier || '');
    const status = certStatus.status;
    const issuerInfo = storedInfo(identifier, s => !s.intendedUse && (s.service || '') === (service.serviceIdentifier || ''), 'issuerInfo');
    const entitlements = (service.entitlements || []).map(entitlementLabel).filter(Boolean);
    const row = document.createElement('div');
    row.className = 'registrar-use';
    row.id = servicePrefix;
    row.dataset.status = status;
    const [badgeClass, badgeText, badgeTitle] = statusBadge('provider', certStatus);
    const badge = '<span class="status-badge ' + badgeClass + '" id="' + servicePrefix + '-status" title="' + escHtml(badgeTitle) + '">' + badgeText + '</span>';
    const actions = protectedParties.has(identifier) ? '' : '<span class="registrar-use-actions" id="' + servicePrefix + '-actions">' +
      '<button type="button" class="btn btn-sm" id="' + servicePrefix + '-issue" title="' +
        (status === 'active' ? 'Issues a new certificate and revokes the old one.' : 'Issues a registration certificate.') +
        '">' + (status === 'none' ? 'Issue certificate' : 'Issue new certificate') + '</button>' +
      (!revocable(status) ? '' : '<button type="button" class="btn btn-sm" id="' + servicePrefix + '-revoke" title="' +
        (status === 'revoked' ? 'Makes the certificate valid.' : 'Revokes the certificate on the status list.') +
        '">' + (status === 'revoked' ? 'Activate' : 'Revoke') + '</button>') +
      '<button type="button" class="btn btn-sm" id="' + servicePrefix + '-edit">Edit attestation types</button>' +
      '<button type="button" class="btn btn-danger btn-sm" id="' + servicePrefix + '-delete" title="Removes it from the registration and revokes it.">Delete</button>' +
    '</span>';
    row.innerHTML =
      '<div class="registrar-use-kind" id="' + servicePrefix + '-kind" title="Entitles the issuer to the attestation types below (ETSI TS 119 475). Published in issuer_info.">Issuer registration certificate</div>' +
      '<div class="registrar-use-head" id="' + servicePrefix + '-head">' +
        '<span class="registrar-use-purpose" id="' + servicePrefix + '-entitlement">' + escHtml(entitlements.join(', ') || 'Attestation provider') + '</span>' +
        actions +
      '</div>' +
      '<div class="cred-pills registrar-pills" id="' + servicePrefix + '-pills">' + badge + '</div>' +
      registeredCredentialList(service.providesAttestations || [], servicePrefix + '-attestations', servicePrefix + '-attestation') +
      (issuerInfo === undefined ? '' :
        '<div class="registrar-use-result" id="' + servicePrefix + '-result">' +
          '<div class="registrar-result-head" id="' + servicePrefix + '-result-head">' +
            '<label class="consent-purpose-label" id="' + servicePrefix + '-issuer-info-label" for="' + servicePrefix + '-issuer-info">issuer_info</label>' +
            '<button type="button" class="btn btn-sm" id="' + servicePrefix + '-copy">Copy</button>' +
          '</div>' +
          '<textarea class="form-input form-textarea" id="' + servicePrefix + '-issuer-info" readonly></textarea>' +
        '</div>');
    if (issuerInfo !== undefined) {
      const field = row.querySelector('textarea');
      field.value = issuerInfo;
      wireCopyButton(row.querySelector('#' + servicePrefix + '-copy'), field);
    }
    const editTypes = row.querySelector('#' + servicePrefix + '-edit');
    if (editTypes) editTypes.addEventListener('click', () => {
      const entry = registrarEntries.find(e => ((e.rp.identifier || [])[0] || {}).identifier === identifier);
      if (!entry) return;
      registrarDetail = null;
      registrarCertOverlay.classList.remove('active');
      openRegistrarDialog(entry.rp, true, 'issuer', service);
    });
    const removeService = row.querySelector('#' + servicePrefix + '-delete');
    if (removeService) removeService.addEventListener('click', () => removeRegistrationCertificate(removeService, { identifier: identifier, service: service.serviceIdentifier || '' }));
    const issue = row.querySelector('#' + servicePrefix + '-issue');
    if (issue) {
      issue.addEventListener('click', () => registrarAction(issue, async () => {
        await registrarRequest('POST', 'api/registrar/registration-certificates', {
          identifier: identifier,
          serviceIdentifier: service.serviceIdentifier || '',
        });
      }));
    }
    const toggle = row.querySelector('#' + servicePrefix + '-revoke');
    if (toggle) {
      toggle.addEventListener('click', () => registrarAction(toggle, () => registrarRequest('POST', 'api/registrar/registration-certificates/status', {
        identifier: identifier,
        serviceIdentifier: service.serviceIdentifier || '',
        revoked: status !== 'revoked',
      })));
    }
    return row;
  }

  // useRow shows one intended use with its certificate and actions.
  function useRow(identifier, prefix, service, use) {
    const usePrefix = prefix + '-use-' + domID(use.intendedUseIdentifier);
    const certStatus = intendedUseStatus(identifier, use.intendedUseIdentifier);
    const status = certStatus.status;
    const [badgeClass, badgeText, badgeTitle] = statusBadge('use', certStatus);
    const verifierInfo = storedInfo(identifier, s => s.intendedUse === use.intendedUseIdentifier, 'verifierInfo');
    const row = document.createElement('div');
    row.className = 'registrar-use';
    row.id = usePrefix;
    row.dataset.status = status;
    row.innerHTML =
      '<div class="registrar-use-kind" id="' + usePrefix + '-kind" title="Credentials and claims for one purpose (ETSI TS 119 475). Sent in verifier_info.">Verifier registration certificate</div>' +
      '<div class="registrar-use-head" id="' + usePrefix + '-head">' +
        '<span class="registrar-use-purpose" id="' + usePrefix + '-purpose">' + escHtml(((use.purpose || [])[0] || {}).content || use.intendedUseIdentifier) + '</span>' +
        (protectedParties.has(identifier) ? '' : '<span class="registrar-use-actions" id="' + usePrefix + '-actions">' +
          '<button type="button" class="btn btn-sm" id="' + usePrefix + '-issue" title="' +
            { none: 'Issues a registration certificate.',
              active: 'Issues a new certificate and revokes the old one.',
              revoked: 'Issues a new certificate.',
              outdated: 'Issues a certificate for the changed details.',
              expired: 'Issues a new certificate.' }[status] +
            '">' + (status === 'none' ? 'Issue certificate' : 'Issue new certificate') + '</button>' +
          (!revocable(status) ? '' : '<button type="button" class="btn btn-sm" id="' + usePrefix + '-revoke" title="' +
            (status === 'revoked' ? 'Makes the certificate valid.' : 'Revokes the certificate on the status list.') +
            '">' + (status === 'revoked' ? 'Activate' : 'Revoke') + '</button>') +
          '<button type="button" class="btn btn-danger btn-sm" id="' + usePrefix + '-delete" title="Removes the intended use from the registration and revokes its certificates.">Delete</button>' +
        '</span>') +
      '</div>' +
      '<div class="cred-pills registrar-pills" id="' + usePrefix + '-pills">' +
        '<span class="status-badge ' + badgeClass + '" id="' + usePrefix + '-status" title="' + escHtml(badgeTitle) + '">' + badgeText + '</span>' +
      '</div>' +
      registeredCredentialList(use.credentials || [], usePrefix + '-credentials', usePrefix + '-credential') +
      (verifierInfo === undefined ? '' :
        '<div class="registrar-use-result" id="' + usePrefix + '-result">' +
          '<div class="registrar-result-head" id="' + usePrefix + '-result-head">' +
            '<label class="consent-purpose-label" id="' + usePrefix + '-verifier-info-label" for="' + usePrefix + '-verifier-info">verifier_info</label>' +
            '<button type="button" class="btn btn-sm" id="' + usePrefix + '-copy">Copy</button>' +
          '</div>' +
          '<textarea class="form-input form-textarea" id="' + usePrefix + '-verifier-info" readonly></textarea>' +
        '</div>');
    if (verifierInfo !== undefined) {
      const field = row.querySelector('textarea');
      field.value = verifierInfo;
      wireCopyButton(row.querySelector('#' + usePrefix + '-copy'), field);
    }
    const issue = row.querySelector('#' + usePrefix + '-issue');
    if (issue) issue.addEventListener('click', () => registrarAction(issue, async () => {
      await registrarRequest('POST', 'api/registrar/registration-certificates', {
        identifier: identifier,
        serviceIdentifier: service.serviceIdentifier || '',
        intendedUseIdentifier: use.intendedUseIdentifier,
      });
    }));
    const toggle = row.querySelector('#' + usePrefix + '-revoke');
    if (toggle) {
      toggle.addEventListener('click', () => registrarAction(toggle, () => registrarRequest('POST', 'api/registrar/registration-certificates/status', {
        identifier: identifier,
        intendedUseIdentifier: use.intendedUseIdentifier,
        revoked: status !== 'revoked',
      })));
    }
    const removeUse = row.querySelector('#' + usePrefix + '-delete');
    if (removeUse) removeUse.addEventListener('click', () => removeRegistrationCertificate(removeUse, { identifier: identifier, use: use.intendedUseIdentifier }));
    return row;
  }

  const registrarCertOverlay = document.getElementById('registrar-cert-overlay');
  let registrarDetail = null;
  const providerEntitlements = () => new Set(categories.map(c => c.entitlement).filter(Boolean));
  const withoutProviderEntitlements = (entitlements) => (entitlements || []).filter(e => !providerEntitlements().has(e));
  // Deleting a registration certificate removes what it certifies from the
  // registration: an intended use, or the attestation types of a service. The
  // registrar revokes the certificates of the removed content.
  function removeRegistrationCertificate(button, detail) {
    return registrarAction(button, async () => {
      const entry = registrarEntries.find(e => ((e.rp.identifier || [])[0] || {}).identifier === detail.identifier);
      if (!entry) return;
      const updated = JSON.parse(JSON.stringify(entry.rp));
      (updated.services || []).forEach(service => {
        if (detail.use) {
          service.intendedUses = (service.intendedUses || []).filter(u => u.intendedUseIdentifier !== detail.use);
        } else if ((service.serviceIdentifier || '') === detail.service) {
          service.providesAttestations = [];
          service.entitlements = withoutProviderEntitlements(service.entitlements);
        }
      });
      await registrarRequest('PUT', 'api/registrar/wrp', updated);
      if (registrarDetail) {
        registrarDetail = null;
        registrarCertOverlay.classList.remove('active');
        registrarPartiesOverlay.classList.add('active');
      }
      registrarFocusID = 'registrar-party-' + domID(detail.identifier) + '-add-use';
    });
  }

  function certSummary(rowPrefix, kind, title, badge, detail) {
    const [badgeClass, badgeText, badgeTitle] = badge;
    const line = document.createElement('div');
    line.className = 'registrar-cert-line';
    line.id = rowPrefix + '-summary';
    line.innerHTML =
      '<span class="registrar-use-kind" id="' + rowPrefix + '-summary-kind">' + kind + '</span>' +
      '<span class="registrar-cert-title" id="' + rowPrefix + '-summary-title">' + escHtml(title) + '</span>' +
      '<span class="status-badge ' + badgeClass + '" id="' + rowPrefix + '-summary-status" title="' + escHtml(badgeTitle) + '">' + badgeText + '</span>' +
      '<span class="registrar-cert-actions">' +
        '<button type="button" class="btn btn-sm" id="' + rowPrefix + '-details">Details</button>' +
        (protectedParties.has(detail.identifier) ? '' : '<button type="button" class="btn btn-danger btn-sm" id="' + rowPrefix + '-summary-delete" title="Removes it from the registration and revokes it.">Delete</button>') +
      '</span>';
    const removeButton = line.querySelector('#' + rowPrefix + '-summary-delete');
    if (removeButton) removeButton.addEventListener('click', () => removeRegistrationCertificate(removeButton, detail));
    line.querySelector('#' + rowPrefix + '-details').addEventListener('click', () => {
      registrarDetail = Object.assign({ opener: rowPrefix + '-details' }, detail);
      registrarPartiesOverlay.classList.remove('active');
      document.getElementById('registrar-cert-error').textContent = '';
      renderRegistrarDetail();
      registrarCertOverlay.classList.add('active');
      document.getElementById('registrar-cert-title').focus();
    });
    return line;
  }
  function renderRegistrarDetail() {
    if (!registrarDetail) return;
    const body = document.getElementById('registrar-cert-body');
    body.innerHTML = '';
    const entry = registrarEntries.find(e => ((e.rp.identifier || [])[0] || {}).identifier === registrarDetail.identifier);
    const rp = entry && entry.rp;
    const prefix = 'registrar-party-' + domID(registrarDetail.identifier);
    let row = null;
    (rp ? rp.services || [] : []).forEach(service => {
      if (registrarDetail.use) {
        const use = (service.intendedUses || []).find(u => u.intendedUseIdentifier === registrarDetail.use);
        if (use) row = useRow(registrarDetail.identifier, prefix, service, use);
      } else if ((service.serviceIdentifier || '') === registrarDetail.service && (service.providesAttestations || []).length > 0) {
        row = providerRow(registrarDetail.identifier, prefix, service);
      }
    });
    document.getElementById('registrar-cert-title').textContent = registrarDetail.use ? 'Verifier registration certificate' : 'Issuer registration certificate';
    document.getElementById('registrar-cert-party').textContent = rp ? (rp.tradeName || '') + ' · ' + registrarDetail.identifier : '';
    if (row) body.appendChild(row);
  }
  document.getElementById('registrar-cert-close').addEventListener('click', () => {
    const opener = registrarDetail && registrarDetail.opener;
    registrarDetail = null;
    registrarCertOverlay.classList.remove('active');
    registrarPartiesOverlay.classList.add('active');
    const button = opener && document.getElementById(opener);
    (button || document.querySelector('input[name="registrar-filter"]:checked')).focus();
  });

  function renderRegistrarParties() {
    const filter = document.querySelector('input[name="registrar-filter"]:checked').value;
    const query = registrarSearch.value.trim().toLowerCase();
    registrarPartyList.innerHTML = '';
    const inRole = registrarEntriesInRole();
    const matching = query ? inRole.filter(entry => entry.text.includes(query)) : inRole;
    const pages = Math.max(1, Math.ceil(matching.length / REGISTRAR_PAGE_SIZE));
    registrarPage = Math.min(registrarPage, pages - 1);
    const shown = matching.slice(registrarPage * REGISTRAR_PAGE_SIZE, (registrarPage + 1) * REGISTRAR_PAGE_SIZE);
    shown.forEach(({ rp }) => {
      const identifier = (rp.identifier || [])[0] ? rp.identifier[0].identifier : '';
      const prefix = 'registrar-party-' + domID(identifier);
      const locked = protectedParties.has(identifier);
      const card = document.createElement('div');
      card.className = 'registrar-party';
      card.id = prefix;
      card.dataset.identifier = identifier;
      card.innerHTML =
        '<div class="registrar-party-head" id="' + prefix + '-head">' +
          '<span class="registrar-party-name" id="' + prefix + '-name">' + escHtml(rp.tradeName || '') + '</span>' +
          (locked ? '' : '<span class="registrar-party-actions" id="' + prefix + '-actions">' +
            '<button type="button" class="btn btn-danger btn-sm" id="' + prefix + '-delete">Delete</button>' +
          '</span>') +
        '</div>' +
        '<div class="cred-pills registrar-pills" id="' + prefix + '-pills">' +
          relyingPartyRoles(rp).map(role =>
            '<span class="status-badge status-role-' + role + '" id="' + prefix + '-role-' + role + '">' +
            (role === 'verifier' ? 'Verifier' : 'Issuer') + '</span>').join('') +
          (locked ? '<span class="status-badge status-none" id="' + prefix + '-protected" title="Visitors of the public demo share this registration and can\'t change it.">' + LOCK_SVG + 'Protected</span>' : '') +
          '<code class="registrar-party-identifier" id="' + prefix + '-identifier">' + escHtml(identifier) + '</code>' +
        '</div>';
      // Both roles belong to one registration (CIR (EU) 2025/848 Annex I).
      const services = rp.services || [];
      services.filter(service => (service.providesAttestations || []).length > 0).forEach(service => {
        const entitlements = (service.entitlements || []).map(entitlementLabel).filter(Boolean);
        card.appendChild(certSummary(prefix + '-service-' + domID(service.serviceIdentifier || 'default'), 'Issuer registration certificate',
          entitlements.join(', ') || 'Attestation provider',
          statusBadge('provider', providerStatus(identifier, service.serviceIdentifier || '')),
          { identifier: identifier, service: service.serviceIdentifier || '' }));
      });
      services.forEach(service => {
        (service.intendedUses || []).forEach(use => {
          const usePrefix = prefix + '-use-' + domID(use.intendedUseIdentifier);
          card.appendChild(certSummary(usePrefix, 'Verifier registration certificate',
            ((use.purpose || [])[0] || {}).content || use.intendedUseIdentifier,
            statusBadge('use', intendedUseStatus(identifier, use.intendedUseIdentifier)),
            { identifier: identifier, use: use.intendedUseIdentifier }));
        });
      });
      const addRow = document.createElement('div');
      addRow.className = 'registrar-add-row';
      addRow.id = prefix + '-add';
      const addButton = (suffix, text, title, role) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm';
        button.id = prefix + suffix;
        button.title = title;
        button.textContent = text;
        button.addEventListener('click', () => {
          registrarPartiesOverlay.classList.remove('active');
          openRegistrarDialog(rp, true, role);
        });
        addRow.appendChild(button);
      };
      if (!locked) {
        addButton('-add-use', '+ Add verifier registration certificate',
          'Registers another purpose and issues its certificate.', 'verifier');
        if (!services.some(service => (service.providesAttestations || []).length > 0)) {
          addButton('-add-issuer', '+ Add issuer registration certificate',
            'Registers which attestation types this party may issue.', 'issuer');
        }
      }
      // Issuing an access certificate doesn't change the registration, so
      // protected parties offer it too.
      services.forEach(service => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm';
        button.id = prefix + '-service-' + domID(service.serviceIdentifier || 'default') + '-access';
        button.title = 'Signs an access certificate for your key.';
        button.textContent = services.length > 1 ? 'Issue access certificate for ' + serviceLabelOf(rp, service) : 'Issue access certificate';
        button.addEventListener('click', () => {
          registrarPartiesOverlay.classList.remove('active');
          openRegistrarDialog(rp, true, serviceRoles(service).includes('issuer') && !serviceRoles(service).includes('verifier') ? 'issuer' : 'verifier', null, service);
        });
        addRow.appendChild(button);
      });
      if (addRow.children.length > 0) card.appendChild(addRow);
      const remove = card.querySelector('#' + prefix + '-delete');
      if (remove) {
        remove.addEventListener('click', () =>
          registrarAction(remove, async () => {
            await registrarRequest('DELETE', 'api/registrar/wrp/' + encodeURIComponent(identifier));
          }));
      }
      registrarPartyList.appendChild(card);
    });
    const empty = document.getElementById('registrar-party-empty');
    empty.textContent = query
      ? 'No relying party matches "' + registrarSearch.value.trim() + '".'
      : { all: 'No relying parties yet.', verifier: 'No verifiers yet.', issuer: 'No issuers yet.' }[filter];
    empty.hidden = shown.length > 0;

    document.getElementById('registrar-pager').hidden = pages < 2;
    document.getElementById('registrar-page-info').textContent = 'Page ' + (registrarPage + 1) + ' of ' + pages +
      ' · ' + matching.length + (matching.length === 1 ? ' relying party' : ' relying parties');
    const prev = document.getElementById('registrar-page-prev');
    const next = document.getElementById('registrar-page-next');
    prev.disabled = registrarPage === 0;
    next.disabled = registrarPage >= pages - 1;
    // A disabled button loses the focus, so the other pager button takes it.
    if (document.activeElement === prev && prev.disabled) next.focus();
    if (document.activeElement === next && next.disabled) prev.focus();
    renderRegistrarDetail();
    if (registrarFocusID) {
      (document.getElementById(registrarFocusID) || document.getElementById(registrarDetail ? 'registrar-cert-title' : 'registrar-parties-title')).focus();
      registrarFocusID = null;
    }
  }

  // Opening the list while an action reloads it starts two loads. Only the
  // latest one renders.
  let registrarLoad = 0;
  // The registrar caps the page size, so the list follows the cursor.
  async function registrarRecords() {
    const data = [];
    let cursor = '';
    do {
      const page = await registrarRequest('GET', 'api/registrar/wrp' + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''));
      data.push(...(page.data || []));
      cursor = (page.pagination && page.pagination.next_cursor) || '';
    } while (cursor);
    return { data: data };
  }

  async function loadRegistrarParties() {
    const error = document.getElementById('registrar-parties-error');
    const load = ++registrarLoad;
    try {
      const [records, statuses] = await Promise.all([
        registrarRecords(),
        registrarRequest('GET', 'api/registrar/registration-certificates'),
      ]);
      if (load !== registrarLoad) return;
      registrarEntries = (records.data || []).map(rp => ({ rp: rp, text: relyingPartySearchText(rp) })).reverse();
      registrarStatuses = statuses || [];
    } catch (e) {
      // On an error the list keeps showing the previous result.
      if (load === registrarLoad) error.textContent = e.message;
      return;
    }
    renderRegistrarSuggestions();
    renderRegistrarParties();
  }

  document.querySelectorAll('input[name="registrar-filter"]').forEach(input => {
    input.addEventListener('change', () => {
      registrarPage = 0;
      renderRegistrarSuggestions();
      renderRegistrarParties();
    });
  });
  registrarSearch.addEventListener('input', () => {
    registrarPage = 0;
    renderRegistrarParties();
  });
  document.getElementById('registrar-page-prev').addEventListener('click', () => {
    registrarPage--;
    renderRegistrarParties();
  });
  document.getElementById('registrar-page-next').addEventListener('click', () => {
    registrarPage++;
    renderRegistrarParties();
  });
  // Closing a registrar dialog returns focus to the menu that opened it.
  // On a phone the menu is collapsed by then, so its toggle takes the focus.
  function focusRegistrarOpener() {
    const toggle = document.getElementById('registrar-menu-toggle');
    (toggle.offsetParent ? toggle : document.getElementById('header-menu-toggle')).focus();
  }
  function openRegistrarParties() {
    document.getElementById('registrar-parties-error').textContent = '';
    registrarPartiesOverlay.classList.add('active');
    document.querySelector('input[name="registrar-filter"]:checked').focus();
    loadRegistrarParties();
  }
  document.getElementById('registrar-parties-link').addEventListener('click', (event) => {
    event.preventDefault();
    registrarSearch.value = '';
    registrarPage = 0;
    openRegistrarParties();
  });
  document.getElementById('registrar-parties-close').addEventListener('click', () => {
    registrarPartiesOverlay.classList.remove('active');
    focusRegistrarOpener();
  });
  document.getElementById('registrar-parties-register').addEventListener('click', () => {
    registrarPartiesOverlay.classList.remove('active');
    openRegistrarDialog(null, true);
  });
  document.getElementById('registrar-parties-register-issuer').addEventListener('click', () => {
    registrarPartiesOverlay.classList.remove('active');
    openRegistrarDialog(null, true, 'issuer');
  });

  // The registrar dialogs are modal: Escape closes them and Tab stays inside.
  // Escape presses closeButton. For a dialog that creates its buttons anew,
  // closeButton is a function that returns the current one.
  function makeModal(overlay, closeButton) {
    const closer = typeof closeButton === 'function' ? closeButton : () => closeButton;
    overlay.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        const close = closer();
        if (!close) return;
        event.preventDefault();
        close.click();
        return;
      }
      if (event.key !== 'Tab') return;
      const focusable = Array.from(overlay.querySelectorAll('button, input, select, textarea, a[href], summary'))
        .filter(el => !el.disabled && el.offsetParent !== null && !(el.type === 'radio' && !el.checked));
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    });
  }
  makeModal(registrarPartiesOverlay, document.getElementById('registrar-parties-close'));
  makeModal(document.getElementById('registrar-cert-overlay'), document.getElementById('registrar-cert-close'));
  makeModal(document.getElementById('registrar-overlay'), document.getElementById('registrar-close'));
  makeModal(trustOverlay, document.getElementById('trust-close'));
  makeModal(trustProviderOverlay, document.getElementById('trust-provider-cancel'));
  makeModal(trustExternalOverlay, document.getElementById('trust-external-cancel'));
  // Escape dismisses an error or a result. A consent request needs an explicit
  // answer.
  makeModal(consentOverlay, () => document.getElementById('error-dismiss') || document.getElementById('result-dismiss'));

  const registrarOverlay = document.getElementById('registrar-overlay');
  const registrarSubmit = document.getElementById('registrar-submit');
  // registrarTarget is the relying party that gets a new intended use, or null
  // when the dialog registers a new verifier.
  let registrarTarget = null;
  // registrarFromList is true when the dialog was opened from the relying
  // parties list, so Close returns there.
  let registrarFromList = false;
  // registrarMode is verifier or issuer. A verifier registers an intended use,
  // an issuer its attestation types.
  let registrarMode = 'verifier';
  function showRegistered(done) {
    registrarSubmit.classList.toggle('registrar-registered', done);
    if (registrarAccessService) {
      registrarSubmit.textContent = done ? '\u2713 Issued' : 'Issue access certificate';
    } else if (registrarEditService) {
      registrarSubmit.textContent = done ? '\u2713 Saved' : 'Save and issue certificate';
    } else if (registrarTarget) {
      registrarSubmit.textContent = done ? '\u2713 Added' : 'Add certificate';
    } else {
      registrarSubmit.textContent = done ? '\u2713 Registered' : (registrarMode === 'issuer' ? 'Register issuer' : 'Register verifier');
    }
    registrarSubmit.disabled = done;
  }
  // After an edit the form needs a new registration, so the old result is
  // hidden.
  function registrarFormEdited(event) {
    if (event.target.closest('#registrar-result')) return;
    event.target.removeAttribute('aria-invalid');
    showRegistered(false);
    document.getElementById('registrar-result').hidden = true;
  }
  const registrarForm = document.getElementById('registrar-form');
  registrarForm.addEventListener('input', registrarFormEdited);
  registrarForm.addEventListener('change', registrarFormEdited);
  registrarForm.addEventListener('click', (event) => {
    if (event.target.closest('#registrar-add-credential, #registrar-add-attestation, [data-field="remove"]')) registrarFormEdited(event);
  });

  function showRegistrarError(message, field) {
    const error = document.getElementById('registrar-error');
    error.textContent = message;
    if (field) {
      field.setAttribute('aria-invalid', 'true');
      field.focus({ preventScroll: true });
    }
    error.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  // Each mode has its own example values. They replace the other mode's
  // values only where those are still unchanged.
  const REGISTRAR_EXAMPLE_DNS = 'verifier.example';
  const REGISTRAR_DEFAULTS = {
    verifier: { 'registrar-name': 'Example Verifier', 'registrar-legal-name': 'Example Verifier B.V.', 'registrar-support-uri': 'https://verifier.example/support', 'registrar-service-id': 'checkout' },
    issuer: { 'registrar-name': 'Example University', 'registrar-legal-name': 'Example University', 'registrar-support-uri': 'https://university.example/support', 'registrar-service-id': 'diplomas' },
  };
  function applyRegistrarMode(mode) {
    if (mode !== registrarMode) {
      Object.entries(REGISTRAR_DEFAULTS[mode]).forEach(([id, value]) => {
        const field = document.getElementById(id);
        if (field.value === REGISTRAR_DEFAULTS[registrarMode][id]) field.value = value;
      });
    }
    registrarMode = mode;
    const issuer = mode === 'issuer';
    document.getElementById('registrar-party-section-label').textContent = issuer ? 'Issuer' : 'Relying party';
    document.getElementById('registrar-issuer-section').hidden = !issuer;
    document.getElementById('registrar-use-section').hidden = issuer;
    document.getElementById('registrar-dns-section').hidden = issuer;
    document.getElementById('registrar-client-ids-block').hidden = issuer;
    document.getElementById('registrar-verifier-info-block').hidden = issuer;
    document.getElementById('registrar-issuer-info-block').hidden = !issuer;
    document.getElementById('registrar-csr-command').textContent = issuer
      ? 'openssl ecparam -name prime256v1 -genkey -noout -out issuer.key\nopenssl req -new -key issuer.key -subj "/" -out issuer.csr'
      : 'openssl ecparam -name prime256v1 -genkey -noout -out verifier.key\nopenssl req -new -key verifier.key -subj "/" -out verifier.csr';
  }

  // editService is the issuer service whose attestation types the dialog
  // edits, or null when it adds something.
  let registrarEditService = null;
  // registrarAccessService is set when the dialog only issues an access
  // certificate for this service.
  let registrarAccessService = null;
  function openRegistrarDialog(target, fromList, mode, editService, accessService) {
    registrarTarget = target || null;
    registrarEditService = editService || null;
    registrarAccessService = accessService || null;
    registrarFromList = !!fromList;
    applyRegistrarMode(mode || 'verifier');
    showRegistered(false);
    loadCatalogSuggestions();
    registrarForm.querySelectorAll('[aria-invalid]').forEach(field => field.removeAttribute('aria-invalid'));
    const targetName = registrarTarget ? (registrarTarget.tradeName || registrarTarget.identifier[0].identifier) : '';
    const addsIssuer = !!registrarTarget && registrarMode === 'issuer';
    const targetIssues = !!registrarTarget && !addsIssuer && relyingPartyRoles(registrarTarget).includes('issuer');
    // Each open fills the purpose, credentials and attestation types again.
    // Values from an earlier open don't carry over.
    document.getElementById('registrar-purpose').value = !registrarTarget ? 'Age check before checkout' : targetIssues ? 'Identity check before issuance' : '';
    registrarCredentials.innerHTML = '';
    addRegistrarCredential(FORMATS.SDJWT, 'urn:eudi:pid:1', targetIssues ? 'given_name, family_name' : 'age_equal_or_over.18');
    registrarAttestations.innerHTML = '';
    const attestations = registrarEditService ? (registrarEditService.providesAttestations || []) : [{ format: FORMATS.SDJWT, type: 'urn:example:diploma:1' }];
    attestations.forEach(a => addRegistrarAttestation(a.format, a.type));
    document.getElementById('registrar-entitlement').value = '';
    const targetHint = document.getElementById('registrar-target-hint');
    targetHint.hidden = !registrarTarget;
    targetHint.textContent = registrarAccessService
      ? 'The certificate carries the identity of this registration. Sign your request objects or issuer metadata with its key.'
      : registrarEditService
      ? 'Issues a new certificate and revokes the old one.'
      : addsIssuer
      ? 'Lists the attestation types below. Publish it in issuer_info of the signed issuer metadata.'
      : targetIssues
      ? 'Lets the issuer ask for credentials, such as a PID, before it issues. Send it in verifier_info.'
      : 'Registers another purpose. Send its certificate in verifier_info.';
    document.getElementById('registrar-title').textContent = registrarAccessService
      ? 'Issue an access certificate for ' + serviceLabelOf(registrarTarget, registrarAccessService)
      : registrarEditService
      ? 'Edit the attestation types of ' + targetName
      : registrarTarget
      ? 'Add ' + (addsIssuer ? 'an issuer' : 'a verifier') + ' registration certificate to ' + targetName
      : (registrarMode === 'issuer' ? 'Register an issuer' : 'Register a verifier');
    document.getElementById('registrar-party-section').hidden = !!registrarTarget;
    const accessOnly = !!registrarAccessService;
    if (accessOnly) {
      document.getElementById('registrar-issuer-section').hidden = true;
      document.getElementById('registrar-use-section').hidden = true;
      document.getElementById('registrar-verifier-info-block').hidden = true;
      document.getElementById('registrar-issuer-info-block').hidden = true;
    }
    // The key and the host names belong to one party, so they never carry
    // over to the next dialog.
    document.getElementById('registrar-csr').value = '';
    document.getElementById('registrar-dns').value = accessOnly ? '' : REGISTRAR_EXAMPLE_DNS;
    document.getElementById('registrar-registration-validity-label').hidden = accessOnly;
    document.getElementById('registrar-registration-validity').hidden = accessOnly;
    fillTargetServices(addsIssuer ? 'issuer' : 'verifier');
    document.getElementById('registrar-error').textContent = '';
    document.getElementById('registrar-result').hidden = true;
    offerReissue([]);
    registrarOverlay.classList.add('active');
    if (accessOnly) {
      document.getElementById('registrar-csr').focus();
    } else if (addsIssuer) {
      (registrarAttestations.querySelector('[data-field="type"]') || registrarSubmit).focus();
    } else {
      document.getElementById(registrarTarget ? 'registrar-purpose' : 'registrar-name').focus();
    }
  }
  // Entitlements belong to a service (TS6 v1.2.2 row 12). A registration
  // certificate covers a service or one of its intended uses (ARF RPRC_09,
  // RPRC_13) and lists the entitlements of the service.
  // A service that gains the other role gets another entitlement, so the
  // registrar revokes the certificates of its current role. A new service
  // keeps them valid but needs its own access certificate.
  const registrarTargetService = document.getElementById('registrar-target-service');
  const NEW_SERVICE = 'new';
  let registrarAddedRole = 'verifier';
  function serviceLabel(service) {
    return serviceLabelOf(registrarTarget, service);
  }
  function serviceLabelOf(rp, service) {
    const name = service.serviceTradeName || rp.tradeName || 'Service';
    return service.serviceIdentifier ? name + ' (' + service.serviceIdentifier + ')' : name;
  }
  function fillTargetServices(role) {
    registrarAddedRole = role;
    const adding = !!registrarTarget && !registrarEditService && !registrarAccessService;
    document.getElementById('registrar-target-section').hidden = !adding;
    registrarTargetService.innerHTML = '';
    if (adding) {
      const services = registrarTarget.services || [];
      services.forEach((service, i) => registrarTargetService.appendChild(new Option(serviceLabel(service), String(i))));
      registrarTargetService.appendChild(new Option('A new service', NEW_SERVICE));
      // A service that has the role already keeps its entitlements. Otherwise
      // the first service is preselected. The access certificate identifies it.
      const same = services.findIndex(service => serviceRoles(service).includes(role));
      registrarTargetService.value = services.length === 0 ? NEW_SERVICE : String(Math.max(0, same));
    }
    document.getElementById('registrar-new-service-id').value = '';
    updateTargetService();
  }
  // revokedByTarget lists the certificates revoked by the added role. Each
  // entry is a registration certificate request that issues one again.
  function revokedByTarget() {
    const service = targetService();
    if (!service || serviceRoles(service).includes(registrarAddedRole)) return [];
    const identifier = registrarTarget.identifier[0].identifier;
    const serviceIdentifier = service.serviceIdentifier || '';
    const current = (matches) => registrarStatuses.some(s => s.identifier === identifier && !s.superseded && matches(s));
    if (registrarAddedRole === 'verifier') {
      return current(s => !s.intendedUse && (s.service || '') === serviceIdentifier)
        ? [{ identifier: identifier, serviceIdentifier: serviceIdentifier }] : [];
    }
    return (service.intendedUses || []).filter(use => current(s => s.intendedUse === use.intendedUseIdentifier))
      .map(use => ({ identifier: identifier, serviceIdentifier: serviceIdentifier, intendedUseIdentifier: use.intendedUseIdentifier }));
  }
  function targetService() {
    if (!registrarTarget || registrarEditService || registrarAccessService || registrarTargetService.value === NEW_SERVICE) return null;
    return (registrarTarget.services || [])[Number(registrarTargetService.value)] || null;
  }
  function updateTargetService() {
    const adding = !!registrarTarget && !registrarEditService && !registrarAccessService;
    const newService = adding && registrarTargetService.value === NEW_SERVICE;
    const issuesAccess = !registrarTarget || newService || !!registrarAccessService;
    document.getElementById('registrar-new-service-section').hidden = !newService;
    document.getElementById('registrar-access-section').hidden = !issuesAccess;
    document.getElementById('registrar-access-result').hidden = !issuesAccess;
    const notice = document.getElementById('registrar-revocation-notice');
    const revoked = adding ? revokedByTarget() : [];
    const service = targetService();
    if (newService) {
      notice.textContent = 'The new service gets its own access certificate.';
    } else if (revoked.length > 0 && registrarAddedRole === 'verifier') {
      notice.textContent = 'The service ' + serviceLabel(service) + ' gets the Service_Provider entitlement. ' +
        'The registrar revokes its issuer registration certificate.';
    } else if (revoked.length > 0) {
      notice.textContent = 'The service ' + serviceLabel(service) + ' gets a provider entitlement. ' +
        'The registrar revokes ' + (revoked.length === 1 ? 'the certificate of 1 intended use.' : 'the certificates of ' + revoked.length + ' intended uses.');
    }
    notice.hidden = !newService && revoked.length === 0;
  }
  registrarTargetService.addEventListener('change', updateTargetService);

  // After the registrar revoked the certificates of the other role, one click
  // issues them again for the changed service.
  let registrarReissue = [];
  function offerReissue(revoked) {
    registrarReissue = revoked;
    const block = document.getElementById('registrar-reissue-block');
    block.hidden = revoked.length === 0;
    if (revoked.length === 0) return;
    const provider = !revoked[0].intendedUseIdentifier;
    document.getElementById('registrar-reissue-hint').textContent = provider
      ? 'Issuer registration certificate revoked.'
      : (revoked.length === 1 ? 'Verifier registration certificate revoked.' : revoked.length + ' verifier registration certificates revoked.');
    const button = document.getElementById('registrar-reissue');
    button.disabled = false;
    button.textContent = provider ? 'Issue a new issuer registration certificate'
      : revoked.length === 1 ? 'Issue a new verifier registration certificate' : 'Issue new verifier registration certificates';
  }
  document.getElementById('registrar-reissue').addEventListener('click', async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      for (const request of registrarReissue) {
        await registrarRequest('POST', 'api/registrar/registration-certificates',
          Object.assign({ validity: registrarValue('registrar-registration-validity') }, request));
      }
      button.textContent = '\u2713 Issued';
      document.getElementById('registrar-reissue-hint').textContent = 'New certificates issued.';
    } catch (e) {
      button.disabled = false;
      showRegistrarError(e.message);
    }
  });

  function showAccessResult(key, access) {
    document.getElementById('registrar-client-ids').innerHTML = (access.clientIds || []).map((id, i) =>
      '<li><code id="registrar-client-id-' + i + '">' + escHtml(id) + '</code></li>').join('');
    document.getElementById('registrar-pem-label').textContent = key ? 'Signing key and access certificate' : 'Access certificate';
    // The relying party access CA is the trust anchor, which x5c must not carry (HAIP 1.0 §5).
    document.getElementById('registrar-pem').value = key + access.certificate;
  }

  document.getElementById('registrar-close').addEventListener('click', () => {
    registrarOverlay.classList.remove('active');
    if (registrarFromList) {
      openRegistrarParties();
    } else {
      focusRegistrarOpener();
    }
  });

  // Each row is one credential type with its claims, as in the credentials of
  // an ETSI TS 119 475 registration certificate.
  let registrarCredentialCount = 0;
  const registrarCredentials = document.getElementById('registrar-credentials');
  // The type field suggests catalogue types in the row's format.
  function credentialPlaceholders(row) {
    const mdoc = row.querySelector('select').value === FORMATS.MDOC;
    const type = row.querySelector('[data-field="type"]');
    type.placeholder = mdoc ? 'doctype, e.g. eu.europa.ec.eudi.pid.1' : 'vct, e.g. urn:eudi:pid:1';
    type.setAttribute('list', mdoc ? 'registrar-types-mdoc' : 'registrar-types-sdjwt');
    const claims = row.querySelector('[data-field="claims"]');
    if (claims) {
      claims.placeholder = mdoc
        ? 'claims, e.g. given_name, eu.europa.ec.eudi.pid.de.1:birth_name'
        : 'claims, e.g. given_name, address.locality';
    }
  }
  function addRegistrarCredential(format, type, claims) {
    const n = ++registrarCredentialCount;
    const row = document.createElement('div');
    row.className = 'registrar-credential';
    row.id = 'registrar-credential-' + n;
    row.innerHTML =
      '<select class="form-input" data-field="format" id="registrar-credential-' + n + '-format" aria-label="Format">' +
        formatOptions([FORMATS.SDJWT, FORMATS.MDOC]) + '</select>' +
      '<input type="text" class="form-input" data-field="type" id="registrar-credential-' + n + '-type" aria-label="Credential type" autocomplete="off">' +
      '<input type="text" class="form-input" data-field="claims" id="registrar-credential-' + n + '-claims" aria-label="Claims, comma separated">' +
      '<button type="button" class="btn btn-sm" data-field="remove" id="registrar-credential-' + n + '-remove" aria-label="Remove this credential">Remove</button>';
    row.querySelector('select').value = format;
    row.querySelector('[data-field="type"]').value = type;
    row.querySelector('[data-field="claims"]').value = claims;
    row.querySelector('select').addEventListener('change', () => credentialPlaceholders(row));
    row.querySelector('button').addEventListener('click', () => row.remove());
    credentialPlaceholders(row);
    registrarCredentials.appendChild(row);
  }
  function firstCredentialTypeField() {
    const field = registrarCredentials.querySelector('[data-field="type"]');
    if (field) return field;
    addRegistrarCredential(FORMATS.SDJWT, '', '');
    return registrarCredentials.querySelector('[data-field="type"]');
  }
  document.getElementById('registrar-add-credential').addEventListener('click', () => {
    addRegistrarCredential(FORMATS.SDJWT, '', '');
    registrarCredentials.lastElementChild.querySelector('[data-field="type"]').focus();
  });

  // Each attestation type of an issuer is a format and a type
  // (ETSI TS 119 475 V1.2.1 Table 8).
  let registrarAttestationCount = 0;
  const registrarAttestations = document.getElementById('registrar-attestations');
  function addRegistrarAttestation(format, type) {
    const n = ++registrarAttestationCount;
    const row = document.createElement('div');
    row.className = 'registrar-credential';
    row.id = 'registrar-attestation-' + n;
    row.innerHTML =
      '<select class="form-input" data-field="format" id="registrar-attestation-' + n + '-format" aria-label="Format">' +
        formatOptions([FORMATS.SDJWT, FORMATS.MDOC]) + '</select>' +
      '<input type="text" class="form-input" data-field="type" id="registrar-attestation-' + n + '-type" aria-label="Attestation type" autocomplete="off">' +
      '<button type="button" class="btn btn-sm" data-field="remove" id="registrar-attestation-' + n + '-remove" aria-label="Remove this attestation">Remove</button>';
    row.querySelector('select').value = format;
    row.querySelector('[data-field="type"]').value = type;
    row.querySelector('select').addEventListener('change', () => credentialPlaceholders(row));
    row.querySelector('button').addEventListener('click', () => row.remove());
    credentialPlaceholders(row);
    registrarAttestations.appendChild(row);
  }
  document.getElementById('registrar-add-attestation').addEventListener('click', () => {
    addRegistrarAttestation(FORMATS.SDJWT, '');
    registrarAttestations.lastElementChild.querySelector('[data-field="type"]').focus();
  });
  function registrarAttestationList() {
    const attestations = [];
    registrarAttestations.querySelectorAll('.registrar-credential').forEach(row => {
      const format = row.querySelector('select').value;
      const type = row.querySelector('[data-field="type"]').value.trim();
      if (!type) return;
      attestations.push({ format: format, type: type });
    });
    return attestations;
  }

  // For mdoc, a claim is the element name in the doctype's namespace, or
  // namespace:element for another namespace.
  function registrarCredentialList() {
    const credentials = [];
    registrarCredentials.querySelectorAll('.registrar-credential').forEach(row => {
      const format = row.querySelector('select').value;
      const type = row.querySelector('[data-field="type"]').value.trim();
      if (!type) return;
      const claims = row.querySelector('[data-field="claims"]').value.split(',').map(c => c.trim()).filter(Boolean).map(claim => {
        if (format !== FORMATS.MDOC) return { path: window.eudiParseClaimPath(claim) };
        const at = claim.lastIndexOf(':');
        return { path: at > 0 ? [claim.slice(0, at), claim.slice(at + 1)] : [type, claim] };
      });
      credentials.push({
        format: format,
        meta: format === FORMATS.MDOC ? { doctype_value: type } : { vct_values: [type] },
        claims: claims,
      });
    });
    return credentials;
  }

  // RegistrarProblem marks an unusable form value. field names the input to
  // focus.
  class RegistrarProblem extends Error {
    constructor(message, field) {
      super(message);
      this.field = field;
    }
  }

  function requireAttestations() {
    const attestations = registrarAttestationList();
    if (attestations.length === 0) throw new RegistrarProblem('Add at least one attestation.', 'attestation');
    return attestations;
  }

  // accessCertificateRequest asks for the access certificate of a service. An
  // empty csr makes the submit create a key in the browser.
  function accessCertificateRequest(serviceIdentifier, withDNSNames) {
    const access = { serviceIdentifier: serviceIdentifier, csr: registrarValue('registrar-csr'), validity: registrarValue('registrar-access-validity') };
    if (withDNSNames) access.dnsNames = registrarValue('registrar-dns').split(',').map(n => n.trim()).filter(Boolean);
    return access;
  }

  // registrarPlan builds the registrar dialog's request: method, path and body.
  // access is the access certificate request inside the body. It throws a
  // RegistrarProblem for an unusable form value.
  function registrarPlan() {
    if (registrarAccessService) {
      const body = Object.assign({ identifier: registrarTarget.identifier[0].identifier },
        accessCertificateRequest(registrarAccessService.serviceIdentifier || '', registrarAddedRole === 'verifier'));
      return { kind: 'access', method: 'POST', path: 'api/registrar/access-certificates', body: body, access: body };
    }
    // Each registration certificate covers one intended use, so a new
    // certificate needs a new intended use. A verifier can also issue. In that
    // case its service gets the attestation types.
    if (registrarTarget) {
      const issuer = registrarMode === 'issuer';
      const use = issuer ? null : intendedUseFromForm();
      if (use && use.purpose.length === 0) throw new RegistrarProblem('The intended use needs a purpose.', 'registrar-purpose');
      if (use && use.credentials.length === 0) throw new RegistrarProblem('Add at least one credential.', 'credential');
      const attestations = issuer ? requireAttestations() : null;
      const target = registrationTarget();
      const service = target.service;
      if (issuer) {
        service.providesAttestations = attestations;
        // Without provider entitlements the registrar derives them from the
        // categories of the types, so changed types get matching entitlements.
        if (registrarEditService) service.entitlements = withoutProviderEntitlements(service.entitlements);
        const entitlement = document.getElementById('registrar-entitlement').value;
        if (entitlement) service.entitlements = (service.entitlements || []).concat([entitlement]);
      } else {
        service.intendedUses = (service.intendedUses || []).concat([use]);
      }
      const access = target.added ? accessCertificateRequest(service.serviceIdentifier, registrarAddedRole === 'verifier') : undefined;
      const registration = { serviceIdentifier: service.serviceIdentifier || '', validity: registrarValue('registrar-registration-validity') };
      if (issuer) registration.provider = true;
      return {
        kind: 'add', identifier: target.identifier, method: 'PUT', path: 'api/registrar/enrolments',
        body: { relyingParty: target.updated, access: access, registration: registration }, access: access,
      };
    }
    // An issuer gets its access certificate and one registration certificate
    // for its service (ARF RPRC_13). The issuer_info value carries the
    // registration certificate in the issuer metadata (ETSI TS 119 472-3 V1.1.1
    // §4.2.3).
    const issuer = registrarMode === 'issuer';
    if (!registrarValue('registrar-name')) throw new RegistrarProblem(issuer ? 'The issuer needs a name.' : 'The relying party needs a name.', 'registrar-name');
    const serviceIdentifier = registrarValue('registrar-service-id');
    const identifier = registrarValue('registrar-identifier');
    const service = {
      serviceTradeName: registrarValue('registrar-name'),
      serviceIdentifier: serviceIdentifier,
      supportURI: registrarValue('registrar-support-uri'),
    };
    if (issuer) {
      service.entitlements = document.getElementById('registrar-entitlement').value ? [document.getElementById('registrar-entitlement').value] : [];
      service.providesAttestations = requireAttestations();
    } else {
      const use = intendedUseFromForm();
      if (use.purpose.length === 0) throw new RegistrarProblem('The intended use needs a purpose.', 'registrar-purpose');
      if (use.credentials.length === 0) throw new RegistrarProblem('Add at least one credential.', 'credential');
      service.intendedUses = [use];
    }
    const access = accessCertificateRequest(serviceIdentifier, !issuer);
    const registration = { serviceIdentifier: serviceIdentifier, validity: registrarValue('registrar-registration-validity') };
    if (issuer) registration.provider = true;
    return {
      kind: 'register', method: 'POST', path: 'api/registrar/enrolments', access: access,
      body: {
        relyingParty: {
          identifier: identifier ? [{ identifier: identifier }] : [],
          legalPerson: { legalName: registrarValue('registrar-legal-name') ? [registrarValue('registrar-legal-name')] : [] },
          country: registrarValue('registrar-country'),
          tradeName: registrarValue('registrar-name'),
          services: [service],
        },
        access: access,
        registration: registration,
      },
    };
  }

  // problemField finds the input for a RegistrarProblem. Without an
  // attestation row, it adds one to focus.
  function problemField(field) {
    if (field === 'credential') return firstCredentialTypeField();
    if (field === 'attestation') {
      if (!registrarAttestations.querySelector('[data-field="type"]')) addRegistrarAttestation(FORMATS.SDJWT, '');
      return registrarAttestations.querySelector('[data-field="type"]');
    }
    return field ? document.getElementById(field) : undefined;
  }

  // Registering issues both certificates in one step. If a certificate fails,
  // the registration is deleted again, so a retry starts clean. The dialog shows
  // a key created in the browser next to the access certificate, because the
  // key exists nowhere else.
  document.getElementById('registrar-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const submit = document.getElementById('registrar-submit');
    document.getElementById('registrar-error').textContent = '';
    let plan;
    try {
      plan = registrarPlan();
    } catch (e) {
      if (!(e instanceof RegistrarProblem)) throw e;
      showRegistrarError(e.message, problemField(e.field));
      return;
    }
    const revoked = plan.kind === 'add' ? revokedByTarget() : [];
    submit.disabled = true;
    try {
      let key = '';
      if (plan.access && !plan.access.csr) ({ key, csr: plan.access.csr } = await window.eudiCreateKeyAndCSR());
      showRegistrarResponse(plan, await registrarRequest(plan.method, plan.path, plan.body), key, revoked);
    } catch (e) {
      showRegistrarError(e.message);
    } finally {
      submit.disabled = submit.classList.contains('registrar-registered');
      // The disabled button dropped the focus while the request ran.
      if (!submit.disabled && document.activeElement === document.body) submit.focus();
    }
  });

  const CSR_PLACEHOLDER = '<your certificate signing request in PEM>';
  const CSR_NOTE = 'The dialog creates a key in the browser when the CSR field is empty. For the command, create a key and a CSR, for example with openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout key.pem -out csr.pem -subj "/CN=example". Then replace the placeholder with the CSR.';

  // registrarCommand is the API and CLI command for the registrar dialog.
  function registrarCommand() {
    const plan = registrarPlan();
    const body = JSON.parse(JSON.stringify(plan.body));
    const access = plan.kind === 'access' ? body : body.access;
    const needsCSR = Boolean(access && !access.csr);
    if (needsCSR) access.csr = CSR_PLACEHOLDER;
    const command = {
      curl: eudiDialogs.curl(plan.method, plan.path, body, { Accept: 'application/json' }),
      note: needsCSR ? CSR_NOTE : '',
    };
    if (plan.kind === 'access') {
      const flags = [['--identifier', body.identifier], ['--service-id', body.serviceIdentifier], ['--csr', needsCSR ? 'csr.pem' : '-']];
      for (const name of body.dnsNames || []) flags.push(['--dns', name]);
      if (body.validity) flags.push(['--validity', body.validity]);
      flags.push(['--remote', eudiDialogs.remoteURL()]);
      command.cli = eudiDialogs.cli('eudi registrar access-cert', flags) + (needsCSR ? '' : eudiDialogs.heredoc(body.csr));
    } else {
      const flags = plan.method === 'PUT' ? [['--update']] : [];
      flags.push(['--remote', eudiDialogs.remoteURL()]);
      command.cli = eudiDialogs.cli('eudi registrar enrol -', flags) + eudiDialogs.heredoc(JSON.stringify(body, null, 2));
      const party = relyingPartyForFile(plan.body.relyingParty);
      command.yaml = eudiDialogs.yaml(party);
      command.yamlNote = 'Save it as a file for --relying-parties (or EUDI_DEV_RELYING_PARTIES). The wallet registers the party on every start.' +
        ((party.identifier || []).some(id => id.identifier) ? '' : ' Add the identifier of the party first. The wallet only picks one for an API request.');
    }
    command.cliNote = command.note;
    command.docs = {
      text: 'This enrolment is an eudi-dev endpoint. It registers the party and issues both certificates in one step. For the standardized TS05 registry endpoints, see',
      label: 'Registrar API',
      href: docsURL('docs/wallet/registrar.md#registrar-api'),
    };
    return command;
  }
  eudiDialogs.setCommand(document.getElementById('registrar-dialog'), registrarCommand);

  // relyingPartyForFile copies the registration for a startup file. The
  // certificates contain the intended use identifiers, so a file must set
  // them. A new intended use gets an identifier made from its purpose. Every
  // start then reads the same identifier from the file.
  function relyingPartyForFile(registration) {
    const party = JSON.parse(JSON.stringify(registration));
    for (const service of party.services || []) {
      const uses = service.intendedUses || [];
      uses.forEach((use, i) => {
        if (use.intendedUseIdentifier) return;
        const purpose = ((use.purpose || [])[0] || {}).content || '';
        const slug = purpose.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
        let id = slug || 'use-' + (i + 1);
        while (uses.some(other => other !== use && other.intendedUseIdentifier === id)) id += '-' + (i + 1);
        use.intendedUseIdentifier = id;
      });
    }
    return party;
  }

  function showRegistrarResponse(plan, result, key, revoked) {
    if (plan.kind === 'access') {
      document.getElementById('registrar-result-identifier').textContent = plan.body.identifier;
      showAccessResult(key, result);
      showRegistrationResult();
      return;
    }
    if (plan.kind === 'add') registrarTarget = result.relyingParty;
    document.getElementById('registrar-result-identifier').textContent = plan.identifier || result.relyingParty.identifier[0].identifier;
    if (result.access) showAccessResult(key, result.access);
    if (registrarMode === 'issuer') document.getElementById('registrar-issuer-info').value = result.registration.issuerInfo;
    else document.getElementById('registrar-verifier-info').value = result.registration.verifierInfo;
    if (plan.kind === 'add') offerReissue(revoked);
    showRegistrationResult();
  }

  // The dialog scrolls to its end, so the result and the confirmed submit
  // button below it are both in view.
  function showRegistrationResult() {
    showRegistered(true);
    const box = document.getElementById('registrar-result');
    box.hidden = false;
    box.focus({ preventScroll: true });
    const dialog = document.getElementById('registrar-dialog');
    dialog.scrollTo({ top: dialog.scrollHeight, behavior: 'smooth' });
  }

  function intendedUseFromForm() {
    const privacyPolicy = registrarValue('registrar-privacy-policy');
    return {
      purpose: registrarValue('registrar-purpose') ? [{ lang: 'en', content: registrarValue('registrar-purpose') }] : [],
      privacyPolicy: privacyPolicy ? [{ policyURI: privacyPolicy }] : [],
      credentials: registrarCredentialList(),
    };
  }

  // registrationTarget copies the registration with the service that gets
  // the addition: the edited service, the chosen one, or a new one. added is
  // true for a new service. It throws a RegistrarProblem for a new service
  // without an identifier.
  function registrationTarget() {
    const identifier = registrarTarget.identifier[0].identifier;
    const updated = JSON.parse(JSON.stringify(registrarTarget));
    updated.services = updated.services || [];
    if (registrarEditService) {
      const index = updated.services.findIndex(s => (s.serviceIdentifier || '') === (registrarEditService.serviceIdentifier || ''));
      return { identifier, updated, service: updated.services[Math.max(0, index)], added: false };
    }
    if (registrarTargetService.value !== NEW_SERVICE) {
      return { identifier, updated, service: updated.services[Number(registrarTargetService.value)], added: false };
    }
    const field = document.getElementById('registrar-new-service-id');
    const serviceIdentifier = field.value.trim();
    if (!serviceIdentifier && updated.services.length > 0) throw new RegistrarProblem('The new service needs an identifier.', 'registrar-new-service-id');
    const service = { serviceTradeName: registrarTarget.tradeName, serviceIdentifier: serviceIdentifier };
    updated.services.push(service);
    return { identifier, updated, service, added: true };
  }

  document.getElementById('registrar-download-pem').addEventListener('click', () => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([document.getElementById('registrar-pem').value], { type: 'application/x-pem-file' }));
    link.download = registrarMode === 'issuer' ? 'issuer.pem' : 'verifier.pem';
    link.click();
    // Some browsers start the download after click() returns.
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });

  [
    ['registrar-copy-pem', 'registrar-pem'],
    ['registrar-copy-verifier-info', 'registrar-verifier-info'],
    ['registrar-copy-issuer-info', 'registrar-issuer-info'],
    ['registrar-copy-csr-command', 'registrar-csr-command'],
  ].forEach(([buttonId, fieldId]) => wireCopyButton(document.getElementById(buttonId), document.getElementById(fieldId)));

  // The attestation catalogue (EC TS11 v1.0). Its entries fill the type
  // suggestions of the registration dialogs.
  let catalogEntries = [];
  async function loadCatalogEntries() {
    catalogEntries = await registrarRequest('GET', 'api/catalog/attestations');
    const lists = { [FORMATS.SDJWT]: 'registrar-types-sdjwt', [FORMATS.MDOC]: 'registrar-types-mdoc' };
    Object.values(lists).forEach(id => { document.getElementById(id).innerHTML = ''; });
    const seen = new Set();
    catalogEntries.forEach(entry => (entry.credentials || []).forEach(c => {
      const key = c.format + ' ' + c.type;
      if (!lists[c.format] || seen.has(key)) return;
      seen.add(key);
      const option = new Option(entry.name, c.type);
      option.value = c.type;
      option.label = entry.name;
      document.getElementById(lists[c.format]).appendChild(option);
    }));
  }
  function loadCatalogSuggestions() {
    loadCatalogEntries().catch(() => { /* The fields work without suggestions. */ });
  }

  const catalogOverlay = document.getElementById('registrar-catalog-overlay');
  const catalogList = document.getElementById('registrar-catalog-list');
  const catalogSearch = document.getElementById('registrar-catalog-search');
  const catalogLink = (href, text, id) => isWebURL(href)
    ? '<a href="' + escHtml(pageHref(href)) + '" title="' + escHtml(href) + '" target="_blank" rel="noopener" id="' + id + '">' + escHtml(text) + ' \u2197</a>'
    : '<span id="' + id + '">' + escHtml(text) + '</span>';

  // The filters combine: an entry matches when it has one of the selected
  // values in every group that has a selection.
  const catalogFilters = { category: new Set(), los: new Set(), binding: new Set(), source: new Set() };
  const catalogFilterValue = {
    category: entry => entry.category,
    los: entry => (entry.schema || {}).attestationLoS,
    binding: entry => (entry.schema || {}).bindingType,
    source: entry => entry.template ? 'template' : entry.operator ? 'operator' : 'added',
  };
  function renderCatalogFilters() {
    const box = document.getElementById('registrar-catalog-filters');
    const groups = [
      ['category', 'Category', categories.map(c => [c.id, c.label])],
      ['los', 'Level of security', schemaOptions.attestationLoS.map(o => [o.value, o.label])],
      ['binding', 'Holder binding', schemaOptions.bindingType.map(o => [o.value, o.label])],
      ['source', 'Source', [['template', 'From a template'], ['operator', 'Pre-registered'], ['added', 'Added here']]],
    ];
    box.innerHTML = '';
    groups.forEach(([group, label, options]) => {
      const shown = options;
      const row = document.createElement('div');
      row.className = 'catalog-filter-row';
      row.id = 'registrar-catalog-filter-' + group;
      row.innerHTML = '<span class="catalog-filter-label" id="' + row.id + '-label">' + label + '</span>';
      shown.forEach(([value, text]) => {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'filter-chip';
        chip.id = 'registrar-catalog-filter-' + group + '-' + domID(value);
        chip.textContent = text;
        chip.setAttribute('aria-pressed', String(catalogFilters[group].has(value)));
        chip.addEventListener('click', () => {
          if (!catalogFilters[group].delete(value)) catalogFilters[group].add(value);
          renderCatalog();
          document.getElementById(chip.id).focus();
        });
        row.appendChild(chip);
      });
      box.appendChild(row);
    });
    if (Object.values(catalogFilters).some(set => set.size > 0)) {
      const clear = document.createElement('button');
      clear.type = 'button';
      clear.className = 'btn btn-sm catalog-filter-clear';
      clear.id = 'registrar-catalog-filter-clear';
      clear.textContent = 'Clear filters';
      clear.addEventListener('click', () => {
        Object.values(catalogFilters).forEach(set => set.clear());
        renderCatalog();
        catalogSearch.focus();
      });
      box.appendChild(clear);
    }
  }

  function renderCatalog() {
    renderCatalogFilters();
    const query = catalogSearch.value.trim().toLowerCase();
    const matching = catalogEntries.filter(entry => (!query ||
      [entry.name].concat((entry.credentials || []).map(c => c.type)).join('\n').toLowerCase().includes(query)) &&
      Object.entries(catalogFilters).every(([group, set]) => set.size === 0 || set.has(catalogFilterValue[group](entry))));
    catalogList.innerHTML = '';
    matching.forEach(entry => {
      const schema = entry.schema || {};
      const prefix = 'registrar-catalog-entry-' + domID(schema.id);
      const trust = (schema.trustedAuthorities || [])[0];
      const card = document.createElement('div');
      card.className = 'registrar-party';
      card.id = prefix;
      card.innerHTML =
        '<div class="registrar-party-head" id="' + prefix + '-head">' +
          '<span class="registrar-party-name" id="' + prefix + '-name">' + escHtml(entry.name) + '</span>' +
          '<span class="registrar-party-actions" id="' + prefix + '-actions">' +
            ((entry.template || entry.operator) && demoMode ? '' : '<button type="button" class="btn btn-danger btn-sm" id="' + prefix + '-delete">Delete</button>') +
          '</span>' +
        '</div>' +
        '<div class="conf-hint" id="' + prefix + '-request-status" role="status"></div>' +
        '<div class="cred-pills registrar-pills" id="' + prefix + '-pills">' +
          '<span class="status-badge catalog-badge" id="' + prefix + '-category" title="Selects the signer and the trusted list">Category: ' + escHtml(categoryLabel(entry.category)) + '</span>' +
          '<span class="status-badge catalog-badge" id="' + prefix + '-los" title="Level of security (TS11 attestationLoS)">Level of security: ' + escHtml(optionLabel('attestationLoS', schema.attestationLoS)) + '</span>' +
          '<span class="status-badge catalog-badge" id="' + prefix + '-binding" title="How the attestation is bound to its holder (TS11 bindingType)">' + escHtml(optionLabel('bindingType', schema.bindingType)) + '</span>' +
          (entry.template ? '<span class="status-badge catalog-badge" id="' + prefix + '-template" title="Change the credential template to change this entry.">From a template</span>' : '') +
          (entry.operator ? '<span class="status-badge catalog-badge" id="' + prefix + '-operator" title="The wallet loads this entry from its catalogue file on every start.">Pre-registered</span>' : '') +
          '<code class="registrar-party-identifier" id="' + prefix + '-id">' + escHtml(schema.id) + '</code>' +
          '<code class="registrar-party-identifier registrar-catalog-version" id="' + prefix + '-version">v' + escHtml(schema.version) + '</code>' +
        '</div>' +
        '<ul class="registrar-use-credentials" id="' + prefix + '-formats">' +
          (entry.credentials || []).map((c, i) => {
            const uri = ((schema.schemaURIs || []).find(u => u.formatIdentifier === c.format) || {}).uri;
            return '<li id="' + prefix + '-format-' + i + '">' + escHtml(c.format + ': ' + c.type) +
              (uri ? ' ' + catalogLink(uri, 'schema', prefix + '-schema-' + i) : '') + '</li>';
          }).join('') +
        '</ul>' +
        '<div class="registrar-catalog-links" id="' + prefix + '-links">' +
          catalogLink(schema.rulebookURI, 'Rulebook', prefix + '-rulebook') +
          (trust ? catalogLink(trust.value, 'Trusted list', prefix + '-trust') : '<span id="' + prefix + '-trust">No trusted list</span>') +
        '</div>';
      const issuable = catalogIssuable.find(c => c.id === schema.id);
      if (issuable) {
        const actions = card.querySelector('#' + prefix + '-actions');
        requestButtons(issuable, prefix, card.querySelector('#' + prefix + '-request-status'), () => {
          catalogOverlay.classList.remove('active');
          focusRegistrarOpener();
        }).reverse().forEach(button => actions.prepend(button));
      }
      const remove = card.querySelector('#' + prefix + '-delete');
      if (remove) {
        remove.addEventListener('click', async () => {
          stopIssuableWatch();
          const error = document.getElementById('registrar-catalog-error');
          error.textContent = '';
          remove.disabled = true;
          try {
            await registrarRequest('DELETE', 'api/catalog/schemas/' + encodeURIComponent(schema.id));
            await loadCatalogEntries();
            renderCatalog();
            loadCatalogIssuers();
            document.getElementById('registrar-catalog-title').focus();
          } catch (e) {
            error.textContent = e.message;
            remove.disabled = false;
            loadCatalogIssuers();
          }
        });
      }
      catalogList.appendChild(card);
    });
    const empty = document.getElementById('registrar-catalog-empty');
    const filtered = Object.values(catalogFilters).some(set => set.size > 0);
    empty.textContent = query ? 'No attestation matches "' + catalogSearch.value.trim() + '".'
      : filtered ? 'No attestation matches the filters.' : 'The catalogue has no attestations yet.';
    empty.hidden = matching.length > 0;
  }

  let catalogIssuable = [];
  // The issuers come from their metadata, so the cards don't wait for them.
  function loadCatalogIssuers() {
    watchIssuable(() => catalogOverlay.classList.contains('active'), ({ credentials }) => {
      catalogIssuable = credentials;
      renderCatalog();
    }).catch((e) => {
      document.getElementById('registrar-catalog-error').textContent = e.message;
    });
  }
  async function openCatalog() {
    document.getElementById('registrar-catalog-error').textContent = '';
    catalogSearch.value = '';
    catalogOverlay.classList.add('active');
    catalogSearch.focus();
    try {
      await loadCatalogEntries();
    } catch (e) {
      document.getElementById('registrar-catalog-error').textContent = e.message;
    }
    loadCatalogIssuers();
    renderCatalog();
  }
  document.getElementById('registrar-catalog-link').addEventListener('click', (event) => {
    event.preventDefault();
    openCatalog();
  });
  catalogSearch.addEventListener('input', renderCatalog);
  document.getElementById('registrar-catalog-close').addEventListener('click', () => {
    catalogOverlay.classList.remove('active');
    focusRegistrarOpener();
  });
  makeModal(catalogOverlay, document.getElementById('registrar-catalog-close'));

  const catalogForm = document.getElementById('registrar-catalog-form');
  linkCategoryLevel('registrar');
  function renderIssuerCAHint() {
    const category = categoryLabel(document.getElementById('registrar-catalog-category').value);
    document.getElementById('registrar-catalog-issuer-ca-hint').textContent =
      'Added as a provider on the ' + category + ' trusted list, so credentials of this issuer pass the trusted list check.';
  }
  document.getElementById('registrar-catalog-category').addEventListener('change', renderIssuerCAHint);
  const catalogAddOverlay = document.getElementById('registrar-catalog-add-overlay');
  // The dialog opens with an example filled in. Names are unique, so the
  // example name gets a number when the catalogue already has it.
  function resetCatalogForm() {
    const taken = new Set(catalogEntries.map(e => e.name.toLowerCase()));
    let name = 'University diploma';
    for (let n = 2; taken.has(name.toLowerCase()); n++) name = 'University diploma ' + n;
    document.getElementById('registrar-catalog-name').value = name;
    catalogFormats.innerHTML = '';
    addCatalogFormat(FORMATS.SDJWT, 'urn:example:diploma:1', 'degree, graduation_date');
    document.getElementById('registrar-catalog-category').value = 'eaa';
    document.getElementById('registrar-catalog-rulebook').value = '';
    document.getElementById('registrar-catalog-los').value = categoryLevel('eaa');
    document.getElementById('registrar-catalog-binding').value = defaultBinding();
    document.getElementById('registrar-catalog-trust').value = '';
    renderIssuerCAHint();
  }
  function openCatalogForm() {
    resetCatalogForm();
    document.getElementById('registrar-catalog-notice').hidden = true;
    document.getElementById('registrar-catalog-form-error').textContent = '';
    catalogForm.querySelectorAll('[aria-invalid]').forEach(field => field.removeAttribute('aria-invalid'));
    catalogOverlay.classList.remove('active');
    catalogAddOverlay.classList.add('active');
    document.getElementById('registrar-catalog-name').focus();
  }
  function closeCatalogForm() {
    catalogAddOverlay.classList.remove('active');
    catalogOverlay.classList.add('active');
    loadCatalogIssuers();
  }
  let catalogFormatCount = 0;
  const catalogFormats = document.getElementById('registrar-catalog-formats');
  function addCatalogFormat(format, type, claims) {
    const n = ++catalogFormatCount;
    const row = document.createElement('div');
    row.className = 'registrar-credential';
    row.id = 'registrar-catalog-format-' + n;
    row.innerHTML =
      '<select class="form-input" data-field="format" id="registrar-catalog-format-' + n + '-format" aria-label="Format">' +
        formatOptions([FORMATS.SDJWT, FORMATS.MDOC]) + '</select>' +
      '<input type="text" class="form-input" data-field="type" id="registrar-catalog-format-' + n + '-type" aria-label="Type" autocomplete="off">' +
      '<input type="text" class="form-input" data-field="claims" id="registrar-catalog-format-' + n + '-claims" aria-label="Claims, comma separated">' +
      '<button type="button" class="btn btn-sm" data-field="remove" id="registrar-catalog-format-' + n + '-remove" aria-label="Remove this format">Remove</button>';
    row.querySelector('select').value = format;
    row.querySelector('[data-field="type"]').value = type;
    row.querySelector('[data-field="claims"]').value = claims;
    row.querySelector('select').addEventListener('change', () => credentialPlaceholders(row));
    row.querySelector('button').addEventListener('click', () => row.remove());
    credentialPlaceholders(row);
    // A new type is not in the catalogue yet, so this field suggests nothing.
    row.querySelector('[data-field="type"]').removeAttribute('list');
    catalogFormats.appendChild(row);
  }
  document.getElementById('registrar-catalog-add-format').addEventListener('click', () => {
    addCatalogFormat(FORMATS.MDOC, '', '');
    catalogFormats.lastElementChild.querySelector('[data-field="type"]').focus();
  });
  document.getElementById('registrar-catalog-add').addEventListener('click', openCatalogForm);
  document.getElementById('registrar-catalog-cancel').addEventListener('click', () => {
    closeCatalogForm();
    document.getElementById('registrar-catalog-add').focus();
  });
  makeModal(catalogAddOverlay, document.getElementById('registrar-catalog-cancel'));
  // catalogEntryRequest is the body of POST api/catalog/attestations for the
  // form's values. typed keeps each row's claims as typed, for the CLI.
  function catalogEntryRequest() {
    const credentials = [];
    const typed = [];
    catalogFormats.querySelectorAll('.registrar-credential').forEach(row => {
      const format = row.querySelector('select').value;
      const type = row.querySelector('[data-field="type"]').value.trim();
      if (!type) return;
      const names = row.querySelector('[data-field="claims"]').value.split(',').map(c => c.trim()).filter(Boolean);
      const claims = names.map(claim => {
        if (format !== FORMATS.MDOC) return window.eudiParseClaimPath(claim);
        const at = claim.lastIndexOf(':');
        return at > 0 ? [claim.slice(0, at), claim.slice(at + 1)] : [type, claim];
      });
      credentials.push({ format: format, type: type, claims: claims });
      typed.push({ format: format, type: type, claims: names });
    });
    const body = {
      name: document.getElementById('registrar-catalog-name').value.trim(),
      category: document.getElementById('registrar-catalog-category').value,
      credentials: credentials,
      schema: catalogSchema('registrar'),
    };
    const credentialIssuer = document.getElementById('registrar-catalog-issuer').value.trim();
    if (credentialIssuer) body.credentialIssuer = credentialIssuer;
    const issuerCA = document.getElementById('registrar-catalog-issuer-ca').value.trim();
    if (issuerCA && body.schema.trustedAuthorities.length) {
      throw new Error("Use either an issuer CA or a trusted list. The wallet adds the issuer CA to its list for the category. A trusted list links another list.");
    }
    return { body, typed, issuerCA };
  }

  // catalogCommand is the API and CLI command for adding the catalogue entry.
  // A pasted issuer CA goes on the category's trusted list in a second call.
  function catalogCommand() {
    const { body, typed, issuerCA } = catalogEntryRequest();
    const json = { Accept: 'application/json' };
    let curl = eudiDialogs.curl('POST', 'api/catalog/attestations', body, json);
    if (issuerCA) {
      curl += '\n\n' + eudiDialogs.curl('POST', 'api/trust/entities', { list: body.category, name: body.name + ' issuer', certificates: issuerCA }, json);
    }
    const flags = [['--name', body.name], ['--category', body.category]];
    for (const c of typed) {
      flags.push(['--type', c.format + ':' + c.type]);
      for (const claim of c.claims) flags.push(['--claim', c.format + ':' + claim]);
    }
    // --los takes the level without its iso_18045_ prefix.
    if (body.schema.attestationLoS) flags.push(['--los', body.schema.attestationLoS.replace(/^iso_18045_/, '')]);
    if (body.schema.bindingType) flags.push(['--binding', body.schema.bindingType]);
    if (body.schema.rulebookURI) flags.push(['--rulebook', body.schema.rulebookURI]);
    if (body.schema.trustedAuthorities.length) flags.push(['--trusted-list', body.schema.trustedAuthorities[0].value]);
    if (body.credentialIssuer) flags.push(['--credential-issuer', body.credentialIssuer]);
    if (issuerCA) flags.push(['--issuer-ca', '-']);
    flags.push(['--remote', eudiDialogs.remoteURL()]);
    let yamlNote = 'Save it as a file for --catalog (or EUDI_DEV_CATALOG). The wallet loads it on every start.';
    if (issuerCA) yamlNote += ' Save the issuer CA as issuer-ca.pem next to it.';
    return {
      curl: curl,
      cli: eudiDialogs.cli('eudi catalog add', flags) + (issuerCA ? eudiDialogs.heredoc(issuerCA) : ''),
      // A file holds a list of entries, as in examples/kubernetes.
      yaml: eudiDialogs.yaml([issuerCA ? Object.assign({}, body, { issuerCA: 'issuer-ca.pem' }) : body]),
      yamlNote: yamlNote,
    };
  }
  eudiDialogs.setCommand(document.getElementById('registrar-catalog-add-dialog'), catalogCommand);

  catalogForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const error = document.getElementById('registrar-catalog-form-error');
    error.textContent = '';
    let body;
    try {
      ({ body } = catalogEntryRequest());
    } catch (e) {
      error.textContent = e.message;
      return;
    }
    const save = document.getElementById('registrar-catalog-save');
    save.disabled = true;
    try {
      const added = await registrarRequest('POST', 'api/catalog/attestations', body);
      const issuerCA = document.getElementById('registrar-catalog-issuer-ca');
      const notice = document.getElementById('registrar-catalog-notice');
      notice.hidden = true;
      if (issuerCA.value.trim()) {
        await registrarRequest('POST', 'api/trust/entities', { list: added.category, name: added.name + ' issuer', certificates: issuerCA.value });
        issuerCA.value = '';
        notice.textContent = 'Issuer CA added to the ' + categoryLabel(added.category) + ' trusted list. Remove it under Trust & certificates.';
        notice.hidden = false;
      }
      closeCatalogForm();
      await loadCatalogEntries();
      catalogSearch.value = '';
      renderCatalog();
      const card = document.getElementById('registrar-catalog-entry-' + domID(added.schema.id));
      if (card) {
        card.scrollIntoView({ block: 'nearest' });
        (card.querySelector('button') || document.getElementById('registrar-catalog-title')).focus();
      }
    } catch (e) {
      error.textContent = e.message;
    } finally {
      save.disabled = false;
      // The disabled button dropped the focus while the request ran.
      if (catalogAddOverlay.classList.contains('active') && document.activeElement === document.body) save.focus();
    }
  });

  // The arrow keys move between the visible tabs of a tab list, and Home and
  // End go to the first and last one (WAI-ARIA Authoring Practices, Tabs).
  function setupTabs(tablist) {
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const select = (tab) => tabs.forEach((t) => {
      const selected = t === tab;
      t.classList.toggle('active', selected);
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
      document.getElementById(t.getAttribute('aria-controls')).hidden = !selected;
    });
    tabs.forEach((tab) => {
      tab.addEventListener('click', () => select(tab));
      tab.addEventListener('keydown', (event) => {
        const visible = tabs.filter((t) => !t.hidden);
        const i = visible.indexOf(tab);
        const next = {
          ArrowRight: visible[(i + 1) % visible.length],
          ArrowLeft: visible[(i + visible.length - 1) % visible.length],
          Home: visible[0],
          End: visible[visible.length - 1],
        }[event.key];
        if (!next) return;
        event.preventDefault();
        select(next);
        next.focus();
      });
    });
  }

  const conformanceOverlay = document.getElementById('conformance-overlay');
  setupTabs(document.getElementById('conf-tabs'));
  document.getElementById('conformance-link').addEventListener('click', (event) => {
    event.preventDefault();
    conformanceOverlay.classList.add('active');
    loadCRLFault();
  });
  document.getElementById('conformance-close').addEventListener('click', () => {
    conformanceOverlay.classList.remove('active');
  });

  document.getElementById('request-credential-btn').addEventListener('click', () => openRequestDialog());
  const requestCredentialOverlay = document.getElementById('request-credential-overlay');
  document.getElementById('request-credential-close').addEventListener('click', () => {
    requestCredentialOverlay.classList.remove('active');
  });
  makeModal(requestCredentialOverlay, document.getElementById('request-credential-close'));
  document.addEventListener('click', (event) => {
    const button = event.target.closest && event.target.closest('[data-obtain]');
    if (button && !requestRunning) openRequestDialog(button.dataset.obtain.split(' '));
  });

  const crlFaultSelect = document.getElementById('conf-crl-fault-select');

  async function loadCRLFault() {
    if (demoMode) return;
    try {
      const resp = await fetch('api/crl/fault');
      if (resp.ok) crlFaultSelect.value = (await resp.json()).fault || '';
    } catch (e) {
      showErrorDialog('Reading the CRL fault failed', e.message);
    }
  }

  crlFaultSelect.addEventListener('change', async () => {
    const fault = crlFaultSelect.value;
    try {
      const resp = await fetch('api/crl/fault', fault
        ? { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fault }) }
        : { method: 'DELETE' });
      if (!resp.ok) {
        showAPIError('Setting the CRL fault failed', await resp.json().catch(() => ({})), resp);
        loadCRLFault();
      }
    } catch (e) {
      showErrorDialog('Setting the CRL fault failed', e.message);
      loadCRLFault();
    }
  });

  const certificatesOverlay = document.getElementById('certificates-overlay');
  document.getElementById('certificates-close').addEventListener('click', () => {
    certificatesOverlay.classList.remove('active');
  });
  makeModal(certificatesOverlay, document.getElementById('certificates-close'));

  const delegationsOverlay = document.getElementById('delegations-overlay');
  document.getElementById('delegations-close').addEventListener('click', () => {
    delegationsOverlay.classList.remove('active');
  });
  makeModal(delegationsOverlay, document.getElementById('delegations-close'));

  const delegationConfirmOverlay = document.getElementById('delegation-confirm-overlay');
  const closeDelegationConfirm = (pick) => {
    delegationConfirmOverlay.classList.remove('active');
    const confirmed = delegationConfirmed;
    delegationConfirmed = null;
    if (confirmed && pick) confirmed[pick]();
  };
  document.getElementById('delegation-confirm-cancel').addEventListener('click', () => closeDelegationConfirm(''));
  document.getElementById('delegation-confirm-revoke').addEventListener('click', () => closeDelegationConfirm('revoke'));
  document.getElementById('delegation-confirm-ok').addEventListener('click', () => closeDelegationConfirm('run'));
  makeModal(delegationConfirmOverlay, document.getElementById('delegation-confirm-cancel'));

  const cliOverlay = document.getElementById('cli-overlay');
  document.getElementById('get-cli-link').addEventListener('click', (event) => {
    event.preventDefault();
    cliOverlay.classList.add('active');
  });
  document.getElementById('cli-close').addEventListener('click', () => {
    cliOverlay.classList.remove('active');
  });

  const howtoOverlay = document.getElementById('howto-overlay');
  document.getElementById('how-to-use-link').addEventListener('click', (event) => {
    event.preventDefault();
    document.querySelectorAll('.howto-origin').forEach((el) => {
      el.textContent = appBase.href.replace(/\/$/, '');
    });
    howtoOverlay.querySelectorAll('a[data-doc]').forEach((a) => {
      a.href = docsURL(a.dataset.doc);
    });
    const offerStore = offerChromeWebStore();
    document.getElementById('howto-extension-store').hidden = !offerStore;
    document.getElementById('howto-extension-manual').open = !offerStore;
    document.getElementById('howto-extension-manual-summary').textContent = offerStore ? 'Other ways to install' : 'Install';
    document.getElementById('howto-extension-store-hint').hidden = appBase.href === 'https://eudi-test.dev/';
    howtoOverlay.classList.add('active');
  });
  setupTabs(document.getElementById('howto-tabs'));
  document.getElementById('howto-close').addEventListener('click', () => {
    howtoOverlay.classList.remove('active');
  });

  // Remove consent identifiers from the address bar after reading them so copied links
  // cannot grant access.
  if (pageParams.get('focus') === 'overview' || openedForRequest || actingOwner) {
    if (pageParams.get('focus') === 'overview') {
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
    }
    window.history.replaceState({}, document.title, window.location.pathname);
  }
  const loadAppConfigPromise = loadAppConfig();
  loadCredentials();
  loadDeferred();
  loadLog();
  // The pending requests load at once. A proxy can hold back the stream's
  // response, and the consent dialog must not wait for it.
  loadAppConfigPromise.then(loadPendingRequests);
  connectSSE();
})();
