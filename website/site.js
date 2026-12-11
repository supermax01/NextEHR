/*
  NextEHR page-specific enhancements (site.js).
  Works alongside Taste Skill 2.5.1 kit modules (system.js, motion.js, layout.js, diagrams/mount.js).
  Kit scripts own nav drawer, tablist switching/underline, hero entrance, FAQ, WebGL grounds, and moments.
*/

const REASON_FALLBACK_TEXT =
  'Recorded clinical rationale: Prescribing NSAID avoided; alternative knee therapy discussed.';

const DEMO_ACTIONS = Object.freeze({
  'sign-note': Object.freeze({
    activeLabel: 'Note signed',
    feedback: 'Note signed by clinician · Linked evidence locked to chart',
  }),
  'publish-pvs': Object.freeze({
    activeLabel: 'Published to Vault',
    feedback: 'Published to Maria\u2019s Health Vault · Teach-back 4/4 verified',
  }),
});

const COPY_RESET_MS = 1800;

function prefersReducedMotion() {
  return Boolean(
    typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  );
}

function parseKeys(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[\s,|]+/)
    .map(token => token.trim())
    .filter(Boolean);
}

function getClaimKeys(claimEl) {
  const keys = parseKeys(claimEl.dataset.linkUtterance);
  for (const token of parseKeys(claimEl.dataset.linkAgenda)) {
    if (!keys.includes(token)) keys.push(token);
  }
  return keys;
}

/* 1. Scrolled header hairline */
function initScrolledNav() {
  const nav = document.querySelector('header.nav');
  if (!nav) return;

  const sync = () => {
    nav.classList.toggle('is-scrolled', window.scrollY > 8);
  };

  sync();
  window.addEventListener('scroll', sync, { passive: true });
}

/* Scroll target within its internal .walkthrough-surface container without scrolling the window */
function scrollWithinSurface(target) {
  if (!target || target.closest('[hidden]')) return;
  const surface = target.closest('.walkthrough-surface');
  if (!surface || surface.scrollHeight <= surface.clientHeight) return;

  const sRect = surface.getBoundingClientRect();
  const tRect = target.getBoundingClientRect();
  if (tRect.height === 0) return;

  const behavior = prefersReducedMotion() ? 'auto' : 'smooth';
  if (tRect.top < sRect.top + 8) {
    surface.scrollTo({
      top: Math.max(0, surface.scrollTop + (tRect.top - sRect.top) - 12),
      behavior,
    });
  } else if (tRect.bottom > sRect.bottom - 8) {
    surface.scrollTo({
      top: surface.scrollTop + (tRect.bottom - sRect.bottom) + 12,
      behavior,
    });
  }
}

/* 2 & 3. Bidirectional Linked Evidence & Safety Disclosure Drawers (#conversation / #panel-during) */
function initConversationWalkthrough() {
  const panelDuring = document.getElementById('panel-during');
  const root = panelDuring || document.getElementById('conversation');
  if (!root) return;

  const claims = [...root.querySelectorAll('.note-claim[data-link-utterance]')];
  const utterances = [...root.querySelectorAll('.utterance[data-utterance-id]')];

  const highlightEvidence = (rawKeys, { origin = 'claim', scroll = true } = {}) => {
    const keySet = new Set(Array.isArray(rawKeys) ? rawKeys : parseKeys(rawKeys));
    const matchedClaims = [];
    const matchedUtterances = [];

    for (const claim of claims) {
      const matched = getClaimKeys(claim).some(k => keySet.has(k));
      claim.classList.toggle('is-active', matched);
      claim.setAttribute('aria-pressed', String(matched));
      if (matched) matchedClaims.push(claim);
    }

    for (const utt of utterances) {
      const matched = parseKeys(utt.dataset.utteranceId).some(k => keySet.has(k));
      utt.classList.toggle('is-highlighted', matched);
      if (matched) matchedUtterances.push(utt);
    }

    if (scroll) {
      const target = origin === 'claim' ? matchedUtterances[0] : matchedClaims[0];
      if (target) scrollWithinSurface(target);
    }
  };

  for (const claim of claims) {
    const activate = () => highlightEvidence(getClaimKeys(claim), { origin: 'claim', scroll: true });
    claim.addEventListener('click', activate);
    claim.addEventListener('focus', activate);
    if (claim.tagName !== 'BUTTON' && claim.tagName !== 'A') {
      claim.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          activate();
        }
      });
    }
  }

  for (const utt of utterances) {
    const activate = () =>
      highlightEvidence(parseKeys(utt.dataset.utteranceId), { origin: 'utterance', scroll: true });
    utt.addEventListener('click', activate);
    utt.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        activate();
      }
    });
  }

  const drawers = [];
  const wireDrawer = (btnSelector, fallbackBoxSelector, ensureText) => {
    for (const btn of root.querySelectorAll(btnSelector)) {
      const boxId = btn.getAttribute('aria-controls');
      const box =
        (boxId && document.getElementById(boxId)) ||
        btn.closest('.safety-card, .walkthrough-surface')?.querySelector(fallbackBoxSelector) ||
        root.querySelector(fallbackBoxSelector);
      if (!box) continue;

      if (ensureText) ensureText(box);

      const setOpen = open => {
        btn.setAttribute('aria-expanded', String(open));
        btn.classList.toggle('is-active', open);
        box.hidden = !open;
        box.classList.toggle('is-open', open);
      };

      const initialOpen = btn.getAttribute('aria-expanded') === 'true' && !box.hasAttribute('hidden');
      setOpen(initialOpen);

      btn.addEventListener('click', () => {
        const nextOpen = btn.getAttribute('aria-expanded') !== 'true';
        if (nextOpen && ensureText) ensureText(box);
        setOpen(nextOpen);
      });

      drawers.push(() => setOpen(false));
    }
  };

  wireDrawer('[data-toggle-sources]', '[data-source-tray]');
  wireDrawer('[data-toggle-reason]', '[data-reason-box]', box => {
    const textEl = box.querySelector('[data-reason-text]') || box;
    if (!textEl.textContent.trim()) {
      textEl.textContent = REASON_FALLBACK_TEXT;
    }
  });

  if (claims.length || utterances.length) {
    highlightEvidence('03:51', { origin: 'claim', scroll: false });
  }

  if (panelDuring && typeof MutationObserver === 'function') {
    let wasHidden = panelDuring.hidden;
    new MutationObserver(() => {
      const isHidden = panelDuring.hidden;
      if (isHidden === wasHidden) return;
      wasHidden = isHidden;
      if (!isHidden) {
        if (claims.length || utterances.length) {
          highlightEvidence('03:51', { origin: 'claim', scroll: false });
        }
      } else {
        for (const close of drawers) close();
      }
    }).observe(panelDuring, { attributes: true, attributeFilter: ['hidden'] });
  }
}

/* 4. Interactive Clinician Sign-Off & Vault Publish Confirmations */
function initDemoActions() {
  for (const btn of document.querySelectorAll('[data-demo-action]')) {
    const action = btn.dataset.demoAction || '';
    const config = DEMO_ACTIONS[action];
    if (!config) continue;

    const feedbackEl =
      document.querySelector(`[data-demo-feedback="${action}"]`) ||
      btn
        .closest('.draft-note, .summary-actions, .walkthrough-surface, [role="tabpanel"]')
        ?.querySelector('[data-demo-feedback]');
    if (!feedbackEl) continue;

    const idleLabel = (btn.textContent || '').trim();

    const sync = active => {
      btn.setAttribute('aria-pressed', String(active));
      btn.classList.toggle('is-confirmed', active);
      btn.textContent = active ? config.activeLabel : idleLabel;
      feedbackEl.hidden = !active;
      feedbackEl.textContent = active ? config.feedback : '';
      feedbackEl.classList.toggle('is-visible', active);
      if (active) {
        feedbackEl.style.whiteSpace = 'normal';
        feedbackEl.style.overflowWrap = 'anywhere';
      }
    };

    sync(btn.getAttribute('aria-pressed') === 'true');

    btn.addEventListener('click', () => {
      sync(btn.getAttribute('aria-pressed') !== 'true');
    });
  }
}

/* 5. Copy Commands Button in #explore */
function copyViaTextareaFallback(text, triggerEl) {
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.setAttribute('aria-hidden', 'true');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  document.body.append(textarea);

  let ok = false;
  try {
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  } finally {
    textarea.remove();
    if (triggerEl && typeof triggerEl.focus === 'function') {
      triggerEl.focus({ preventScroll: true });
    }
  }
  return ok;
}

function buildCopiedLabel() {
  const frag = document.createDocumentFragment();
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svgNS, 'path');
  path.setAttribute('d', 'M3 8.5l3.2 3.2 6.8-7');
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', '1.8');
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('stroke-linejoin', 'round');
  svg.append(path);
  frag.append(svg, document.createTextNode('Copied'));
  return frag;
}

function initExploreCopy() {
  for (const btn of document.querySelectorAll('[data-copy-commands]')) {
    const scope = btn.closest('#explore, .explore-terminal, section') || document;
    const sourceEl =
      scope.querySelector('[data-copy-source]') || document.querySelector('[data-copy-source]');
    const statusEl =
      scope.querySelector('[data-copy-status]') || document.querySelector('[data-copy-status]');
    if (!sourceEl) continue;

    const idleNodes = [...btn.childNodes].map(n => n.cloneNode(true));
    const statusInitiallyHidden = statusEl ? statusEl.hidden : false;
    let resetTimer = 0;

    const resetUi = () => {
      window.clearTimeout(resetTimer);
      btn.replaceChildren(...idleNodes.map(n => n.cloneNode(true)));
      delete btn.dataset.copied;
      if (statusEl) {
        statusEl.textContent = '';
        statusEl.hidden = statusInitiallyHidden;
      }
    };

    const showCopiedUi = () => {
      window.clearTimeout(resetTimer);
      btn.replaceChildren(buildCopiedLabel());
      btn.dataset.copied = 'true';
      if (statusEl) {
        statusEl.hidden = false;
        statusEl.textContent = 'Commands copied to clipboard.';
      }
      resetTimer = window.setTimeout(resetUi, COPY_RESET_MS);
    };

    btn.addEventListener('click', () => {
      const commands = (sourceEl.textContent || '').trim();
      if (!commands) return;

      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        showCopiedUi();
        navigator.clipboard.writeText(commands).catch(() => {
          if (!copyViaTextareaFallback(commands, btn)) {
            resetUi();
          }
        });
        return;
      }

      if (copyViaTextareaFallback(commands, btn)) {
        showCopiedUi();
      }
    });
  }
}

function init() {
  initScrolledNav();
  initConversationWalkthrough();
  initDemoActions();
  initExploreCopy();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init, { once: true });
} else {
  init();
}
