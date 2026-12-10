/*
  NextEHR website interactive script (site.js).
  Zero dependencies. Progressive enhancement over semantic HTML & CSS:
    1. Scrolled header hairline & accessible mobile navigation drawer
    2. Restrained hero entrance (respects prefers-reduced-motion; never hides content statically)
    3. Screen 3 WAI-ARIA tabs (Before · During · After) with roving tabindex & transient reset
    4. Bidirectional Linked Evidence & exam-room preview controls (Tab 2 & Tab 3)
    5. Quickstart copy-to-clipboard (#explore) with fallback & screen-reader status
*/

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const REASON_PREVIEW_TEXT =
  'Recorded clinical rationale: Prescribing NSAID avoided; alternative knee therapy discussed';

const DEMO_MESSAGES = Object.freeze({
  'sign-note': 'Note signed in preview · 4/4 sentences linked to transcript or chart',
  'publish-pvs': "Summary published to Maria's synthetic Health Vault in preview",
});

function prefersReducedMotion() {
  return Boolean(
    typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  );
}

function isElementVisible(el) {
  if (!el || el.hidden) return false;
  if (el.closest('[hidden]')) return false;
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
  }
  return true;
}

function isOutOfViewport(el) {
  if (!el || typeof el.getBoundingClientRect !== 'function') return false;
  const rect = el.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) return false;
  const vh = window.innerHeight || document.documentElement.clientHeight || 0;
  if (!vh) return false;
  return rect.top < 72 || rect.bottom > vh - 24;
}

/* 1. Scrolled Nav & Accessible Mobile Drawer */
function initSiteNav() {
  const nav = document.querySelector('header.site-nav');

  if (nav) {
    const syncScrollState = () => {
      nav.classList.toggle('is-scrolled', window.scrollY > 12);
    };
    syncScrollState();
    window.addEventListener('scroll', syncScrollState, { passive: true });
  }

  const toggle = document.querySelector('[data-nav-toggle]');
  const drawer = document.querySelector('[data-nav-drawer]');
  if (!toggle || !drawer) return;

  const usesHiddenAttr = drawer.hasAttribute('hidden');
  const isOpen = () => toggle.getAttribute('aria-expanded') === 'true';

  const setOpen = (open, { returnFocus = false, focusFirst = false } = {}) => {
    toggle.setAttribute('aria-expanded', String(open));
    drawer.classList.toggle('is-open', open);
    drawer.dataset.open = String(open);
    if (usesHiddenAttr) {
      drawer.hidden = !open;
    }
    if (nav) {
      nav.classList.toggle('is-menu-open', open);
      nav.classList.toggle('is-drawer-open', open);
    }
    document.documentElement.classList.toggle('has-nav-drawer-open', open);

    if (open && focusFirst) {
      const firstFocusable = [...drawer.querySelectorAll(FOCUSABLE_SELECTOR)].find(
        isElementVisible,
      );
      if (firstFocusable && typeof firstFocusable.focus === 'function') {
        firstFocusable.focus({ preventScroll: true });
      }
    } else if (!open && returnFocus && typeof toggle.focus === 'function') {
      toggle.focus({ preventScroll: true });
    }
  };

  // Ensure initial ARIA state matches markup cleanly without hiding a shared desktop nav container.
  const initialOpen = toggle.getAttribute('aria-expanded') === 'true' && (!usesHiddenAttr || !drawer.hidden);
  setOpen(initialOpen);

  toggle.addEventListener('click', event => {
    const nextOpen = !isOpen();
    const viaKeyboard = event.detail === 0;
    setOpen(nextOpen, {
      returnFocus: !nextOpen && viaKeyboard,
      focusFirst: nextOpen && viaKeyboard,
    });
  });

  drawer.addEventListener('click', event => {
    if (!isOpen()) return;
    const linkOrClose = event.target.closest('a[href], [data-nav-close]');
    if (linkOrClose && drawer.contains(linkOrClose)) {
      setOpen(false);
    }
  });

  document.addEventListener('click', event => {
    if (!isOpen()) return;
    const target = event.target;
    if (!(target instanceof Node)) return;
    if (drawer.contains(target) || toggle.contains(target)) return;
    setOpen(false);
  });

  document.addEventListener('keydown', event => {
    if (!isOpen()) return;

    if (event.key === 'Escape') {
      event.preventDefault();
      setOpen(false, { returnFocus: true });
      return;
    }

    if (event.key === 'Tab') {
      const drawerFocusables = [...drawer.querySelectorAll(FOCUSABLE_SELECTOR)].filter(
        isElementVisible,
      );
      const trapItems = isElementVisible(toggle)
        ? [toggle, ...drawerFocusables]
        : drawerFocusables;
      if (!trapItems.length) return;

      const first = trapItems[0];
      const last = trapItems[trapItems.length - 1];
      const active = document.activeElement;

      if (event.shiftKey) {
        if (active === first || !trapItems.includes(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || !trapItems.includes(active)) {
        event.preventDefault();
        first.focus();
      }
    }
  });

  window.addEventListener(
    'resize',
    () => {
      if (!isOpen()) return;
      if (!isElementVisible(toggle)) {
        setOpen(false);
      }
    },
    { passive: true },
  );
}

/* 2. Hero Entrance (Single Restrained Moment) */
function initHeroEntrance() {
  if (prefersReducedMotion()) return;

  const turns = [...document.querySelectorAll('[data-hero-turn]')];
  const safety = document.querySelector('[data-hero-safety]');
  const sample = safety || turns[0];
  if (!sample || typeof sample.animate !== 'function') return;

  const animations = [];
  const turnStartDelay = 60;
  const turnStepDelay = 240;
  const turnDuration = 220;

  turns.forEach((turn, index) => {
    const anim = turn.animate(
      [
        { opacity: 0, transform: 'translateY(4px)' },
        { opacity: 1, transform: 'translateY(0)' },
      ],
      {
        duration: turnDuration,
        delay: turnStartDelay + index * turnStepDelay,
        easing: 'ease-out',
        fill: 'backwards',
      },
    );
    animations.push(anim);
  });

  if (safety) {
    const safetyDelay = turns.length
      ? turnStartDelay + turns.length * turnStepDelay + 80
      : 100;
    const safetyAnim = safety.animate(
      [
        { opacity: 0, transform: 'translateY(8px)' },
        { opacity: 1, transform: 'translateY(0)' },
      ],
      {
        duration: 240,
        delay: safetyDelay,
        easing: 'ease-out',
        fill: 'backwards',
      },
    );
    animations.push(safetyAnim);
  }

  if (typeof window.matchMedia === 'function') {
    const mql = window.matchMedia('(prefers-reduced-motion: reduce)');
    const cancelOnReducedMotion = event => {
      if (!event.matches) return;
      for (const anim of animations) {
        try {
          anim.cancel();
        } catch {
          // Ignore completed or cancelled animations.
        }
      }
    };
    if (typeof mql.addEventListener === 'function') {
      mql.addEventListener('change', cancelOnReducedMotion, { once: true });
    }
  }
}

/* Helper: collapse transient expanders inside a section/panel when switching tabs */
function resetTransientExpanders(root = document) {
  for (const btn of root.querySelectorAll('[data-toggle-sources]')) {
    btn.setAttribute('aria-expanded', 'false');
    btn.classList.remove('is-active');
  }
  for (const tray of root.querySelectorAll('[data-source-tray]')) {
    tray.hidden = true;
    tray.classList.remove('is-open');
  }
  for (const btn of root.querySelectorAll('[data-toggle-reason]')) {
    btn.setAttribute('aria-expanded', 'false');
    btn.classList.remove('is-active');
  }
  for (const box of root.querySelectorAll('[data-reason-box]')) {
    box.hidden = true;
    box.classList.remove('is-open');
  }
}

/* 3. Screen 3 WAI-ARIA Tabs (Before · During · After) */
function initConversationTabs() {
  const tablists = [...document.querySelectorAll('[role="tablist"]')];
  if (!tablists.length) return;

  for (const tablist of tablists) {
    const tabs = [...tablist.querySelectorAll('[role="tab"]')];
    if (!tabs.length) continue;

    const scopeRoot = tablist.closest('section') || document;

    let activeTab =
      tabs.find(tab => tab.getAttribute('aria-selected') === 'true') || tabs[0];

    const syncTabs = (selectedTab, { moveFocus = false, clearTransient = false } = {}) => {
      activeTab = selectedTab;

      for (const tab of tabs) {
        const isSelected = tab === selectedTab;
        tab.setAttribute('aria-selected', String(isSelected));
        tab.tabIndex = isSelected ? 0 : -1;
        tab.classList.toggle('is-active', isSelected);

        const panelId = tab.getAttribute('aria-controls');
        const panel = panelId ? document.getElementById(panelId) : null;
        if (panel) {
          panel.hidden = !isSelected;
          panel.classList.toggle('is-active', isSelected);
        }
      }

      if (clearTransient) {
        resetTransientExpanders(scopeRoot);
      }

      if (tablist.scrollWidth > tablist.clientWidth) {
        const left = selectedTab.offsetLeft;
        const right = left + selectedTab.offsetWidth;
        if (left < tablist.scrollLeft) {
          tablist.scrollTo({
            left: Math.max(0, left - 16),
            behavior: prefersReducedMotion() ? 'auto' : 'smooth',
          });
        } else if (right > tablist.scrollLeft + tablist.clientWidth) {
          tablist.scrollTo({
            left: right - tablist.clientWidth + 16,
            behavior: prefersReducedMotion() ? 'auto' : 'smooth',
          });
        }
      }

      if (moveFocus && typeof selectedTab.focus === 'function') {
        selectedTab.focus();
      }
    };

    // Sync initial state without wiping server-rendered open state on initial render.
    syncTabs(activeTab, { moveFocus: false, clearTransient: false });

    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => {
        const changed = tab !== activeTab;
        syncTabs(tab, { moveFocus: false, clearTransient: changed });
      });

      tab.addEventListener('keydown', event => {
        let nextIndex = -1;
        if (event.key === 'ArrowRight') {
          nextIndex = (index + 1) % tabs.length;
        } else if (event.key === 'ArrowLeft') {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === 'Home') {
          nextIndex = 0;
        } else if (event.key === 'End') {
          nextIndex = tabs.length - 1;
        }
        if (nextIndex < 0) return;

        event.preventDefault();
        const nextTab = tabs[nextIndex];
        const changed = nextTab !== activeTab;
        syncTabs(nextTab, { moveFocus: true, clearTransient: changed });
      });
    });
  }
}

function parseUtteranceKeys(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[\s,|]+/)
    .map(token => token.trim())
    .filter(Boolean);
}

function getNoteLinkKeys(el) {
  const keys = parseUtteranceKeys(el.dataset.linkUtterance);
  if (el.hasAttribute('data-link-agenda')) {
    const agendaVal = el.dataset.linkAgenda || 'agenda';
    for (const token of parseUtteranceKeys(agendaVal)) {
      if (!keys.includes(token)) keys.push(token);
    }
  }
  return keys;
}

function makeKeyboardActivatable(el, handler) {
  const isNativeControl = el.tagName === 'BUTTON' || el.tagName === 'A';
  if (!isNativeControl && !el.hasAttribute('tabindex')) {
    el.tabIndex = 0;
  }
  el.addEventListener('click', handler);
  if (!isNativeControl) {
    el.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        handler(event);
      }
    });
  }
}

/* 4. Bidirectional Linked Evidence & Exam-Room Interactive Controls (Tab 2 & Tab 3) */
function initExamRoomControls() {
  const noteItems = [
    ...document.querySelectorAll('[data-link-utterance], [data-link-agenda]'),
  ];
  const sourceItems = [...document.querySelectorAll('[data-utterance-id]')];

  if (noteItems.length || sourceItems.length) {
    const applyLinkedHighlight = (activeKeys, originSide) => {
      const keySet = new Set(activeKeys);
      const matchedNotes = [];
      const matchedSources = [];

      for (const noteEl of noteItems) {
        const keys = getNoteLinkKeys(noteEl);
        const matched = keys.some(key => keySet.has(key));
        noteEl.classList.toggle('is-linked', matched);
        if (noteEl.tagName === 'BUTTON' || noteEl.hasAttribute('aria-pressed')) {
          noteEl.setAttribute('aria-pressed', String(matched));
        }
        if (matched) matchedNotes.push(noteEl);
      }

      for (const sourceEl of sourceItems) {
        const keys = parseUtteranceKeys(sourceEl.dataset.utteranceId);
        const matched = keys.some(key => keySet.has(key));
        sourceEl.classList.toggle('is-linked', matched);
        if (sourceEl.tagName === 'BUTTON' || sourceEl.hasAttribute('aria-pressed')) {
          sourceEl.setAttribute('aria-pressed', String(matched));
        }
        if (matched) matchedSources.push(sourceEl);
      }

      const counterparts = originSide === 'note' ? matchedSources : matchedNotes;
      const visibleTarget = counterparts.find(isElementVisible);
      if (
        visibleTarget &&
        typeof visibleTarget.scrollIntoView === 'function' &&
        isOutOfViewport(visibleTarget)
      ) {
        visibleTarget.scrollIntoView({
          behavior: prefersReducedMotion() ? 'auto' : 'smooth',
          block: 'nearest',
        });
      }
    };

    for (const noteEl of noteItems) {
      makeKeyboardActivatable(noteEl, () => {
        const keys = getNoteLinkKeys(noteEl);
        if (keys.length) applyLinkedHighlight(keys, 'note');
      });
    }

    for (const sourceEl of sourceItems) {
      makeKeyboardActivatable(sourceEl, () => {
        const keys = parseUtteranceKeys(sourceEl.dataset.utteranceId);
        if (keys.length) applyLinkedHighlight(keys, 'source');
      });
    }
  }

  // [data-toggle-sources] -> [data-source-tray]
  for (const btn of document.querySelectorAll('[data-toggle-sources]')) {
    const controlledId = btn.getAttribute('aria-controls');
    const tray =
      (controlledId && document.getElementById(controlledId)) ||
      btn
        .closest('[role="tabpanel"], .safety-card, .app-frame')
        ?.querySelector('[data-source-tray]') ||
      document.querySelector('[data-source-tray]');
    if (!tray) continue;

    const initialOpen =
      btn.getAttribute('aria-expanded') === 'true' && !tray.hasAttribute('hidden');
    btn.setAttribute('aria-expanded', String(initialOpen));
    btn.classList.toggle('is-active', initialOpen);
    tray.hidden = !initialOpen;
    tray.classList.toggle('is-open', initialOpen);

    btn.addEventListener('click', () => {
      const nextOpen = btn.getAttribute('aria-expanded') !== 'true';
      btn.setAttribute('aria-expanded', String(nextOpen));
      btn.classList.toggle('is-active', nextOpen);
      tray.hidden = !nextOpen;
      tray.classList.toggle('is-open', nextOpen);
    });
  }

  // [data-toggle-reason] -> [data-reason-box]
  for (const btn of document.querySelectorAll('[data-toggle-reason]')) {
    const controlledId = btn.getAttribute('aria-controls');
    const reasonBox =
      (controlledId && document.getElementById(controlledId)) ||
      btn
        .closest('[role="tabpanel"], .safety-card, .app-frame')
        ?.querySelector('[data-reason-box]') ||
      document.querySelector('[data-reason-box]');
    if (!reasonBox) continue;

    const ensureReasonPreviewText = () => {
      const targetTextEl = reasonBox.querySelector('[data-reason-text]') || reasonBox;
      const existing = (targetTextEl.textContent || '').trim();
      if (!existing) {
        targetTextEl.textContent = REASON_PREVIEW_TEXT;
      }
    };

    ensureReasonPreviewText();

    const initialOpen =
      btn.getAttribute('aria-expanded') === 'true' && !reasonBox.hasAttribute('hidden');
    btn.setAttribute('aria-expanded', String(initialOpen));
    btn.classList.toggle('is-active', initialOpen);
    reasonBox.hidden = !initialOpen;
    reasonBox.classList.toggle('is-open', initialOpen);

    btn.addEventListener('click', () => {
      const nextOpen = btn.getAttribute('aria-expanded') !== 'true';
      if (nextOpen) ensureReasonPreviewText();
      btn.setAttribute('aria-expanded', String(nextOpen));
      btn.classList.toggle('is-active', nextOpen);
      reasonBox.hidden = !nextOpen;
      reasonBox.classList.toggle('is-open', nextOpen);
    });
  }

  // [data-demo-action="sign-note" | "publish-pvs"] -> [data-demo-feedback]
  const demoButtons = [...document.querySelectorAll('[data-demo-action]')];
  const feedbackInitialState = new WeakMap();

  const resolveFeedbackEl = btn => {
    const action = btn.dataset.demoAction || '';
    const controlledId = btn.getAttribute('aria-controls');
    return (
      (action && document.querySelector(`[data-demo-feedback="${action}"]`)) ||
      (controlledId && document.getElementById(controlledId)) ||
      btn
        .closest('.subpanel, .summary-actions, .draft-note, .visit-summary, [role="tabpanel"], .app-frame')
        ?.querySelector('[data-demo-feedback]') ||
      document.querySelector('[data-demo-feedback]')
    );
  };

  for (const btn of demoButtons) {
    const action = btn.dataset.demoAction || '';
    const message = DEMO_MESSAGES[action];
    const feedbackEl = resolveFeedbackEl(btn);
    if (!message || !feedbackEl) continue;

    if (!feedbackInitialState.has(feedbackEl)) {
      feedbackInitialState.set(feedbackEl, {
        text: feedbackEl.textContent || '',
        hidden: feedbackEl.hidden,
      });
    }

    if (!btn.hasAttribute('aria-pressed')) {
      btn.setAttribute('aria-pressed', 'false');
    }

    btn.addEventListener('click', () => {
      const nextActive = btn.getAttribute('aria-pressed') !== 'true';

      if (nextActive) {
        for (const otherBtn of demoButtons) {
          if (otherBtn !== btn && resolveFeedbackEl(otherBtn) === feedbackEl) {
            otherBtn.setAttribute('aria-pressed', 'false');
            otherBtn.classList.remove('is-confirmed');
          }
        }
        btn.setAttribute('aria-pressed', 'true');
        btn.classList.add('is-confirmed');
        feedbackEl.textContent = message;
        feedbackEl.hidden = false;
        feedbackEl.classList.add('is-visible');
      } else {
        btn.setAttribute('aria-pressed', 'false');
        btn.classList.remove('is-confirmed');
        const initial = feedbackInitialState.get(feedbackEl);
        if (initial) {
          feedbackEl.textContent = initial.text;
          feedbackEl.hidden = initial.hidden;
        }
        feedbackEl.classList.remove('is-visible');
      }
    });
  }
}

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

  let copied = false;
  try {
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    copied = document.execCommand('copy');
  } catch {
    copied = false;
  } finally {
    textarea.remove();
    if (triggerEl && typeof triggerEl.focus === 'function') {
      triggerEl.focus({ preventScroll: true });
    }
  }
  return copied;
}

/* 5. Quickstart Copy-to-Clipboard (#explore) */
function initQuickstartCopy() {
  const copyButtons = [...document.querySelectorAll('[data-copy-commands]')];
  if (!copyButtons.length) return;

  for (const copyBtn of copyButtons) {
    const scope =
      copyBtn.closest('.explore-card, article, #explore, #quickstart, section') || document;
    const sourceEl =
      scope.querySelector('[data-copy-source]') ||
      document.querySelector('#explore [data-copy-source], [data-copy-source]');
    const statusEl =
      scope.querySelector('[data-copy-status]') ||
      document.querySelector('#explore [data-copy-status], [data-copy-status]');
    if (!sourceEl) continue;

    const labelTarget = copyBtn.querySelector('[data-copy-label]') || copyBtn;
    const idleLabel = (labelTarget.textContent || 'Copy commands').trim() || 'Copy commands';
    const statusInitiallyHidden = statusEl ? statusEl.hidden : false;
    let resetTimer = 0;

    const resetCopyUi = () => {
      window.clearTimeout(resetTimer);
      labelTarget.textContent = idleLabel;
      delete copyBtn.dataset.copied;
      if (statusEl) {
        statusEl.textContent = '';
        statusEl.hidden = statusInitiallyHidden;
      }
    };

    const showCopiedUi = () => {
      window.clearTimeout(resetTimer);
      labelTarget.textContent = 'Copied';
      copyBtn.dataset.copied = 'true';
      if (statusEl) {
        statusEl.hidden = false;
        statusEl.textContent = 'Commands copied to clipboard.';
      }
      resetTimer = window.setTimeout(resetCopyUi, 2500);
    };

    copyBtn.addEventListener('click', () => {
      const commands = (sourceEl.textContent || '').trim();
      if (!commands) return;

      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        showCopiedUi();
        navigator.clipboard.writeText(commands).catch(() => {
          if (!copyViaTextareaFallback(commands, copyBtn)) {
            resetCopyUi();
          }
        });
        return;
      }

      if (copyViaTextareaFallback(commands, copyBtn)) {
        showCopiedUi();
      }
    });
  }
}

function init() {
  initSiteNav();
  initHeroEntrance();
  initConversationTabs();
  initExamRoomControls();
  initQuickstartCopy();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init, { once: true });
} else {
  init();
}
