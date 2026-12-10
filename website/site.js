/*
  NextEHR product website interactive behavior (site.js).
  Scoped strictly to:
    1. #cockpit — deterministic 4-valued clinical safety order simulator (Maria Elena Garcia fixture)
    2. #quickstart — local command block copy-to-clipboard with status feedback
  Does not touch or duplicate Taste Skill system.js, motion.js, layout.js, or diagrams/mount.js behavior.
*/

const READSET_DIGEST = 'safety_readset_sha256: 9f4c8e2a17b04d31c6e8502f4a91d71b3e08c4f2a6b91e70d3c58a14f209e6b1';

const CITE_DETAILS = Object.freeze({
  'cite:AllergyIntolerance/allergy-pcn#v1':
    'AllergyIntolerance/allergy-pcn#v1 · ClinicianVerified · Confirmed penicillin allergy (anaphylaxis / airway edema)',
  'cite:Condition/cond-ckd3b#v1':
    'Condition/cond-ckd3b#v1 · ClinicianVerified · SNOMED CT 700379002 Chronic kidney disease stage 3B (active)',
  'cite:Observation/obs-egfr-2#v1':
    'Observation/obs-egfr-2#v1 · ClinicianVerified · LOINC 98979-8 eGFR (CKD-EPI 2021) 28.0 mL/min/1.73m² (final)',
  'cite:MedicationRequest/med-warfarin#v2':
    'MedicationRequest/med-warfarin#v2 · ClinicianVerified · RxNorm 11289 Warfarin 5 mg oral once daily (active)',
  'cite:Observation/obs-inr-1#v1':
    'Observation/obs-inr-1#v1 · ClinicianVerified · LOINC 6301-6 INR 2.4 (final)',
  'cite:MedicationRequest/med-quarantined-modext#v1':
    'MedicationRequest/med-quarantined-modext#v1 · External HIE · Clopidogrel 75 mg quarantined (unrecognized modifierExtension)',
  'cite:Observation/obs-wt-1#v1':
    'Observation/obs-wt-1#v1 · ClinicianVerified · LOINC 29463-7 Body Weight 58.0 kg (final)',
  'cite:Observation/obs-scr-2#v1':
    'Observation/obs-scr-2#v1 · ClinicianVerified · LOINC 2160-0 Serum Creatinine 1.92 mg/dL / 169.7 umol/L (final)',
  'cite:AllergyIntolerance/allergy-sulfa-text#v1':
    'AllergyIntolerance/allergy-sulfa-text#v1 · PatientSelfReported · Uncoded Sulfonamides - hives (unconfirmed)',
});

const ORDERS = Object.freeze({
  amoxicillin: Object.freeze({
    label: 'Amoxicillin 500 mg TID',
    code: 'RxNorm 723',
    verdict: 'Block',
    verdictKey: 'block',
    glyph: '✕',
    ruleId: 'ALLERGY-DIRECT-CLASS',
    finding:
      'Confirmed high-criticality penicillin allergy (anaphylaxis / airway edema) contraindicates amoxicillin.',
    citations: Object.freeze(['cite:AllergyIntolerance/allergy-pcn#v1']),
    commitRule:
      'Blocked. Overriding a Block in live_phi mode requires a clinician-role JWT, written clinical justification, a matching safety_readset_sha256 digest, and a single-use step-up PIN challenge.',
  }),
  ibuprofen: Object.freeze({
    label: 'Ibuprofen 600 mg TID',
    code: 'RxNorm 5640',
    verdict: 'Block',
    verdictKey: 'block',
    glyph: '✕',
    ruleId: 'COND-NSAID-CKD · DDI-WARFARIN-NSAID',
    finding:
      'Ibuprofen is contraindicated at eGFR 28 mL/min/1.73m² (KDIGO G4; problem list records Condition/cond-ckd3b) and compounds gastrointestinal bleeding risk with active warfarin 5 mg daily at INR 2.4.',
    citations: Object.freeze([
      'cite:Condition/cond-ckd3b#v1',
      'cite:Observation/obs-egfr-2#v1',
      'cite:MedicationRequest/med-warfarin#v2',
      'cite:Observation/obs-inr-1#v1',
    ]),
    commitRule:
      'Blocked. Overriding a Block in live_phi mode requires a clinician-role JWT, written clinical justification, a matching safety_readset_sha256 digest, and a single-use step-up PIN challenge.',
  }),
  clopidogrel: Object.freeze({
    label: 'Clopidogrel 75 mg',
    code: 'RxNorm 32968',
    verdict: 'Indeterminate',
    verdictKey: 'indeterminate',
    glyph: '?',
    ruleId: 'QUARANTINED-SAFETY-RESOURCE · DDI-ANTICOAG-ANTIPLATELET',
    finding:
      'External HIE record MedicationRequest/med-quarantined-modext#v1 (Clopidogrel 75 mg) carries an unrecognized modifierExtension and is quarantined from automatic clearance alongside active warfarin 5 mg daily (INR 2.4).',
    citations: Object.freeze([
      'cite:MedicationRequest/med-quarantined-modext#v1',
      'cite:MedicationRequest/med-warfarin#v2',
      'cite:Observation/obs-inr-1#v1',
    ]),
    commitRule:
      'Requires clinician review of quarantined record plus clinician-role JWT and matching safety_readset_sha256 (out-of-lexicon drugs outside the 78-drug pack also return LEXICON-UNCODED-DRUG Indeterminate, never silent Pass).',
  }),
  ceftriaxone: Object.freeze({
    label: 'Ceftriaxone 1000 mg daily',
    code: 'RxNorm 2193',
    verdict: 'Warn',
    verdictKey: 'warn',
    glyph: '!',
    ruleId: 'ALLERGY-LOW-CROSS-REACTIVITY',
    finding:
      'Third-generation methoxyimino R1 side-chain has low cross-reactivity with penicillin; review prior high-criticality reaction history before administration. No renal dose block at eGFR 28.',
    citations: Object.freeze([
      'cite:AllergyIntolerance/allergy-pcn#v1',
      'cite:Observation/obs-egfr-2#v1',
    ]),
    commitRule:
      'Signable with clinician-role JWT, warning acknowledgment, and matching safety_readset_sha256 (returns 409 Conflict on chart drift).',
  }),
  amlodipine: Object.freeze({
    label: 'Amlodipine 5 mg daily',
    code: 'RxNorm 17767',
    verdict: 'Pass',
    verdictKey: 'pass',
    glyph: '✓',
    ruleId: 'CANDIDATE-DRUG-PASS',
    finding:
      'No allergy cross-reactivity, renal clearance block, QTc stack, Beers criteria alert, or warfarin interaction on candidate drug rules (5 mg/day within 10 mg/day ceiling).',
    citations: Object.freeze([
      'cite:Observation/obs-egfr-2#v1',
      'cite:MedicationRequest/med-warfarin#v2',
    ]),
    commitRule:
      'Candidate drug rules pass; commit locks against safety_readset_sha256 with a clinician-role JWT once chart-level quarantined HIE records are reviewed.',
  }),
});

function createCitationPill(citeKey, selected) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = selected ? 'sim-cite is-selected' : 'sim-cite';
  btn.dataset.cite = citeKey;
  btn.setAttribute('aria-pressed', String(selected));

  const open = document.createElement('span');
  open.textContent = '[';
  const close = document.createElement('span');
  close.textContent = ']';

  btn.append(open, document.createTextNode(citeKey), close);
  return btn;
}

function initSafetySimulator() {
  const cockpit = document.getElementById('cockpit');
  if (!cockpit) return;

  const radioButtons = [...cockpit.querySelectorAll('[data-sim-order]')];
  const panel = cockpit.querySelector('[data-sim-panel]');
  if (!radioButtons.length || !panel) return;

  const labelEl = panel.querySelector('[data-sim-order-label]');
  const codeEl = panel.querySelector('[data-sim-order-code]');
  const badgeEl = panel.querySelector('[data-sim-verdict-badge]');
  const glyphEl = panel.querySelector('[data-sim-verdict-glyph]');
  const verdictTextEl = panel.querySelector('[data-sim-verdict-text]');
  const ruleEl = panel.querySelector('[data-sim-rule]');
  const findingEl = panel.querySelector('[data-sim-finding]');
  const citationsEl = panel.querySelector('[data-sim-citations]');
  const citeDetailEl = panel.querySelector('[data-sim-cite-detail]');
  const commitEl = panel.querySelector('[data-sim-commit]');
  const digestEl = panel.querySelector('[data-sim-digest]');

  const selectCitation = citeKey => {
    if (!citationsEl) return;
    for (const pill of citationsEl.querySelectorAll('[data-cite]')) {
      const on = pill.dataset.cite === citeKey;
      pill.classList.toggle('is-selected', on);
      pill.setAttribute('aria-pressed', String(on));
    }
    if (citeDetailEl) {
      citeDetailEl.textContent = CITE_DETAILS[citeKey] || citeKey.replace(/^cite:/, '');
    }
  };

  if (citationsEl) {
    for (const existingPill of citationsEl.querySelectorAll('[data-cite]')) {
      existingPill.setAttribute(
        'aria-pressed',
        String(existingPill.classList.contains('is-selected')),
      );
    }
    citationsEl.addEventListener('click', event => {
      const pill = event.target.closest('[data-cite]');
      if (!pill || !citationsEl.contains(pill)) return;
      selectCitation(pill.dataset.cite);
    });
  }

  let activeKey =
    radioButtons.find(btn => btn.getAttribute('aria-checked') === 'true')?.dataset.simOrder ||
    'amoxicillin';

  const selectOrder = (orderKey, moveFocus = false) => {
    const record = ORDERS[orderKey];
    if (!record) return;
    activeKey = orderKey;

    for (const btn of radioButtons) {
      const isSelected = btn.dataset.simOrder === orderKey;
      btn.setAttribute('aria-checked', String(isSelected));
      btn.tabIndex = isSelected ? 0 : -1;
      btn.classList.toggle('is-active', isSelected);
      if (isSelected && moveFocus) btn.focus();
    }

    if (labelEl) labelEl.textContent = record.label;
    if (codeEl) codeEl.textContent = record.code;
    if (badgeEl) badgeEl.dataset.verdict = record.verdictKey;
    if (glyphEl) glyphEl.textContent = record.glyph;
    if (verdictTextEl) verdictTextEl.textContent = record.verdict;
    if (ruleEl) ruleEl.textContent = record.ruleId;
    if (findingEl) findingEl.textContent = record.finding;
    if (commitEl) commitEl.textContent = record.commitRule;
    if (digestEl) digestEl.textContent = READSET_DIGEST;

    if (citationsEl) {
      const pills = record.citations.map((citeKey, index) =>
        createCitationPill(citeKey, index === 0),
      );
      citationsEl.replaceChildren(...pills);
      if (record.citations[0]) selectCitation(record.citations[0]);
    }
  };

  radioButtons.forEach((btn, index) => {
    btn.addEventListener('click', () => {
      if (btn.dataset.simOrder !== activeKey) {
        selectOrder(btn.dataset.simOrder, false);
      }
    });

    btn.addEventListener('keydown', event => {
      let nextIndex = -1;
      if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
        nextIndex = (index + 1) % radioButtons.length;
      } else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') {
        nextIndex = (index - 1 + radioButtons.length) % radioButtons.length;
      } else if (event.key === 'Home') {
        nextIndex = 0;
      } else if (event.key === 'End') {
        nextIndex = radioButtons.length - 1;
      }
      if (nextIndex < 0) return;
      event.preventDefault();
      const target = radioButtons[nextIndex];
      if (target?.dataset.simOrder) {
        selectOrder(target.dataset.simOrder, true);
      }
    });
  });

  // Preserve server-rendered amoxicillin initial frame untouched; sync only if markup selected another radio.
  if (activeKey !== 'amoxicillin' && ORDERS[activeKey]) {
    selectOrder(activeKey, false);
  }
}

async function writeClipboardText(text, triggerEl) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback on non-secure HTTP or restricted contexts.
    }
  }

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

function initQuickstartCopy() {
  const section = document.getElementById('quickstart');
  if (!section) return;

  const copyBtn = section.querySelector('[data-copy-commands]');
  const sourceEl = section.querySelector('[data-copy-source]') || section.querySelector('pre code');
  const statusEl = section.querySelector('[data-copy-status]');
  if (!copyBtn || !sourceEl) return;

  const idleLabel = (copyBtn.textContent || 'Copy commands').trim();
  let resetTimer = 0;

  copyBtn.addEventListener('click', async () => {
    const commands = (sourceEl.textContent || '').trim();
    if (!commands) return;

    const ok = await writeClipboardText(commands, copyBtn);
    if (!ok) return;

    window.clearTimeout(resetTimer);
    copyBtn.textContent = 'Copied';
    copyBtn.dataset.copied = 'true';
    if (statusEl) statusEl.textContent = 'Commands copied to clipboard.';

    resetTimer = window.setTimeout(() => {
      copyBtn.textContent = idleLabel;
      delete copyBtn.dataset.copied;
      if (statusEl) statusEl.textContent = '';
    }, 2500);
  });
}

function init() {
  initSafetySimulator();
  initQuickstartCopy();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init, { once: true });
} else {
  init();
}
