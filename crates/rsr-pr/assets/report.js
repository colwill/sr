// rsr pr: the review record of one change, as a person reads it. Everything renders from the JSON block in
// the page, and nothing on it asks a server.
// The summary leads and every section starts folded. A reader sees what needs them first and opens the rest
// only to check it. The page follows ccc's change report, so its helpers and classes are the same.
const R = JSON.parse(document.getElementById('rsr-report').textContent);
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const arr = v => (Array.isArray(v) ? v : []);
const obj = v => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const num = v => Number(v || 0).toLocaleString('en');
const plural = (k, one, many) => `${num(k)} ${k === 1 ? one : (many || one + 's')}`;
const short = (sha, n = 10) => String(sha || '').slice(0, n);
// "A", "A and B", "A, B and C", for names that are already escaped
const andList = list => {
  const a = arr(list);
  return a.length < 2 ? a.join('') : `${a.slice(0, -1).join(', ')} and ${a[a.length - 1]}`;
};

const TONE = {
  good: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  warn: 'bg-amber-50 text-amber-800 ring-amber-600/25',
  bad: 'bg-rose-50 text-rose-700 ring-rose-600/20',
  info: 'bg-sky-50 text-sky-700 ring-sky-600/20',
  brand: 'bg-rsr-100 text-rsr-800 ring-rsr-600/20',
  muted: 'bg-neutral-100 text-neutral-600 ring-neutral-500/15',
};
const pill = (text, tone, title) =>
  `<span${title ? ` title="${esc(title)}"` : ''} class="inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[tone] || TONE.muted}">${text}</span>`;
const code = (t, title) =>
  `<code${title ? ` title="${esc(title)}"` : ''} class="inline-block whitespace-nowrap rounded bg-neutral-100 px-1.5 py-0.5 font-mono text-xs text-neutral-800 ring-1 ring-inset ring-neutral-200">${esc(t)}</code>`;
const chip = s => `<span class="inline-flex whitespace-nowrap rounded-md bg-neutral-100 px-2 py-0.5 font-mono text-xs text-neutral-700 ring-1 ring-inset ring-neutral-200">${esc(s)}</span>`;
const span = (a, b) => (b && b !== a ? `${a}&ndash;${b}` : `${a}`);
const loc = (file, a, b) =>
  `<span class="break-all font-mono text-xs text-neutral-500">${esc(file)}${a ? `<span class="text-neutral-400">:${span(a, b)}</span>` : ''}</span>`;
const muted = text => `<p class="text-sm text-neutral-500">${text}</p>`;
const eyebrow = text => `<h3 class="mb-3 text-xs font-semibold uppercase tracking-wide text-neutral-500">${text}</h3>`;
const para = text => `<p class="whitespace-pre-line text-sm leading-6 text-neutral-800">${esc(text)}</p>`;
const ICON = {
  check: '<svg class="h-5 w-5 shrink-0 text-emerald-600" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>',
  bad: '<svg class="h-5 w-5 shrink-0 text-rose-600" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/></svg>',
  warn: '<svg class="h-5 w-5 shrink-0 text-amber-500" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path stroke-linecap="round" d="M12 8v4m0 4h.01"/></svg>',
  info: '<svg class="h-5 w-5 shrink-0 text-neutral-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path stroke-linecap="round" d="M12 11v5m0-8h.01"/></svg>',
  wait: '<svg class="h-5 w-5 shrink-0 text-amber-500" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path stroke-linecap="round" stroke-linejoin="round" d="M12 7v5l3 2"/></svg>',
  todo: '<svg class="h-5 w-5 shrink-0 text-neutral-300" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/></svg>',
  chev: '<svg class="chev h-5 w-5 shrink-0 text-neutral-400 transition-transform" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7"/></svg>',
};
// The page's arrow, drawn in the wordmark's language rather than borrowed from a font: a heavy shaft leaning
// forward like the lettering, its tail cut at 45 degrees like the R's wedge. It takes the size and colour of
// the text it sits in. `label` is what it says to a screen reader; without one it is decoration.
const arrow = label => `<svg class="rsr-arrow" viewBox="0 0 26 16"${label ? ` role="img" aria-label="${esc(label)}"` : ' aria-hidden="true"'}><path transform="skewX(-12) translate(3.4 0)" d="M0 10L4 6H14V0.5L22 8L14 15.5V10Z"/></svg>`;
const TO = arrow('to');
// a fold inside a section: a quiet row that opens onto its detail, closed until the reader opens it
const fold = (summary, body) => `
  <details class="rounded-lg border border-neutral-200">
    <summary class="flex cursor-pointer select-none items-center gap-3 rounded-lg px-4 py-2.5 text-sm hover:bg-neutral-50">
      <span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">${summary}</span>${ICON.chev}
    </summary>
    <div class="border-t border-neutral-100 px-4 py-3">${body}</div>
  </details>`;
const safeUrl = u => (/^https?:\/\//i.test(String(u || '')) ? esc(u) : '');
const when = ts => { if (!ts) return '-'; const d = new Date(ts); return isNaN(d) ? esc(ts) : esc(d.toLocaleString()); };
// a stored record, linked where the records can be browsed online
const recordLink = r => {
  if (!r || !r.name) return '';
  return safeUrl(r.url)
    ? `<a href="${safeUrl(r.url)}" target="_blank" rel="noopener" class="break-all font-mono text-xs text-rsr-700 hover:underline">${esc(r.name)}</a>`
    : `<span class="break-all font-mono text-xs text-neutral-500">${esc(r.name)}</span>`;
};
const footnote = html => `<p class="mt-6 border-t border-neutral-100 pt-4 text-xs text-neutral-500">${html}</p>`;
// a signed statement: who, which key, when, and the note they left
const sigRow = s => `
  <li class="flex items-start gap-3">
    ${ICON.check}
    <div class="min-w-0 flex-1 text-sm">
      <span class="font-medium text-neutral-900">${esc(s.name)}</span>
      <span class="ml-1 font-mono text-xs text-neutral-400" title="${esc(`key ${s.signer}`)}">${esc(short(s.signer, 16))}</span>
      <span class="ml-1 text-xs text-neutral-500">${when(s.at)}</span>
      ${s.note ? `<p class="mt-0.5 text-neutral-600">${esc(s.note)}</p>` : ''}
    </div>
  </li>`;
const waitRow = name => `
  <li class="flex items-start gap-3">${ICON.wait}<span class="text-sm text-neutral-600">Waiting for <span class="font-medium text-neutral-900">${esc(name)}</span>.</span></li>`;
const ddRow = (k, v) => v ? `<div><dt class="text-xs font-semibold uppercase tracking-wide text-neutral-500">${k}</dt><dd class="mt-1 text-sm text-neutral-800">${v}</dd></div>` : '';

const ch = obj(R.change);
const steps = arr(R.steps);
const B = R.brief || null;
const L = obj(R.ledger);
const S = obj(R.signoff);
const checks = arr(R.checks);
const failed = checks.filter(c => !c.ok);
const flags = arr(B?.flags);
const required = flags.filter(f => f.required);
const ackNeed = Math.max(1, Number(B?.signers_needed || 1));
const unacked = required.filter(f => arr(f.acks).length < ackNeed);
const highFlags = flags.filter(f => f.severity === 'high');
const audits = arr(R.audits);
const current = audits.filter(a => a.current);
const older = audits.filter(a => !a.current);
const defects = current.reduce((n, a) => n + Number(a.defects || 0), 0);
const impact = B?.ccc || null;
const doneCount = steps.filter(s => s.state === 'done').length;
const next = steps.find(s => s.state !== 'done');
const signers = arr(S.signed).map(s => s.name);
const waiting = arr(S.missing);
// an audit can pass and still be out of date, when the code changed after the brief it judged
const auditStale = steps.some(s => s.key === 'audit' && s.state === 'stale');

const STATE = {
  done: { label: 'Done', fill: 'bg-emerald-600', icon: ICON.check },
  doing: { label: 'In progress', fill: 'bg-amber-400', icon: ICON.warn },
  stale: { label: 'Out of date', fill: 'bg-rose-600', icon: ICON.bad },
  todo: { label: 'Not started', fill: 'bg-neutral-200', icon: ICON.todo },
};
const stateOf = s => STATE[s.state] || STATE.todo;
// each step as the subject of a sentence, and what doing it next means
const NOUN = { intent: 'intent', ledger: 'ledger', brief: 'change brief', audit: 'sampling audit', decisions: 'decisions step', signoff: 'sign-off' };
const NEXT = {
  intent: 'writing and approving the intent', ledger: 'recording and closing the ledger', brief: 'reading the change brief and acknowledging its risk flags',
  audit: 'the sampling audit', decisions: 'recording the decisions', signoff: 'sign-off',
};

const engineers = arr(R.participants).map(p => p.name);
$('meta-schema').textContent = R.schema || '';
$('eyebrow').innerHTML = `Review record &middot; <span class="font-mono normal-case tracking-normal">${esc(ch.id)}</span>`;
$('headline').textContent = ch.title || ch.id || 'Untitled change';
{
  const verdict = [];
  if (R.complete) {
    verdict.push(`Every step is complete, and the change is signed off by ${andList(signers)}.`);
  } else {
    verdict.push(`${num(doneCount)} of ${num(steps.length)} steps ${doneCount === 1 ? 'is' : 'are'} complete.`);
    if (next) verdict.push(`The next step is ${NEXT[next.key] || next.name}.`);
    if (signers.length && waiting.length) verdict.push(`Sign-off is waiting for ${andList(waiting)}.`);
  }
  if (failed.length) verdict.push(`${plural(failed.length, 'verification check')} failed when this report was written.`);
  else if (checks.length) verdict.push('Every verification check passed when this report was written.');
  $('verdict').textContent = verdict.join(' ');
}
{
  const item = (k, v, mono = true) => `<div><dt class="text-xs uppercase tracking-wide text-neutral-500">${k}</dt><dd class="mt-0.5 ${mono ? 'font-mono ' : ''}text-neutral-200">${v}</dd></div>`;
  $('meta-line').innerHTML =
    item('Branch', `${esc(ch.branch || '-')} <span class="text-neutral-500">${TO} ${esc(ch.base || '-')}</span>`) +
    item('Commits', B ? `${esc(short(B.base))}<span class="text-neutral-500">..</span>${esc(short(B.head))}` : '-') +
    item('Mode', ch.mode === 'live' ? 'live, paired' : 'solo') +
    item(engineers.length === 1 ? 'Engineer' : 'Engineers', esc(engineers.join(', ') || ch.created_by_name || '-'), false) +
    item('Written', when(R.generated_at), false);
}

const tile = (label, value, note, tone) => `
  <div class="rounded-xl border border-neutral-200 bg-white p-5 shadow-sm">
    <div class="text-sm font-medium text-neutral-500">${label}</div>
    <div class="mt-1 text-3xl font-semibold ${tone || 'text-neutral-950'}">${value}</div>
    <div class="mt-1 text-xs text-neutral-500">${note}</div>
  </div>`;
{
  const t = obj(B?.totals);
  const sampled = new Set(current.flatMap(a => arr(obj(a.plan).sample)));
  const population = Math.max(0, ...current.map(a => Number(obj(a.plan).population || 0)));
  const allDone = current.length && current.every(a => a.complete);
  $('tiles').innerHTML =
    tile('Files changed', B ? num(t.files) : '-', B ? `+${num(t.added)} and &minus;${num(t.removed)} lines` : 'no change brief yet', 'text-rsr-700') +
    tile('Prompts recorded', num(L.prompts), L.entries ? `in ${plural(L.entries, 'ledger entry', 'ledger entries')}` : 'nothing recorded') +
    tile('Risk flags', B ? num(flags.length) : '-',
      !B ? 'no change brief yet' : !flags.length ? 'none raised' : required.length ? `${num(required.length - unacked.length)} of ${num(required.length)} acknowledged` : 'none need acknowledging',
      unacked.length ? 'text-rose-600' : highFlags.length ? 'text-amber-600' : flags.length ? 'text-neutral-950' : 'text-emerald-600') +
    tile('Hunks audited', current.length ? num(sampled.size) : '-',
      !current.length ? 'not audited yet' : auditStale ? `of ${num(population)}, but the code has changed since`
        : `of ${num(population)}, ${defects ? `${plural(defects, 'defect')} found` : allDone ? 'no defects found' : 'audit in progress'}`,
      defects || auditStale ? 'text-rose-600' : allDone ? 'text-emerald-600' : 'text-neutral-950');
}

// the steps: one whole, split by how far each step has come
$('steps-card').innerHTML = `
  <h2 class="font-display text-lg font-extrabold text-neutral-950">Review steps</h2>
  <p class="mt-1 text-sm text-neutral-500">${num(doneCount)} of ${num(steps.length)} steps ${doneCount === 1 ? 'is' : 'are'} complete.</p>
  <div class="mt-5 flex h-2 w-full gap-[2px] overflow-hidden rounded-full bg-neutral-100" role="img"
       aria-label="${esc(steps.map(s => `${s.name}: ${stateOf(s).label}`).join(', '))}">
    ${steps.map(s => `<div class="${stateOf(s).fill} h-full flex-1" title="${esc(`${s.name}: ${stateOf(s).label}`)}"></div>`).join('')}
  </div>
  <ol class="mt-4 space-y-2.5 text-sm">
    ${steps.map(s => `
      <li class="flex items-start gap-2">
        ${stateOf(s).icon}
        <div class="min-w-0 flex-1">
          <a href="#${esc(s.key)}" data-go="${esc(s.key)}" class="font-medium text-neutral-900 hover:text-rsr-700">${esc(s.name)}</a>
          <span class="ml-1 text-xs text-neutral-400">${stateOf(s).label}</span>
          <p class="text-xs text-neutral-500">${esc(s.detail)}</p>
        </div>
      </li>`).join('')}
  </ol>`;

{
  const attention = [];
  const need = (level, text, target) => attention.push({ level, text, target });
  const status = s => ` <span class="text-neutral-500">(${esc(s.detail)})</span>`;
  steps.filter(s => s.state === 'stale').forEach(s => need('bad', `<b>The ${NOUN[s.key] || esc(s.name)} is out of date.</b>${status(s)}`, s.key));
  if (failed.length) need('bad', `<b>${plural(failed.length, 'verification check')} failed.</b> Running ${code('rsr verify')} repeats the checks.`, 'checks');
  current.filter(a => a.complete && a.defects).forEach(a =>
    need('bad', `<b>${esc(a.auditor)} found ${plural(a.defects, 'defect')} in the audit sample.</b>`, 'audit'));
  if (unacked.length) need('bad', `<b>${plural(unacked.length, 'risk flag has', 'risk flags have')} not been acknowledged by every engineer.</b>`, 'flags');
  if (impact) {
    const untested = arr(impact.functions).filter(f => f.coverage === 'untested' || (!f.coverage && !f.tested));
    if (untested.length) {
      const shown = untested.slice(0, 3).map(f => code(f.name)).join(' ');
      need('bad', `<b>${plural(untested.length, 'changed function is', 'changed functions are')} not reached by any test.</b> ${shown}${untested.length > 3 ? ` <span class="text-neutral-400">and ${num(untested.length - 3)} more</span>` : ''}`, 'impact');
    }
    if (arr(impact.advisories).length) need('bad', `<b>The dependency changes bring in ${plural(impact.advisories.length, 'known advisory', 'known advisories')}.</b>`, 'impact');
  }
  const highAcked = highFlags.filter(f => !unacked.includes(f));
  if (highAcked.length) need('warn', `<b>${plural(highAcked.length, 'high-severity risk flag was', 'high-severity risk flags were')} raised.</b> Read the notes that were left when ${highAcked.length === 1 ? 'it was' : 'they were'} acknowledged.`, 'flags');
  steps.filter(s => s.state === 'todo' || s.state === 'doing').forEach(s => {
    if (s.key === 'signoff' && waiting.length) need('warn', `<b>Sign-off is waiting for ${andList(waiting.map(esc))}.</b>`, 'signoff');
    else need('warn', `<b>The ${NOUN[s.key] || esc(s.name)} is not complete.</b>${status(s)}`, s.key);
  });
  if (impact && !impact.tests_exact && arr(impact.test_commands).length) need('warn', '<b>ccc could not tie every change to a test.</b> Run the full test suite to be sure.', 'impact');

  $('attention').innerHTML = `
    <h2 class="font-display text-lg font-extrabold text-neutral-950">Needs your attention</h2>
    ${attention.length ? `
    <ul class="mt-4 space-y-3">
      ${attention.map(a => `
        <li class="flex items-start gap-3">
          ${ICON[a.level]}
          <div class="min-w-0 flex-1 text-sm leading-6 text-neutral-700">${a.text}
            <a href="#${a.target}" data-go="${a.target}" class="ml-1 whitespace-nowrap font-medium text-rsr-700 hover:text-rsr-900">Show ${arrow()}</a>
          </div>
        </li>`).join('')}
    </ul>` : `
    <div class="mt-4 flex items-start gap-3 rounded-lg bg-emerald-50 p-4 text-sm text-emerald-800">
      ${ICON.check}
      <p>Nothing stands out. Every step is complete, every risk flag that needs it is acknowledged, and every verification check passed.</p>
    </div>`}`;
}

const SECTIONS = [];
const section = s => SECTIONS.push(s);
const countBadge = (k, tone) => pill(num(k), tone || 'muted');

{
  const I = R.intent;
  if (!I) {
    section({ id: 'intent', nav: 'Intent', group: 'What was asked for', title: 'Intent contract', badge: 'not recorded', tone: 'bad',
      blurb: 'The problem, the acceptance criteria and the limits on what the change may touch.', body: muted('No intent contract was recorded for this change.') });
  } else {
    const pol = obj(I.policy);
    const acceptance = arr(I.acceptance);
    const outOfScope = arr(I.out_of_scope);
    const frozen = arr(I.frozen_tests);
    const policy = [
      arr(pol.allowed_paths).length ? `<li><span class="text-neutral-500">Only these paths may change.</span><div class="mt-1 flex flex-wrap gap-1">${pol.allowed_paths.map(p => code(p)).join('')}</div></li>` : '',
      arr(pol.denied_paths).length ? `<li><span class="text-neutral-500">These paths must not change.</span><div class="mt-1 flex flex-wrap gap-1">${pol.denied_paths.map(p => code(p)).join('')}</div></li>` : '',
      pol.max_changed_lines != null ? `<li><span class="text-neutral-500">At most ${num(pol.max_changed_lines)} lines may be added or removed in total.</span></li>` : '',
    ].join('');
    const approvals = arr(I.approvals);
    const body = `
      <div class="space-y-8">
        <div>${eyebrow('Problem')}${para(I.problem)}</div>
        <div class="grid gap-8 md:grid-cols-2">
          <div>
            ${eyebrow(`Acceptance criteria &middot; ${num(acceptance.length)}`)}
            ${acceptance.length ? `<ol class="list-decimal space-y-1.5 pl-5 text-sm text-neutral-800">${acceptance.map(a => `<li>${esc(a)}</li>`).join('')}</ol>` : muted('No acceptance criteria were listed.')}
          </div>
          <div>
            ${eyebrow(`Out of scope &middot; ${num(outOfScope.length)}`)}
            ${outOfScope.length ? `<ul class="list-disc space-y-1.5 pl-5 text-sm text-neutral-800">${outOfScope.map(a => `<li>${esc(a)}</li>`).join('')}</ul>` : muted('Nothing was ruled out of scope.')}
          </div>
        </div>
        <div class="grid gap-8 md:grid-cols-2">
          <div>
            ${eyebrow(`Frozen tests &middot; ${num(frozen.length)}`)}
            ${frozen.length ? `<ul class="space-y-1.5">${frozen.map(t => `<li class="flex flex-wrap items-baseline gap-2">${code(t.path)}<span class="font-mono text-xs text-neutral-400" title="${esc(`SHA-256 ${t.sha256}`)}">${esc(short(t.sha256, 12))}</span></li>`).join('')}</ul>
              <p class="mt-2 text-xs text-neutral-500">These files were hashed when the intent was written. The change must not alter them.</p>` : muted('No tests were frozen.')}
            ${I.test_command ? `<div class="mt-5">${eyebrow('Test command')}${code(I.test_command)}</div>` : ''}
          </div>
          <div>
            ${eyebrow('Path and size policy')}
            ${policy ? `<ul class="space-y-3 text-sm">${policy}</ul>` : muted('No policy limits which paths may change.')}
          </div>
        </div>
        <div>
          ${eyebrow(`Approvals &middot; ${num(approvals.length)} of ${num(I.approvals_needed)}`)}
          ${approvals.length || arr(I.missing).length ? `<ul class="space-y-2">${approvals.map(sigRow).join('')}${arr(I.missing).map(waitRow).join('')}</ul>` : muted('Nobody has approved the current intent.')}
        </div>
      </div>
      ${footnote(`Written by ${esc(I.author_name)} on ${when(I.created_at)}. Record: ${recordLink(I.record)}`)}`;
    section({ id: 'intent', nav: 'Intent', group: 'What was asked for', title: 'Intent contract',
      badge: I.approved ? 'approved' : 'not approved', tone: I.approved ? 'good' : 'warn',
      blurb: 'The problem, the acceptance criteria and the limits on what the change may touch. Approving the intent signs it, and editing it afterwards voids the approval.', body });
  }
}

{
  const tl = arr(L.timeline);
  const KIND = {
    prompt: ['Prompt', 'brand'], response: ['Reply', 'info'], tool: ['Agent action', 'muted'], commit: ['Commit', 'good'],
    note: ['Note', 'warn'], decision: ['Decision', 'warn'], session: ['Session', 'muted'], live: ['Pairing', 'muted'],
  };
  const kindPill = k => pill(esc((KIND[k] || [k])[0]), (KIND[k] || [0, 'muted'])[1]);
  const group = k => (k === 'prompt' ? 'prompts' : k === 'response' ? 'replies' : k === 'tool' ? 'tools' : 'other');
  const counts = {};
  tl.forEach(e => { counts[group(e.kind)] = (counts[group(e.kind)] || 0) + 1; });
  const long = t => String(t || '').length > 320 || String(t || '').split('\n').length > 4;
  const text = e => {
    if (e.kind === 'tool') return `<p class="mt-1 break-all font-mono text-xs text-neutral-600"><span class="font-semibold text-neutral-800">${esc(e.tool || 'tool')}</span> ${esc(e.text)}</p>`;
    if (!e.text) return '';
    if (!long(e.text)) return `<p class="mt-1 whitespace-pre-line text-sm text-neutral-800">${esc(e.text)}</p>`;
    return `
      <details class="mt-1">
        <summary class="cursor-pointer"><span class="peek line-clamp-3 whitespace-pre-line text-sm text-neutral-800">${esc(e.text)}</span><span class="unpeek text-xs font-medium text-rsr-700">Show less</span></summary>
        <p class="mt-1 whitespace-pre-line text-sm text-neutral-800">${esc(e.text)}</p>
      </details>`;
  };
  const entry = e => `
    <li data-kind="${group(e.kind)}" data-q="${esc(`${e.source || ''} ${e.actor} ${e.kind} ${e.channel} ${e.tool || ''} ${e.text || ''}`.toLowerCase())}" class="py-3">
      <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-neutral-500">
        <span class="font-mono text-neutral-400">#${esc(e.seq)}</span>
        ${kindPill(e.kind)}
        <span class="font-medium ${e.agent ? 'text-rsr-700' : 'text-neutral-800'}" title="Signed by ${esc(e.actor)}">${esc(e.source || e.actor)}</span>
        <span>${when(e.at)}</span>
        <span class="font-mono text-neutral-400">${esc(e.channel)}</span>
      </div>
      ${text(e)}
    </li>`;
  const stat = (k, v) => `<div><dt class="text-xs uppercase tracking-wide text-neutral-500">${k}</dt><dd class="mt-1 text-sm text-neutral-800">${v}</dd></div>`;
  const person = n => String(n).replace(/^Agent-/, '');
  const sources = Object.entries(obj(L.sources))
    .sort(([a], [b]) => person(a).localeCompare(person(b)) || a.startsWith('Agent-') - b.startsWith('Agent-'));
  const channels = Object.entries(obj(L.channels));
  const filterBtn = (key, label, k) => `<button type="button" data-ledger-filter="${key}" class="rounded-md px-3 py-1 text-sm font-medium text-neutral-600 hover:text-neutral-950">${label} <span class="tabular-nums text-neutral-400">${num(k)}</span></button>`;
  const body = !L.entries ? muted('Nothing was recorded in the ledger for this change.') : `
    <dl class="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
      ${stat('Entries by source', sources.map(([n, c]) => `${esc(n)} <span class="text-neutral-400">${num(c)}</span>`).join(', ') || 'nobody')}
      ${stat('Recorded through', channels.map(([n, c]) => `<span class="font-mono text-xs">${esc(n)}</span> <span class="text-neutral-400">${num(c)}</span>`).join(', ') || '-')}
      ${stat('Time span', `${when(L.first_at)} ${TO} ${when(L.last_at)}`)}
      ${stat('Hash chain', L.chain_ok ? pill('&#10003; Verified', 'good', 'every hash and signature checks out') : `${pill('&#10007; Broken', 'bad')} <span class="text-xs text-rose-700">${esc(L.chain_error)}</span>`)}
    </dl>
    <div class="mb-3 flex flex-wrap items-center gap-3">
      <div class="inline-flex flex-wrap rounded-lg bg-neutral-100 p-1" role="group" aria-label="Show entries">
        ${filterBtn('all', 'All', tl.length)}
        ${filterBtn('prompts', 'Prompts', counts.prompts || 0)}
        ${filterBtn('replies', 'Replies', counts.replies || 0)}
        ${filterBtn('tools', 'Agent actions', counts.tools || 0)}
        ${filterBtn('other', 'Other', counts.other || 0)}
      </div>
      <input id="ledger-search" type="search" placeholder="Filter by text or source" spellcheck="false"
             class="min-w-0 flex-1 rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-sm focus:border-rsr-500 focus:outline-none focus:ring-2 focus:ring-rsr-500/20 sm:max-w-xs">
    </div>
    <ul id="ledger-list" class="divide-y divide-neutral-100 rounded-lg border border-neutral-200 bg-white px-4">${tl.map(entry).join('')}</ul>
    <p id="ledger-none" class="mt-3 text-sm text-neutral-500" hidden>No entry matches.</p>
    ${footnote(`Long texts are shortened in this report, and the ledger record holds them in full. Record: ${recordLink(L.record)}${L.head ? `. The hash of the last entry is ${code(short(L.head, 16), L.head)}.` : ''}`)}`;
  section({ id: 'ledger', nav: 'Ledger', group: 'What was asked for', title: 'Ledger', count: L.entries || 0, tone: L.entries && !L.chain_ok ? 'bad' : null,
    blurb: 'Every prompt, agent action, reply and note that was recorded while the change was made. Each entry names its source. The source is the engineer who wrote the entry, or Agent- followed by the engineer\'s name when that engineer\'s agent wrote it. Each entry is signed and holds the hash of the entry before it.', body });
}

{
  const STATUS = { added: ['A', 'good', 'added'], modified: ['M', 'warn', 'modified'], deleted: ['D', 'bad', 'deleted'], renamed: ['R', 'info', 'renamed'] };
  let body;
  if (!B) {
    body = muted('No change brief was recorded for this change.');
  } else {
    const files = arr(B.files);
    const api = arr(B.api);
    const hunks = arr(B.hunks);
    const symbols = list => {
      const shown = arr(list).slice(0, 4).map(s => code(s)).join(' ');
      return arr(list).length > 4 ? `${shown} <span class="text-xs text-neutral-400">and ${num(list.length - 4)} more</span>` : shown;
    };
    const fileRow = f => {
      const [mark, tone, label] = STATUS[f.status] || STATUS.modified;
      return `
        <tr class="align-top">
          <td class="whitespace-nowrap px-3 py-2">${pill(mark, tone, label)}</td>
          <td class="px-3 py-2"><span class="break-all font-mono text-xs text-neutral-900">${f.old_path ? `<span class="text-neutral-400">${esc(f.old_path)}</span> ${TO} ` : ''}${esc(f.path)}</span>${f.binary ? ` ${pill('binary', 'muted')}` : ''}</td>
          <td class="whitespace-nowrap px-3 py-2 text-right font-mono text-xs text-emerald-700">+${num(f.added)}</td>
          <td class="whitespace-nowrap px-3 py-2 text-right font-mono text-xs text-rose-700">&minus;${num(f.removed)}</td>
          <td class="px-3 py-2"><div class="flex flex-wrap gap-1">${symbols(f.symbols)}</div></td>
        </tr>`;
    };
    body = `
      ${B.stale ? `<p class="mb-5 rounded-lg bg-rose-50 p-3 text-sm text-rose-800">This brief no longer describes the change. <span class="text-rose-700">(${esc(B.stale)})</span></p>` : ''}
      <dl class="mb-6 grid gap-4 sm:grid-cols-3">
        ${ddRow('Commits', `<span class="font-mono text-xs">${esc(short(B.base, 12))}..${esc(short(B.head, 12))}</span>`)}
        ${ddRow('Code tree', B.head_tree ? code(short(B.head_tree, 12), B.head_tree) : '-')}
        ${ddRow('Brief digest', code(short(B.digest, 16), B.digest))}
      </dl>
      ${eyebrow(`Files &middot; ${num(files.length)}`)}
      ${files.length ? `
      <div class="overflow-x-auto rounded-lg border border-neutral-200">
        <table class="w-full text-sm">
          <thead class="bg-neutral-50 text-left text-xs uppercase tracking-wide text-neutral-500">
            <tr><th class="w-px px-3 py-2"><span class="sr-only">Status</span></th><th class="px-3 py-2">File</th><th class="w-px px-3 py-2 text-right">Added</th><th class="w-px px-3 py-2 text-right">Removed</th><th class="px-3 py-2">Changed in</th></tr>
          </thead>
          <tbody class="divide-y divide-neutral-100">${files.map(fileRow).join('')}</tbody>
        </table>
      </div>` : muted('No file changed.')}
      ${api.length ? `
      <div class="mt-8">
        ${eyebrow(`Public API changes &middot; ${num(api.length)}`)}
        <ul class="space-y-2">${api.map(c => `
          <li class="flex flex-wrap items-baseline gap-2">${pill(esc(c.change), c.change === 'removed' ? 'bad' : 'good')} ${code(c.signature)} ${loc(c.path, c.line)}</li>`).join('')}</ul>
      </div>` : ''}
      ${hunks.length ? `
      <div class="mt-8">${fold(`<span class="font-medium text-neutral-900">Hunks</span>${countBadge(hunks.length)}<span class="text-xs text-neutral-500">The audit samples from these.</span>`,
        `<ul class="space-y-1.5">${hunks.map(h => `
          <li class="flex flex-wrap items-baseline gap-2">${loc(h.path, h.new_start, h.new_lines ? h.new_start + h.new_lines - 1 : 0)}
            <span class="font-mono text-xs text-emerald-700">+${num(h.added)}</span><span class="font-mono text-xs text-rose-700">&minus;${num(h.removed)}</span>
            <span class="font-mono text-[11px] text-neutral-400">${esc(h.id)}</span></li>`).join('')}</ul>`)}</div>` : ''}
      ${footnote(`Record: ${recordLink(B.record)}${B.brief_md ? `. The brief as text: ${recordLink(B.brief_md)}` : ''}`)}`;
  }
  section({ id: 'brief', nav: 'Brief', group: 'What changed', title: 'Change brief', count: B ? arr(B.files).length : null,
    badge: B ? null : 'not recorded', tone: B ? (B.stale ? 'bad' : 'brand') : 'bad',
    blurb: 'The files, hunks and public API that the change touches. The brief comes from a reproducible analysis of the committed diff, so anyone can run it again and get the same digest.', body });
}

if (B) {
  const SEV = { high: 'bad', medium: 'warn', low: 'muted' };
  const ORDER = { high: 0, medium: 1, low: 2 };
  const sorted = [...flags].sort((a, b) => (ORDER[a.severity] ?? 3) - (ORDER[b.severity] ?? 3));
  const acks = f => {
    const list = arr(f.acks);
    const rows = list.map(a => `
      <li class="flex items-baseline gap-2 text-sm">
        <span class="text-emerald-600">&#10003;</span>
        <span class="font-medium text-neutral-800">${esc(a.name)}</span>
        ${a.note ? `<span class="text-neutral-600">${esc(a.note)}</span>` : '<span class="text-neutral-400">left no note</span>'}
      </li>`).join('');
    const short_ = f.required && list.length < ackNeed ? pill(`${num(list.length)} of ${num(ackNeed)} acknowledged`, 'bad') : '';
    if (rows) return `<ul class="space-y-1">${rows}</ul>${short_ ? `<div class="mt-1">${short_}</div>` : ''}`;
    return f.required ? pill('not acknowledged', 'bad') : '<span class="text-xs text-neutral-400">This flag is below the severity that needs acknowledging.</span>';
  };
  const flag = f => `
    <li class="py-3">
      <div class="flex flex-wrap items-center gap-2">
        ${pill(esc(f.severity), SEV[f.severity])} ${code(f.rule)}
        ${f.path ? loc(f.path, f.line) : '<span class="text-xs text-neutral-500">the whole change</span>'}
      </div>
      <p class="mt-1.5 text-sm text-neutral-800">${esc(f.message)}</p>
      ${f.evidence ? `<p class="mt-1 break-all font-mono text-xs text-neutral-500">${esc(f.evidence)}</p>` : ''}
      <div class="mt-2">${acks(f)}</div>
    </li>`;
  const body = flags.length ? `
    <p class="mb-2 text-sm text-neutral-500">Flags of ${esc(B.ack_min_severity || 'medium')} severity or higher must be acknowledged by every engineer who signs.</p>
    <ul class="divide-y divide-neutral-100">${sorted.map(flag).join('')}</ul>`
    : muted('The analysis raised no risk flags.');
  section({ id: 'flags', nav: 'Risk flags', group: 'What changed', title: 'Risk flags', count: flags.length,
    tone: unacked.length ? 'bad' : highFlags.length ? 'warn' : flags.length ? 'muted' : 'good',
    blurb: 'Risks that the analysis found in the change, such as possible secrets, removed tests, frozen tests that were touched and paths outside the policy. Each one shows who acknowledged it and why.', body });
}

if (impact) {
  const COVERAGE = {
    direct: pill('&#10003; Tested', 'good', 'a test calls it'),
    reachable: pill('&#10003; Via a caller', 'good', 'a test calls one of its callers'),
    unattributed: pill('? No test named', 'warn', 'test code reaches it but names no test a runner selects'),
    uncertain: pill('? May be tested', 'warn', 'a test call may reach it, or another definition of the same name'),
    untested: pill('&#10007; Untested', 'bad', 'no test reaches it'),
    test: pill('Test', 'muted', 'it is a test'),
  };
  const coverageOf = f => COVERAGE[f.coverage] || (f.tested ? COVERAGE.direct : COVERAGE.untested);
  const fns = arr(impact.functions);
  const byFile = new Map();
  fns.forEach(f => { if (!byFile.has(f.file)) byFile.set(f.file, []); byFile.get(f.file).push(f); });
  const SEV = { high: 'bad', medium: 'warn', low: 'muted' };
  const KIND = { added: 'good', removed: 'bad', upgraded: 'info', downgraded: 'warn' };
  const parts = [];
  if (arr(impact.services).length) parts.push(`<div>${eyebrow('Services to test')}<div class="flex flex-wrap gap-2">${impact.services.map(s => chip(s === '.' ? 'whole project' : s)).join('')}</div></div>`);
  parts.push(`<div>${eyebrow(`Changed functions &middot; ${num(fns.length)}`)}${fns.length ? `<div class="space-y-4">${[...byFile].map(([file, fs]) => `
    <div>
      <p class="mb-1.5 break-all font-mono text-sm font-semibold text-neutral-800">${esc(file)}</p>
      <ul class="divide-y divide-neutral-100 rounded-lg border border-neutral-200 bg-white">${fs.map(f => `
        <li class="px-4 py-2.5">
          <div class="flex flex-wrap items-center gap-2">
            <span class="min-w-0 flex-1 font-mono text-sm text-neutral-900">${esc(f.name)}<span class="ml-2 text-xs text-neutral-400">${span(f.start, f.end)}</span></span>
            ${coverageOf(f)}
          </div>
          ${arr(f.tested_by).length ? `<div class="mt-1.5 flex flex-wrap gap-1">${f.tested_by.map(t => code(t)).join('')}</div>` : ''}
        </li>`).join('')}</ul>
    </div>`).join('')}</div>` : muted('No function-level changes were found.')}</div>`);
  if (arr(impact.deleted).length) parts.push(`<div>${eyebrow(`Deleted functions &middot; ${num(impact.deleted.length)}`)}<div class="flex flex-wrap gap-1">${impact.deleted.map(d => code(d)).join('')}</div></div>`);
  if (arr(impact.test_commands).length) parts.push(`<div>${eyebrow('Tests to run')}
    <pre class="overflow-x-auto rounded-lg bg-neutral-950 p-4 font-mono text-xs leading-5 text-neutral-100">${impact.test_commands.map(esc).join('\n')}</pre>
    ${impact.tests_exact ? '<p class="mt-2 text-xs text-neutral-500">These commands run the smallest set of tests that reaches every changed function.</p>' : '<p class="mt-2 text-xs text-amber-700">ccc could not tie every change to a test. Run the full test suite to be sure.</p>'}</div>`);
  if (arr(impact.dependencies).length) parts.push(`<div>${eyebrow(`Dependency changes &middot; ${num(impact.dependencies.length)}`)}
    <div class="overflow-x-auto rounded-lg border border-neutral-200"><table class="w-full text-sm"><tbody class="divide-y divide-neutral-100">${impact.dependencies.map(d => `
      <tr>
        <td class="whitespace-nowrap px-3 py-1.5">${pill(esc(d.kind), KIND[d.kind])}</td>
        <td class="px-3 py-1.5 font-mono text-xs text-neutral-900">${esc(d.name)}</td>
        <td class="whitespace-nowrap px-3 py-1.5 font-mono text-xs text-neutral-500">${esc(d.from || '-')} ${TO} ${esc(d.to || '-')}</td>
        <td class="px-3 py-1.5 text-xs text-neutral-500">${esc(d.ecosystem)}${d.dev ? ' &middot; dev' : ''}</td>
        <td class="px-3 py-1.5 font-mono text-xs text-neutral-400">${esc(d.file)}</td>
      </tr>`).join('')}</tbody></table></div></div>`);
  if (arr(impact.advisories).length) parts.push(`<div>${eyebrow(`Known advisories &middot; ${num(impact.advisories.length)}`)}
    <ul class="space-y-3">${impact.advisories.map(a => `
      <li class="text-sm">
        <div class="flex flex-wrap items-baseline gap-2">
          ${pill(esc(a.severity), SEV[a.severity] || 'warn')}
          ${safeUrl(a.url) ? `<a href="${safeUrl(a.url)}" target="_blank" rel="noopener" class="font-mono text-xs font-medium text-rsr-700 hover:underline">${esc(a.id)}</a>` : code(a.id)}
          <span class="font-mono text-xs text-neutral-700">${esc(a.package)}@${esc(a.version)}</span>
          ${a.fixed ? `<span class="text-xs text-neutral-500">fixed in ${esc(a.fixed)}</span>` : ''}
        </div>
        <p class="mt-0.5 text-neutral-600">${esc(a.summary)}</p>
      </li>`).join('')}</ul>
    <p class="mt-2 text-xs text-neutral-500">The advisory database was read when the brief was made.</p></div>`);
  if (arr(impact.findings).length) parts.push(`<div>${eyebrow(`Security findings on changed lines &middot; ${num(impact.findings.length)}`)}
    <ul class="space-y-3">${impact.findings.map(f => `
      <li class="text-sm">
        <div class="flex flex-wrap items-baseline gap-2">${pill(esc(f.severity), SEV[f.severity] || 'warn')} ${code(f.rule)} ${loc(f.file, f.line)}${f.cwe ? ` <span class="text-xs text-neutral-500">${esc(f.cwe)}</span>` : ''}</div>
        <p class="mt-0.5 text-neutral-700">${esc(f.message)}</p>
        ${f.evidence ? `<p class="mt-0.5 break-all font-mono text-xs text-neutral-500">${esc(f.evidence)}</p>` : ''}
        ${f.hint ? `<p class="mt-0.5 text-xs text-neutral-500">${esc(f.hint)}</p>` : ''}
      </li>`).join('')}</ul></div>`);
  if (impact.telemetry_breaking) parts.push(`<p class="rounded-lg bg-rose-50 p-3 text-sm text-rose-800">${plural(impact.telemetry_breaking, 'metric change breaks', 'metric changes break')} existing queries on the OpenTelemetry data.</p>`);
  section({ id: 'impact', nav: 'Impact', group: 'What changed', title: 'Impact analysis', count: fns.length, tone: 'brand',
    blurb: `ccc ${esc(impact.version)} analysed the change. It found the changed functions and the tests that reach them, the tests to run, dependency changes and security findings on the changed lines.`,
    body: `<div class="space-y-8">${parts.join('')}</div>` });
}

{
  const hunkById = new Map(arr(B?.hunks).map(h => [h.id, h]));
  const hunkLoc = id => {
    const h = hunkById.get(id);
    return h ? loc(h.path, h.new_start, h.new_lines ? h.new_start + h.new_lines - 1 : 0) : '';
  };
  const pct = x => `${Math.round(Number(x || 0) * 100)}%`;
  const card = a => {
    const p = obj(a.plan);
    const judged = new Map(arr(a.findings).map(f => [f.hunk, f]));
    const verdict = !a.complete ? pill('in progress', 'warn') : a.verdict === 'pass' ? pill('&#10003; passed', 'good') : pill(`&#10007; ${esc(a.verdict || 'failed')}`, 'bad');
    const row = id => {
      const f = judged.get(id);
      return `
        <li class="py-2.5">
          <div class="flex flex-wrap items-center gap-2">
            ${f ? (f.verdict === 'ok' ? pill('&#10003; correct', 'good') : pill('&#10007; defect', 'bad')) : pill('not judged', 'muted')}
            ${hunkLoc(id)}
            <span class="font-mono text-[11px] text-neutral-400">${esc(id)}</span>
          </div>
          ${f?.note ? `<p class="mt-1 text-sm text-neutral-700">${esc(f.note)}</p>` : ''}
        </li>`;
    };
    return `
      <div class="rounded-lg border border-neutral-200 p-4">
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-medium text-neutral-900">${esc(a.auditor)}</span> ${verdict}
          <span class="text-sm text-neutral-500">judged ${num(arr(a.findings).length)} of ${plural(Number(p.sample_size || 0), 'sampled hunk')}, drawn from ${plural(Number(p.population || 0), 'hunk')}</span>
        </div>
        <p class="mt-2 text-sm text-neutral-600">A result with no defects supports this claim: ${esc(a.claim)}.</p>
        <dl class="mt-4 grid gap-4 sm:grid-cols-4">
          ${ddRow('Flow', code(p.flow))}
          ${ddRow('Confidence', pct(p.confidence))}
          ${ddRow('Tolerable defect rate', pct(p.tolerable_rate))}
          ${ddRow('Earlier audits used', num(arr(p.basis).length))}
        </dl>
        <ul class="mt-3 divide-y divide-neutral-100">${arr(p.sample).map(row).join('')}</ul>
        <p class="mt-3 text-xs text-neutral-500">The sample was drawn with seed ${code(short(p.seed, 16), p.seed)}. Record: ${recordLink(a.record)}</p>
      </div>`;
  };
  const body = `
    ${current.length ? `<div class="space-y-4">${current.map(card).join('')}</div>`
      : muted(B ? 'Nobody has audited the current change brief.' : 'The audit needs a change brief first.')}
    ${older.length ? `<div class="mt-4">${fold(`<span class="font-medium text-neutral-900">Audits of an earlier brief</span>${countBadge(older.length)}<span class="text-xs text-neutral-500">They judged code that has changed since.</span>`,
      `<div class="space-y-4">${older.map(card).join('')}</div>`)}</div>` : ''}`;
  const allDone = current.length && current.every(a => a.complete);
  section({ id: 'audit', nav: 'Audit', group: 'How it was reviewed', title: 'Sampling audit',
    badge: !current.length ? 'not audited' : defects ? plural(defects, 'defect') : auditStale ? 'out of date' : allDone ? 'passed' : 'in progress',
    tone: !current.length ? 'muted' : defects || auditStale ? 'bad' : allDone ? 'good' : 'warn',
    blurb: 'Each engineer judged a random sample of hunks one at a time. The sample size comes from the track record of this kind of change, and the seed comes from the change itself, so nobody can choose the sample.', body });
}

{
  const ds = arr(R.decisions);
  const none = arr(R.decisions_none);
  const tone = s => (String(s).startsWith('endorsed') ? 'good' : String(s).startsWith('superseded') ? 'muted' : 'warn');
  const decision = d => fold(
    `<span class="font-medium text-neutral-900">${esc(d.title)}</span>${pill(esc(d.status), tone(d.status))}`,
    `<dl class="space-y-5">
      ${ddRow('Context', d.context ? para(d.context) : '')}
      ${ddRow('Decision', para(d.decision))}
      ${ddRow('Alternatives considered', arr(d.alternatives).length ? `<ul class="list-disc space-y-1 pl-5">${d.alternatives.map(a => `<li>${esc(a)}</li>`).join('')}</ul>` : '')}
      ${ddRow('Consequences', d.consequences ? para(d.consequences) : '')}
      ${ddRow('Code it explains', arr(d.links).length ? `<div class="flex flex-wrap gap-1">${d.links.map(l => code(l)).join('')}</div>` : '')}
      ${ddRow('Replaces', d.supersedes ? code(d.supersedes) : '')}
      ${ddRow('Endorsed by', arr(d.endorsements).length ? `<ul class="space-y-2">${d.endorsements.map(sigRow).join('')}</ul>` : '<span class="text-neutral-500">Nobody has endorsed it yet.</span>')}
    </dl>
    <p class="mt-4 text-xs text-neutral-500">Recorded by ${esc(d.author_name)} on ${when(d.created_at)}. Record: ${recordLink(d.record)}</p>`);
  const body = ds.length ? `<div class="space-y-3">${ds.map(decision).join('')}</div>`
    : none.length ? `<p class="mb-3 text-sm text-neutral-600">No decisions were recorded. The engineers below signed a statement that none were needed.</p><ul class="space-y-2">${none.map(sigRow).join('')}</ul>`
    : muted('No decisions were recorded, and nobody has stated that none were needed.');
  section({ id: 'decisions', nav: 'Decisions', group: 'How it was reviewed', title: 'Decisions', count: ds.length,
    blurb: 'The decisions behind the change, the alternatives that were considered, and who endorsed each one.', body });
}

{
  const records = arr(S.records);
  const signed = arr(S.signed);
  const body = `
    <div class="grid gap-8 md:grid-cols-2">
      <div>
        ${eyebrow(`Signatures &middot; ${num(signed.length)}`)}
        ${signed.length || waiting.length ? `<ul class="space-y-2">${signed.map(sigRow).join('')}${waiting.map(waitRow).join('')}</ul>` : muted('Nobody has signed off.')}
      </div>
      <div>
        ${eyebrow('Manifest')}
        <p class="text-sm text-neutral-600">The manifest lists ${plural(records.length, 'record')}. Its digest is ${code(short(S.digest, 16), S.digest)}.</p>
        ${S.head_tree ? `<p class="mt-2 text-sm text-neutral-600">The records cover the code in tree ${code(short(S.head_tree, 12), S.head_tree)}.</p>` : ''}
      </div>
    </div>
    ${S.trailers ? `
    <div class="mt-8">
      ${eyebrow('Lines for the merge commit')}
      <p class="mb-2 text-sm text-neutral-600">Keep these lines at the end of the merge commit's message. With a squash merge, paste them in.</p>
      <div class="relative">
        <pre class="overflow-x-auto rounded-lg bg-neutral-950 p-4 pr-20 font-mono text-xs leading-5 text-neutral-100">${esc(S.trailers)}</pre>
        <button type="button" data-copy="${esc(S.trailers)}" class="absolute right-2 top-2 rounded-md bg-white/10 px-2 py-1 text-xs font-medium text-neutral-200 hover:bg-white/20">Copy</button>
      </div>
    </div>` : ''}
    ${records.length ? `
    <div class="mt-8">${fold(`<span class="font-medium text-neutral-900">Records in the manifest</span>${countBadge(records.length)}`,
      `<div class="overflow-x-auto"><table class="w-full text-sm"><tbody class="divide-y divide-neutral-100">${records.map(r => `
        <tr><td class="py-1.5 pr-4">${recordLink(r)}</td><td class="whitespace-nowrap py-1.5 text-right font-mono text-xs text-neutral-400" title="${esc(r.digest)}">${esc(short(r.digest, 16))}</td></tr>`).join('')}
      </tbody></table></div>`)}</div>` : ''}`;
  section({ id: 'signoff', nav: 'Sign-off', group: 'Sign-off', title: 'Sign-off',
    badge: S.complete ? 'signed off' : 'waiting', tone: S.complete ? 'good' : 'warn',
    blurb: 'Each engineer signs the digest of a manifest that lists every record of the change. Changing any record afterwards voids the sign-off.', body });
}

{
  const names = Object.fromEntries(steps.map(s => [s.key, s.name]));
  const groups = new Map();
  checks.forEach(c => { if (!groups.has(c.step)) groups.set(c.step, []); groups.get(c.step).push(c); });
  const body = checks.length ? `
    <p class="mb-5 text-sm text-neutral-500">These checks ran when this report was written, on ${when(R.generated_at)}. Running ${code('rsr verify')} repeats them.</p>
    <div class="grid gap-6 md:grid-cols-2">${[...groups].map(([step, cs]) => `
      <div>
        ${eyebrow(esc(names[step] || step))}
        <ul class="space-y-2">${cs.map(c => `
          <li class="flex items-start gap-3">
            ${c.ok ? ICON.check : ICON.bad}
            <div class="min-w-0 flex-1 text-sm"><span class="font-mono text-xs font-medium text-neutral-900">${esc(c.name)}</span> <span class="${c.ok ? 'text-neutral-600' : 'text-rose-700'}">${esc(c.detail)}</span></div>
          </li>`).join('')}</ul>
      </div>`).join('')}</div>` : muted('No checks were run.');
  section({ id: 'checks', nav: 'Checks', group: 'Sign-off', title: 'Verification', count: failed.length, badge: failed.length ? null : 'all passed', tone: failed.length ? 'bad' : 'good',
    blurb: 'Every deterministic check, run again when this report was written. These are the checks that rsr verify runs in CI.', body });
}

const renderSection = s => `
  <details id="${s.id}" class="section scroll-mt-20 rounded-xl border border-neutral-200 bg-white shadow-sm">
    <summary class="flex cursor-pointer select-none items-start gap-4 rounded-xl px-5 py-4 hover:bg-neutral-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-rsr-500 sm:px-6">
      <span class="block min-w-0 flex-1">
        <span class="flex flex-wrap items-center gap-2">
          <h2 class="font-display text-lg font-extrabold text-neutral-950">${s.title}</h2>
          ${s.badge ? pill(esc(s.badge), s.tone) : s.count != null ? countBadge(s.count, s.tone) : ''}
        </span>
        <span class="mt-1 block text-sm text-neutral-500">${s.blurb}</span>
      </span>
      <span class="mt-1">${ICON.chev}</span>
    </summary>
    <div class="border-t border-neutral-100 px-5 py-5 sm:px-6">${s.body}</div>
  </details>`;
let html = '', group = null;
SECTIONS.forEach(s => {
  if (s.group !== group) {
    if (group !== null) html += '</div>';
    html += `<div class="space-y-4"><p class="text-sm font-semibold uppercase tracking-wide text-neutral-500">${s.group}</p>`;
    group = s.group;
  }
  html += renderSection(s);
});
$('sections').innerHTML = html + (group !== null ? '</div>' : '');
// the bar shows a count, or for a section with a badge, a mark in the badge's colour
const navMark = s => {
  if (!s.badge) return `<span class="tabular-nums text-neutral-400">${num(s.count)}</span>`;
  if (s.tone === 'good') return '<span class="text-emerald-600">&#10003;</span>';
  return `<span class="${s.tone === 'bad' ? 'text-rose-600' : s.tone === 'warn' ? 'text-amber-500' : 'text-neutral-400'}">&bull;</span>`;
};
$('toc-links').innerHTML = SECTIONS.map(s =>
  `<a href="#${s.id}" data-go="${s.id}" class="rounded-lg px-3 py-1.5 font-medium text-neutral-600 hover:bg-neutral-200/60 hover:text-neutral-950">${s.nav || s.title} ${navMark(s)}</a>`).join('');
// the wordmark rides in the page once, and the footer borrows it
$('foot-logo').src = document.querySelector('header img').src;
$('foot-note').innerHTML = `Written by <code class="text-neutral-400">rsr ${esc(R.rsr_version || '')}</code> on ${when(R.generated_at)}`;

// open a section (and the folds around it) before scrolling to it, because a link to a closed fold goes nowhere
function go(id) {
  const el = $(id);
  if (!el) return;
  for (let d = el; d; d = d.parentElement?.closest('details')) d.open = true;
  el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  history.replaceState(null, '', `#${id}`);
}
document.addEventListener('click', e => {
  const copy = e.target.closest('[data-copy]');
  if (copy) {
    const done = () => { const was = copy.textContent; copy.textContent = 'Copied'; setTimeout(() => { copy.textContent = was; }, 1500); };
    navigator.clipboard?.writeText(copy.dataset.copy).then(done, () => {});
    return;
  }
  const a = e.target.closest('[data-go]');
  if (!a) return;
  e.preventDefault();
  go(a.dataset.go);
});
if (location.hash) go(location.hash.slice(1));
const sections = () => document.querySelectorAll('details.section');
$('expand-all').addEventListener('click', () => sections().forEach(d => { d.open = true; }));
$('collapse-all').addEventListener('click', () => sections().forEach(d => { d.open = false; }));
// a printout has no clicks, so everything prints open
window.addEventListener('beforeprint', () => document.querySelectorAll('main details').forEach(d => { d.open = true; }));

// the ledger: a filter by kind and a search, both just hiding rows
let ledgerFilter = 'all';
function applyLedger() {
  const q = ($('ledger-search')?.value || '').trim().toLowerCase();
  let shown = 0;
  document.querySelectorAll('#ledger-list > li').forEach(li => {
    const on = (ledgerFilter === 'all' || li.dataset.kind === ledgerFilter) && (!q || li.dataset.q.includes(q));
    li.hidden = !on;
    shown += on ? 1 : 0;
  });
  if ($('ledger-none')) $('ledger-none').hidden = shown > 0;
  document.querySelectorAll('[data-ledger-filter]').forEach(b => {
    const on = b.dataset.ledgerFilter === ledgerFilter;
    b.classList.toggle('bg-white', on);
    b.classList.toggle('shadow-sm', on);
    b.classList.toggle('text-neutral-950', on);
    b.setAttribute('aria-pressed', on);
  });
}
document.querySelectorAll('[data-ledger-filter]').forEach(b => b.addEventListener('click', () => { ledgerFilter = b.dataset.ledgerFilter; applyLedger(); }));
$('ledger-search')?.addEventListener('input', applyLedger);
applyLedger();
