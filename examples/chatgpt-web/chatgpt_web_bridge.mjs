// Generic browser adapter for ChatGPT Web (/c/<id>) and Codex Cloud (/local/<id>) threads.
// Invoked via `ego-browser nodejs` with `const input = {...};` prepended.
const spaceName = input.space_name || 'Bridge Browser';
const existing = (await listTaskSpaces()).find(s => s.name === spaceName);
if (existing && existing.ownership !== 'agent') throw Error('USER_CONTROL');
const task = existing ? await taskSpace(existing.id) : await taskSpace(spaceName);
const pages = await task.pages();
const page = input.keep_browser
  ? (pages.find(p => p.label === 'p2') ?? await task.newPage())
  : (pages[0] ?? await task.newPage());
const emit = value => console.log(JSON.stringify({ chatgptBridge: value }));
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const regionSel = '[role="region"][aria-label="대화"],[role="region"][aria-label="Conversation"],main';

if (input.mode === 'catalog') {
  await page.goto('https://chatgpt.com/', { timeout: 15000, waitUntil: 'domcontentloaded' });
  await page.waitForSelector('a[href^="/c/"],a[href^="/local/"]', { timeout: 15000 });
  const entries = await page.evaluate(() =>
    [...document.querySelectorAll('a[href^="/c/"],a[href^="/local/"]')]
      .filter(a => a.origin === 'https://chatgpt.com')
      .map(a => ({ id: a.pathname.split('/').pop(), title: a.textContent.trim().slice(0, 120) }))
  );
  emit({ state: 'catalog', entries: entries.filter(r => uuid.test(r.id)), complete: false, scope: 'visible_sidebar' });
} else {
  if (!uuid.test(input.thread) || !/^[a-f0-9]{32}$/.test(input.rid)) throw Error('Invalid request identity');
  const expectedC = 'https://chatgpt.com/c/' + input.thread;
  const expectedLocal = 'https://chatgpt.com/local/' + input.thread;
  const curUrl = await page.url().catch(() => '');
  if (curUrl === expectedLocal) {
    await page.reload({ timeout: 15000, waitUntil: 'domcontentloaded' });
    await page.waitForSelector(regionSel, { timeout: 10000 });
  } else {
    await page.goto(expectedC, { timeout: 15000, waitUntil: 'domcontentloaded' });
    await page.waitForSelector(regionSel, { timeout: 3500 }).catch(async () => {
      await page.goto(expectedLocal, { timeout: 15000, waitUntil: 'domcontentloaded' });
      await page.waitForSelector(regionSel, { timeout: 15000 });
    });
  }
  const editor = '[contenteditable="true"]';
  await page.waitForFunction(
    id => location.pathname === '/local/' + id || !!document.querySelector('[data-chatgpt-selection-conversation-id="' + id + '"]'),
    input.thread,
    { timeout: 15000 }
  );
  await page.waitForSelector(editor, { timeout: 15000 });
  const expected = await page.url();
  const marker = '[MAC-BRIDGE:' + input.rid + ']';

  const inspect = () =>
    page.evaluate(
      ({ marker, expectedC, expectedLocal, regionSel }) => {
        if (location.href !== expectedC && location.href !== expectedLocal) return { state: 'wrong_chat' };
        const region = document.querySelector(regionSel) || document;
        const busy = [...document.querySelectorAll('button')].some(
          b => b.getClientRects().length && /중지|Stop generating/i.test(b.getAttribute('aria-label') || b.textContent)
        );
        const rows = [...region.querySelectorAll('[data-chatgpt-search-unit-key],[data-turn-key]')];
        const isTurn = e => e.hasAttribute('data-turn-key');
        const matches = rows.filter(
          e => (isTurn(e) || e.getAttribute('data-chatgpt-search-unit-key')?.endsWith(':user')) && e.textContent.includes(marker)
        );
        if (matches.length !== 1) return { state: matches.length ? 'ambiguous' : 'not_found', busy };
        const body = isTurn(matches[0])
          ? matches[0].querySelector('[data-markdown-text-style="assistant-message"]')
          : (() => {
              const next = rows
                .slice(rows.indexOf(matches[0]) + 1)
                .find(e => /:(user|assistant)$/.test(e.getAttribute('data-chatgpt-search-unit-key') || ''));
              return next?.getAttribute('data-chatgpt-search-unit-key')?.endsWith(':assistant')
                ? next.querySelector('[data-markdown-text-style="assistant-message"]')
                : null;
            })();
        const reply = body?.innerText.trim();
        return reply && !busy ? { state: 'replied', reply: reply.slice(0, 24000) } : { state: 'pending', busy };
      },
      { marker, expectedC, expectedLocal, regionSel }
    );

  let observed = await inspect();
  if (input.mode === 'collect' && observed.state !== 'replied') {
    try {
      await page.waitForFunction(
        ({ marker, regionSel }) => {
          const region = document.querySelector(regionSel) || document;
          const rows = [...region.querySelectorAll('[data-chatgpt-search-unit-key],[data-turn-key]')];
          const user = rows.find(
            e => (e.hasAttribute('data-turn-key') || e.getAttribute('data-chatgpt-search-unit-key')?.endsWith(':user')) && e.textContent.includes(marker)
          );
          if (!user) return false;
          const body = user.hasAttribute('data-turn-key')
            ? user.querySelector('[data-markdown-text-style="assistant-message"]')
            : (() => {
                const next = rows
                  .slice(rows.indexOf(user) + 1)
                  .find(e => /:(user|assistant)$/.test(e.getAttribute('data-chatgpt-search-unit-key') || ''));
                return next?.getAttribute('data-chatgpt-search-unit-key')?.endsWith(':assistant')
                  ? next.querySelector('[data-markdown-text-style="assistant-message"]')
                  : null;
              })();
          return !!body?.innerText.trim();
        },
        { marker, regionSel },
        { timeout: 12000 }
      );
    } catch {}
    observed = await inspect();
  }

  if (input.mode === 'send' && observed.state === 'not_found') {
    if (observed.busy) {
      emit({ state: 'busy' });
    } else {
      const draft = await page.evaluate(selector => {
        const el = document.querySelector(selector);
        if (!el) return '';
        const txt = (el.innerText || el.textContent || '').trim();
        if (!txt || /^(후속 변경 사항을 부탁하세요|무엇이든 요청하세요|Ask anything|Ask for follow-up changes|Message ChatGPT)$/i.test(txt)) return '';
        return txt;
      }, editor);
      if (draft) {
        emit({ state: 'draft_present' });
      } else {
        if ((await page.url()) !== expected) throw Error('Wrong chat');
        const notice = input.notice || 'External bridge message. Follow your existing user-approved scope.';
        await page.fill(editor, marker + '\n' + notice + '\n\n' + input.message);
        try {
          await page.waitForFunction(
            () =>
              [...document.querySelectorAll('button')].some(
                b => b.getClientRects().length && !b.disabled && /^(보내기|프롬프트 보내기|Send|Send prompt)$/i.test(b.getAttribute('aria-label') || '')
              ),
            null,
            { timeout: 3000 }
          );
        } catch {}
        const button = await page.evaluate(regionSel => {
          const findSend = root =>
            [...root.querySelectorAll('button')].filter(
              b => b.getClientRects().length && !b.disabled && /^(보내기|프롬프트 보내기|Send|Send prompt)$/i.test(b.getAttribute('aria-label') || '')
            );
          const region = document.querySelector(regionSel);
          let rows = region ? findSend(region) : [];
          if (!rows.length) rows = findSend(document);
          return rows.length === 1 ? rows[0].getAttribute('aria-label') : null;
        }, regionSel);
        if (!button) throw Error('No unique send control');
        const fs = await import('node:fs/promises');
        await fs.writeFile(
          input.receipt,
          JSON.stringify({ request_id: input.rid, thread: input.thread, state: 'sending', at: Date.now() / 1000 }),
          { mode: 0o600, flag: 'wx' }
        );
        await page.click('button[aria-label=' + JSON.stringify(button) + ']');
        try {
          await page.waitForFunction(
            ({ marker, expected }) =>
              location.href === expected &&
              [...document.querySelectorAll('[data-chatgpt-search-unit-key],[data-turn-key]')].some(
                e => (e.hasAttribute('data-turn-key') || e.getAttribute('data-chatgpt-search-unit-key')?.endsWith(':user')) && e.textContent.includes(marker)
              ),
            { marker, expected },
            { timeout: 10000 }
          );
        } catch {}
        observed = await inspect();
        emit(observed.state === 'replied' ? observed : { state: observed.state === 'not_found' ? 'delivery_unknown' : 'delivered' });
      }
    }
  } else {
    emit(observed);
  }
}
