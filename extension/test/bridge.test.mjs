import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  HANDSHAKE,
  contentWindow,
  loadScript,
  pageEnd,
  pageLink,
  pageWindow,
  tick,
  until,
  vendoredClient,
  withoutToWellFormed,
} from './env.mjs';

const installBridge = loadScript('bridge.js');
const installShim = loadScript('shim.js');
const PIECE = 8 * 1024 * 1024;
const URL_13579 = 'wss://127.0.0.1:13579/';

/**
 * Where the shim runs: in the page's own world, reached over `document` events, or in the
 * bridge's own content-script global (Firefox before 128), reached directly.
 */
const MODES = [
  { name: 'shim in the page world', direct: false },
  { name: 'shim in the content script', direct: true },
];

/** A bridge and the fake shim it talks to; Firefox runs the shim's content script first. */
function setupBridge({ direct }) {
  const env = contentWindow();
  const sandbox = {};
  const page = direct ? pageLink(sandbox) : pageEnd(env.document);
  installBridge(env.window, env.runtime, sandbox);
  return { ...env, page, sandbox };
}

/** The real shim and bridge on one document, as in a real page. */
function setupShimAndBridge({ direct }) {
  const document = new EventTarget();
  const pageSide = pageWindow({ document, xray: direct });
  const env = contentWindow({ document });
  installShim(pageSide.window, pageSide.sandbox);
  installBridge(env.window, env.runtime, direct ? pageSide.sandbox : {});
  return { pageSide, env };
}

/** Opens `sid` from the page; returns the port the bridge opened to the background. */
function open(env, sid) {
  env.page.send({ t: 'open', sid, url: URL_13579, origin: 'https://evil.example' });
  return env.ports.at(-1);
}

/** `open` frames a page could forge; none may reach the background. */
const BAD_URLS = [
  ['lone surrogate', `${URL_13579}\uD800`],
  ['oversized', `${URL_13579}${'a'.repeat(4096)}`],
  ['non-loopback', 'wss://example.com:13579/'],
  ['port out of range', 'wss://127.0.0.1:13680/'],
  ['not a WebSocket URL', 'https://127.0.0.1:13579/'],
  ['not a string', 42],
  ['missing', undefined],
];

for (const mode of MODES) {
  describe(mode.name, () => {
    const setup = () => setupBridge(mode);
    const shimAndBridge = () => setupShimAndBridge(mode);

    test('bridge announces ready, answers the shim handshake and connects lazily', () => {
      const env = setup();
      assert.deepEqual(env.page.frames, [{ t: 'ready' }]);
      assert.equal(env.ports.length, 0);
      env.page.send({ t: 'ready' });
      assert.deepEqual(env.page.frames, [{ t: 'ready' }, { t: 'ready' }]);
      const port = open(env, 1);
      assert.equal(port.name, 'oncl');
      // The page-supplied origin is never forwarded.
      assert.deepEqual(port.posted, [{ t: 'open', sid: 1, url: URL_13579 }]);
      open(env, 2);
      assert.equal(env.ports.length, 1);
      // Malformed frames from the page are ignored.
      env.page.send({ t: 'open', sid: 0, url: URL_13579 });
      env.page.send({ t: 'open', sid: 3 });
      env.page.send({ t: 'msg', sid: 1, data: 5 });
      env.page.send({ t: 'nope', sid: 1 });
      if (!mode.direct) env.page.sendRaw('{not json');
      env.document.dispatchEvent(new CustomEvent('__oncl_to_ext', { detail: JSON.stringify({ t: 'open', sid: 9, url: URL_13579 }) }));
      assert.equal(port.posted.length, 2);
    });

    test('bridge reassembles more-chunks with Cyrillic split points into one message', () => {
      const env = setup();
      const port = open(env, 1);
      port.deliver({ t: 'open', sid: 1 });
      const message = '{"result":"Қазақстан Республикасы 🇰🇿 — Электрондық қолтаңба"}';
      const cuts = [3, 14, 15, 27, 33];
      let start = 0;
      for (const cut of cuts) {
        port.deliver({ t: 'msg', sid: 1, data: message.slice(start, cut), more: true });
        start = cut;
      }
      port.deliver({ t: 'msg', sid: 1, data: message.slice(start) });
      port.deliver({ t: 'msg', sid: 1, data: 'next' });
      assert.deepEqual(env.page.frames.slice(1), [
        { t: 'open', sid: 1 },
        { t: 'msg', sid: 1, data: message },
        { t: 'msg', sid: 1, data: 'next' },
      ]);

      // A daemon close mid-message discards the unfinished part.
      open(env, 2);
      port.deliver({ t: 'open', sid: 2 });
      port.deliver({ t: 'msg', sid: 2, data: 'partial', more: true });
      port.deliver({ t: 'close', sid: 2 });
      port.deliver({ t: 'msg', sid: 2, data: 'late' });
      assert.deepEqual(env.page.frames.slice(4), [
        { t: 'open', sid: 2 },
        { t: 'close', sid: 2 },
      ]);
    });

    test('bridge splits a 20 MiB send into ≤ 8 MiB pieces', () => {
      const env = setup();
      const port = open(env, 1);
      const data = 'Ж'.repeat(20 * 1024 * 1024);
      env.page.send({ t: 'msg', sid: 1, data });
      const pieces = port.posted.slice(1);
      assert.equal(pieces.length, 3);
      for (const [i, piece] of pieces.entries()) {
        assert.equal(piece.t, 'msg');
        assert.equal(piece.sid, 1);
        assert.ok(piece.data.length <= PIECE);
        assert.equal(piece.more, i < pieces.length - 1 ? true : undefined);
        assert.equal('more' in piece, i < pieces.length - 1);
      }
      assert.equal(pieces.map((p) => p.data).join(''), data);

      env.page.send({ t: 'msg', sid: 1, data: '' });
      assert.deepEqual(port.posted.at(-1), { t: 'msg', sid: 1, data: '' });
    });

    test('bridge keeps surrogate pairs whole and replaces lone surrogates', () => {
      const env = setup();
      const port = open(env, 1);
      const data = 'a'.repeat(PIECE - 1) + '😀' + 'b';
      env.page.send({ t: 'msg', sid: 1, data });
      const pieces = port.posted.slice(1).map((p) => p.data);
      assert.deepEqual(
        pieces.map((p) => p.length),
        [PIECE - 1, 3],
      );
      assert.equal(pieces.join(''), data);

      env.page.send({ t: 'msg', sid: 1, data: 'x\uD800y\uDC00z\uDBFF' });
      assert.deepEqual(port.posted.at(-1), { t: 'msg', sid: 1, data: 'x\uFFFDy\uFFFDz\uFFFD' });
    });

    test('bridge port loss closes all page sockets with 1006', () => {
      const { pageSide, env } = shimAndBridge();

      const events = [];
      const sockets = [0, 1].map((i) => {
        const ws = new pageSide.window.WebSocket(URL_13579);
        ws.addEventListener('error', () => events.push([i, 'error']));
        ws.addEventListener('close', (e) => events.push([i, 'close', e.code, e.wasClean]));
        return ws;
      });
      const port = env.ports[0];
      port.deliver({ t: 'open', sid: 1 });
      assert.equal(sockets[0].readyState, 1);
      const probe = pageSide.window.fetch('https://127.0.0.1:13579/');

      port.drop(env.runtime, 'The message port closed before a response was received.');
      assert.deepEqual(events, [
        [0, 'error'],
        [0, 'close', 1006, false],
        [1, 'error'],
        [1, 'close', 1006, false],
      ]);
      return probe.then((result) => {
        // The probe was refused, so the page's own fetch ran.
        assert.equal(result, 'native fetch response');

        // The next socket reconnects; if the extension is gone it falls back to the native one.
        new pageSide.window.WebSocket(URL_13579);
        assert.equal(env.ports.length, 2);
        assert.deepEqual(env.ports[1].posted, [{ t: 'open', sid: 3, url: URL_13579 }]);
        env.runtime.failConnect = true;
        env.ports[1].drop();
        new pageSide.window.WebSocket(URL_13579, ['p']);
        assert.equal(env.ports.length, 2);
        assert.deepEqual(pageSide.nativeSockets.at(-1).args, [URL_13579, ['p']]);
      });
    });

    test('a send on a port that died resets the page socket from a task', async () => {
      const { pageSide, env } = shimAndBridge();
      const ws = new pageSide.window.WebSocket(URL_13579);
      env.ports[0].deliver({ t: 'open', sid: 1 });
      const events = [];
      ws.addEventListener('error', () => events.push(['error', ws.readyState]));
      ws.addEventListener('close', (e) => events.push(['close', e.code, e.wasClean, ws.readyState]));
      // The background went away and the port's `onDisconnect` has not come yet.
      env.ports[0].connected = false;
      ws.send('lost');
      // Like the browser's own socket: no events from inside `send()`.
      assert.deepEqual(events, []);
      assert.equal(ws.readyState, 2);
      await tick();
      assert.deepEqual(events, [
        ['error', 3],
        ['close', 1006, false, 3],
      ]);
    });

    test('the vendored ncalayer-js-client settles a request sent on a port that died', { timeout: 5000 }, async () => {
      const { pageSide, env } = shimAndBridge();
      const ws = new pageSide.window.WebSocket(URL_13579);
      env.ports[0].deliver({ t: 'open', sid: 1 });
      const { NCALayerClient, NCALayerError } = vendoredClient(pageSide.window);
      const client = new NCALayerClient();
      // As after `connect()`: the client sends a request, then sets that request's handlers.
      client.wsConnection = ws;
      env.ports[0].connected = false;
      await assert.rejects(client.getActiveTokens(), NCALayerError);
      assert.equal(ws.readyState, 3);
    });

    test('a socket whose native stand-in cannot be made fails from a task', async () => {
      const { pageSide, env } = shimAndBridge();
      // The extension is gone before the first socket: the bridge answers `fallback` at once.
      env.runtime.failConnect = true;
      const ws = new pageSide.window.WebSocket(URL_13579, 'not a token');
      const events = [];
      ws.addEventListener('error', () => events.push(['error', ws.readyState]));
      ws.addEventListener('close', (e) => events.push(['close', e.code, e.wasClean, ws.readyState]));
      assert.equal(ws.readyState, 2);
      assert.equal(pageSide.nativeSockets.length, 0);
      await tick();
      assert.deepEqual(events, [
        ['error', 3],
        ['close', 1006, false, 3],
      ]);
    });

    test('bridge closes forged opens with bad URLs and keeps other sockets working', () => {
      const env = setup();
      const port = open(env, 1);
      port.deliver({ t: 'open', sid: 1 });
      BAD_URLS.forEach(([, url], i) => env.page.send({ t: 'open', sid: 10 + i, url }));
      assert.deepEqual(
        env.page.frames.slice(2),
        BAD_URLS.map((_, i) => ({ t: 'close', sid: 10 + i })),
      );
      env.page.send({ t: 'msg', sid: 10, data: 'to a rejected sid' });
      assert.deepEqual(port.posted, [{ t: 'open', sid: 1, url: URL_13579 }]);

      // The accepted socket and the port are untouched.
      env.page.send({ t: 'msg', sid: 1, data: 'still here' });
      port.deliver({ t: 'msg', sid: 1, data: 'reply' });
      assert.deepEqual(port.posted.at(-1), { t: 'msg', sid: 1, data: 'still here' });
      assert.deepEqual(env.page.frames.at(-1), { t: 'msg', sid: 1, data: 'reply' });
      assert.equal(env.ports.length, 1);

      // A valid URL is forwarded in normalized form.
      env.page.send({ t: 'open', sid: 2, url: 'WSS://LOCALHOST:13600' });
      assert.deepEqual(port.posted.at(-1), { t: 'open', sid: 2, url: 'wss://localhost:13600/' });
      // Reusing a live sid with a bad URL closes that socket at the background too.
      env.page.send({ t: 'open', sid: 2, url: 'wss://evil.example:13579/' });
      assert.deepEqual(port.posted.at(-1), { t: 'close', sid: 2 });
      assert.deepEqual(env.page.frames.at(-1), { t: 'close', sid: 2 });
    });

    test('bridge without String.prototype.toWellFormed (Chrome 109–110)', () => {
      withoutToWellFormed(() => {
        assert.equal(''.toWellFormed, undefined);
        const env = setup();
        const port = open(env, 1);
        env.page.send({ t: 'msg', sid: 1, data: 'x\uD800y\uDC00z😀\uDBFF' });
        assert.deepEqual(port.posted.at(-1), { t: 'msg', sid: 1, data: 'x\uFFFDy\uFFFDz😀\uFFFD' });
        env.page.send({ t: 'open', sid: 2, url: `${URL_13579}\uDC00` });
        assert.deepEqual(env.page.frames.at(-1), { t: 'close', sid: 2 });
        assert.equal(port.posted.length, 2);
      });
    });

    test('a probe made by a close handler during port loss gets the new port answer', { timeout: 5000 }, async () => {
      const { pageSide, env } = shimAndBridge();

      const ws = new pageSide.window.WebSocket(URL_13579);
      env.ports[0].deliver({ t: 'open', sid: 1 });
      const stale = pageSide.window.fetch('https://127.0.0.1:13579/');
      let retry;
      ws.onclose = () => {
        retry = pageSide.window.fetch('https://127.0.0.1:13579/');
      };
      env.ports[0].drop(env.runtime);
      assert.equal(await stale, 'native fetch response');
      assert.equal(env.ports.length, 2);
      await until(() => env.ports[1].posted.length === 1);
      assert.deepEqual(env.ports[1].posted, [{ t: 'probe' }]);
      env.ports[1].deliver({ t: 'probe', ok: true });
      assert.equal((await retry).status, 200);
      assert.equal(pageSide.fetchCalls.length, 1);
    });
  });
}

test('shim in the content script: page events reach neither side', () => {
  const env = contentWindow();
  const sandbox = {};
  // What a page could see or forge on `document`.
  const events = pageEnd(env.document);
  const page = pageLink(sandbox);
  installBridge(env.window, env.runtime, sandbox);
  assert.deepEqual(page.frames, [{ t: 'ready' }]);
  events.send({ t: 'ready' });
  events.send({ t: 'open', sid: 1, url: URL_13579 });
  events.send({ t: 'probe' });
  assert.equal(env.ports.length, 0);
  assert.deepEqual(events.frames, []);
  assert.deepEqual(page.frames, [{ t: 'ready' }]);

  page.send({ t: 'open', sid: 1, url: URL_13579 });
  assert.deepEqual(env.ports[0].posted, [{ t: 'open', sid: 1, url: URL_13579 }]);
  env.ports[0].deliver({ t: 'open', sid: 1 });
  assert.deepEqual(page.frames.at(-1), { t: 'open', sid: 1 });
  assert.deepEqual(events.frames, []);
});

test('a shim that links up after the bridge started turns the page events off', () => {
  const env = contentWindow();
  const sandbox = {};
  const events = pageEnd(env.document);
  installBridge(env.window, env.runtime, sandbox);
  // No shim in this global yet: the bridge serves the page world.
  assert.deepEqual(events.frames, [{ t: 'ready' }]);

  const page = pageLink(sandbox);
  page.send({ t: 'ready' });
  assert.deepEqual(page.frames, [{ t: 'ready' }]);
  events.send({ t: 'open', sid: 1, url: URL_13579 });
  assert.equal(env.ports.length, 0);
  page.send({ t: 'open', sid: 2, url: URL_13579 });
  assert.deepEqual(env.ports[0].posted, [{ t: 'open', sid: 2, url: URL_13579 }]);
  assert.deepEqual(events.frames, [{ t: 'ready' }]);
});

test('shim in the content script: a throw in the shim does not stop the bridge', () => {
  const env = contentWindow();
  const sandbox = {};
  const page = pageLink(sandbox);
  installBridge(env.window, env.runtime, sandbox);
  const channel = sandbox.__oncl_link;
  const receive = channel.toPage;
  // E.g. page code the shim calls throws while it handles a close.
  channel.toPage = (frame) => {
    receive(frame);
    if (frame.t === 'close') throw new Error('page code threw');
  };
  page.send({ t: 'open', sid: 1, url: URL_13579 });
  page.send({ t: 'open', sid: 2, url: URL_13579 });
  page.send({ t: 'probe' });
  env.ports[0].drop(env.runtime);
  assert.deepEqual(page.frames.slice(1), [
    { t: 'close', sid: 1 },
    { t: 'close', sid: 2 },
    { t: 'probe', ok: false },
  ]);
});

test('page world: shim and bridge pair in either order and ignore __oncl_* and handshake after pairing', async () => {
  const seenChannels = new Set();
  for (const bridgeFirst of [false, true]) {
    const document = new EventTarget();
    const active = new Map();
    const origAdd = document.addEventListener.bind(document);
    const origRemove = document.removeEventListener.bind(document);
    document.addEventListener = (type, listener, options) => {
      if (!active.has(type)) active.set(type, new Set());
      active.get(type).add(listener);
      return origAdd(type, listener, options);
    };
    document.removeEventListener = (type, listener, options) => {
      active.get(type)?.delete(listener);
      if (active.get(type)?.size === 0) active.delete(type);
      return origRemove(type, listener, options);
    };

    const pageSide = pageWindow({ document, xray: false });
    const env = contentWindow({ document });
    if (bridgeFirst) {
      installBridge(env.window, env.runtime, {});
      installShim(pageSide.window, undefined);
    } else {
      installShim(pageSide.window, undefined);
      installBridge(env.window, env.runtime, {});
    }

    // Only the two random 128-bit hex channels remain registered; handshake and __oncl_* are absent.
    assert.equal(active.has(HANDSHAKE), false, `bridgeFirst=${bridgeFirst}: handshake listener must be removed`);
    assert.equal(active.has('__oncl_to_ext'), false);
    assert.equal(active.has('__oncl_to_page'), false);
    const channelNames = [...active.keys()];
    assert.equal(channelNames.length, 2, `expected 2 private channels, got ${channelNames}`);
    for (const name of channelNames) {
      assert.match(name, /^[0-9a-f]{32}$/);
      assert.equal(name.includes('oncl'), false);
      assert.equal(seenChannels.has(name), false, 'channel names must be freshly random per document');
      seenChannels.add(name);
    }

    // After document_start pairing, legacy events and handshake replays produce zero response
    // and open zero sockets/ports.
    const attackerExt = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const attackerPage = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const replies = [];
    for (const name of ['__oncl_to_page', attackerPage, '__oncl_to_ext', attackerExt]) {
      origAdd(name, (e) => replies.push([name, e.detail]));
    }
    document.dispatchEvent(new CustomEvent('__oncl_to_ext', { detail: JSON.stringify({ t: 'ready' }) }));
    document.dispatchEvent(
      new CustomEvent('__oncl_to_ext', { detail: JSON.stringify({ t: 'open', sid: 99, url: URL_13579 }) }),
    );
    document.dispatchEvent(
      new CustomEvent(HANDSHAKE, { detail: JSON.stringify({ r: 's', e: attackerExt, p: attackerPage }) }),
    );
    document.dispatchEvent(
      new CustomEvent(HANDSHAKE, { detail: JSON.stringify({ r: 'b', e: attackerExt, p: attackerPage }) }),
    );
    document.dispatchEvent(
      new CustomEvent(attackerExt, { detail: JSON.stringify({ t: 'open', sid: 100, url: URL_13579 }) }),
    );
    assert.equal(env.ports.length, 0, `bridgeFirst=${bridgeFirst}: forged events must not open a port`);
    assert.deepEqual(
      replies.filter(([name]) => name === '__oncl_to_page' || name === attackerPage),
      [],
      `bridgeFirst=${bridgeFirst}: bridge must not reply to forged events`,
    );

    // Real WebSocket and fetch probe still work over the private negotiated channel.
    const ws = new pageSide.window.WebSocket(URL_13579);
    assert.equal(env.ports.length, 1);
    assert.deepEqual(env.ports[0].posted, [{ t: 'open', sid: 1, url: URL_13579 }]);
    env.ports[0].deliver({ t: 'open', sid: 1 });
    assert.equal(ws.readyState, 1);
    ws.send('ping');
    assert.deepEqual(env.ports[0].posted.at(-1), { t: 'msg', sid: 1, data: 'ping' });

    const probe = pageSide.window.fetch('https://127.0.0.1:13579/');
    assert.deepEqual(env.ports[0].posted.at(-1), { t: 'probe' });
    env.ports[0].deliver({ t: 'probe', ok: true });
    assert.equal((await probe).status, 200);
  }
});

test('page world: bridge disarms handshake on DOMContentLoaded or when document is already past loading', () => {
  const attackerExt = 'cccccccccccccccccccccccccccccccc';
  const attackerPage = 'dddddddddddddddddddddddddddddddd';

  for (const readyState of ['loading', 'interactive', 'complete']) {
    const document = new EventTarget();
    document.readyState = readyState;
    const active = new Map();
    const origAdd = document.addEventListener.bind(document);
    const origRemove = document.removeEventListener.bind(document);
    document.addEventListener = (type, listener, options) => {
      if (!active.has(type)) active.set(type, new Set());
      active.get(type).add(listener);
      return origAdd(type, listener, options);
    };
    document.removeEventListener = (type, listener, options) => {
      active.get(type)?.delete(listener);
      if (active.get(type)?.size === 0) active.delete(type);
      return origRemove(type, listener, options);
    };

    const env = contentWindow({ document });
    installBridge(env.window, env.runtime, {});

    if (readyState === 'loading') {
      assert.equal(active.has(HANDSHAKE), true, 'while loading without shim, bridge waits for shim');
      assert.equal(active.has('DOMContentLoaded'), true, 'bridge arms DOMContentLoaded disarm');
      document.dispatchEvent(new Event('DOMContentLoaded'));
    }

    assert.equal(active.has(HANDSHAKE), false, `readyState=${readyState}: handshake listener must be disarmed`);
    assert.equal(
      active.has('DOMContentLoaded'),
      false,
      `readyState=${readyState}: DOMContentLoaded listener must be removed`,
    );

    const replies = [];
    origAdd(attackerPage, (e) => replies.push(e.detail));
    document.dispatchEvent(
      new CustomEvent(HANDSHAKE, { detail: JSON.stringify({ r: 's', e: attackerExt, p: attackerPage }) }),
    );
    document.dispatchEvent(
      new CustomEvent(attackerExt, { detail: JSON.stringify({ t: 'open', sid: 1, url: URL_13579 }) }),
    );
    assert.deepEqual(replies, [], `readyState=${readyState}: forged handshake must get zero ack/replies`);
    assert.equal(env.ports.length, 0, `readyState=${readyState}: forged handshake must not open a port`);
  }

  // When pairing succeeds before DOMContentLoaded, the DOMContentLoaded listener is removed immediately.
  const document = new EventTarget();
  document.readyState = 'loading';
  const active = new Map();
  const origAdd = document.addEventListener.bind(document);
  const origRemove = document.removeEventListener.bind(document);
  document.addEventListener = (type, listener, options) => {
    if (!active.has(type)) active.set(type, new Set());
    active.get(type).add(listener);
    return origAdd(type, listener, options);
  };
  document.removeEventListener = (type, listener, options) => {
    active.get(type)?.delete(listener);
    if (active.get(type)?.size === 0) active.delete(type);
    return origRemove(type, listener, options);
  };
  const pageSide = pageWindow({ document, xray: false });
  const env = contentWindow({ document });
  installBridge(env.window, env.runtime, {});
  installShim(pageSide.window, undefined);
  assert.equal(active.has(HANDSHAKE), false);
  assert.equal(active.has('DOMContentLoaded'), false);
  new pageSide.window.WebSocket(URL_13579);
  assert.equal(env.ports.length, 1);
});
