// Opt-in Chromium test. From the repo root, after cargo build --locked:
// d=.amp/in/orb-backup/inspector; mkdir -p "$d"; cp tests/inspector-host.mjs "$d/"
// npm install --prefix "$d" @modelcontextprotocol/ext-apps@2.2.0 esbuild@0.28.2
// node "$d/inspector-host.mjs"  # requires tmux and agent-browser on PATH
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { getToolUiResourceUri, RESOURCE_MIME_TYPE } from '@modelcontextprotocol/ext-apps/app-bridge';

// Bundle only the test host. The real app must work offline in an opaque origin.
const bundle = await build({
  bundle: true, write: false, format: 'iife', globalName: 'sdk',
  stdin: {
    resolveDir: import.meta.dirname,
    contents: `export { AppBridge, PostMessageTransport } from '@modelcontextprotocol/ext-apps/app-bridge'`,
  },
});
const dir = mkdtempSync(`${import.meta.dirname}/ui-`);
const socket = `${dir}/tmux`;
const tmux = (...args) => execFileSync('tmux', ['-S', socket, '-f', '/dev/null', ...args], { encoding: 'utf8' });
const browser = (...args) => execFileSync('agent-browser', ['--session', `inspect-${process.pid}`, ...args], { encoding: 'utf8' }).trim();
const host = { name: 'inspector-test', version: '1' };
const config = `${dir}/config.toml`;
writeFileSync(config, '[security]\nallowed_sessions = ["visible"]\n');
const server = spawn('target/debug/tmux-mcp-rs', ['--socket', socket, '--config', config], {
  env: { PATH: process.env.PATH, HOME: dir, LANG: 'C.UTF-8' }, stdio: ['pipe', 'pipe', 'inherit'],
});
const replies = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
let id = 0;
async function request(method, params, apps = true) {
  const capabilities = apps ? { extensions: { 'io.modelcontextprotocol/ui': { mimeTypes: [RESOURCE_MIME_TYPE] } } } : {};
  const _meta = {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientInfo': host,
    'io.modelcontextprotocol/clientCapabilities': capabilities,
  };
  server.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params: { ...params, _meta } }) + '\n');
  for (;;) {
    const line = await replies.next();
    if (line.done) throw Error('MCP server exited');
    const reply = JSON.parse(line.value);
    if (reply.id !== id) continue;
    assert(!reply.error, JSON.stringify(reply.error));
    return reply.result;
  }
}

try {
  // The terminal echoes our fixture; the foreground process never interprets it.
  const paneId = tmux('new-session', '-dP', '-s', 'visible', '-F', '#{pane_id}', 'sleep 90').trim();
  const fixture = '<img src=x onerror="alert(1)">';
  tmux('send-keys', '-l', 'earlier row\n' + fixture + '\nready');
  const tool = (await request('tools/list', {})).tools.find(t => t.name === 'inspect-pane');
  const uri = getToolUiResourceUri(tool);
  assert.equal(uri, 'ui://tmux/inspector.html');
  const [app] = (await request('resources/read', { uri })).contents;
  assert.equal(app.mimeType, RESOURCE_MIME_TYPE);
  const call = { name: tool.name, arguments: { paneId, lines: 2, socket } };
  const result = await request('tools/call', call);
  assert(!result.isError, JSON.stringify(result.structuredContent.error));
  assert(result.structuredContent.text.includes(fixture));
  assert(result.structuredContent.truncated);
  const fallback = await request('tools/call', call, false);
  assert.deepEqual(JSON.parse(fallback.content[0].text), result.structuredContent);
  assert.deepEqual(fallback.structuredContent, result.structuredContent);

  const payload = JSON.stringify({ app, result, call, host }).replaceAll('<', '\\u003c');
  writeFileSync(`${dir}/host.html`, `<!doctype html><meta charset="utf-8">
    <style>body{background:#f5f7f8;max-width:840px;margin:24px auto}iframe{border:0;width:100%}</style>
    <iframe sandbox="allow-scripts"></iframe><script src="sdk.js"></script><script>
      const {app,result,call,host} = ${payload};
      const frame = document.querySelector('iframe');
      const bridge = new sdk.AppBridge(null,host,{serverTools:{}},{hostContext:{theme:'light'}});
      window.calls = 0;
      bridge.onsizechange = ({height}) => frame.height = height;
      bridge.oninitialized = async () => {
        await bridge.sendToolInput({arguments:call.arguments});
        await bridge.sendToolResult(result);
        document.body.id = 'ready';
      };
      bridge.oncalltool = params => new Promise(resolve => {
        window.calls++;
        window.refresh = params; window.reply = resolve; document.body.id = 'refresh';
      });
      bridge.connect(new sdk.PostMessageTransport(frame.contentWindow,frame.contentWindow))
        .then(() => frame.srcdoc = app.text);
    </script>`);
  writeFileSync(`${dir}/sdk.js`, bundle.outputFiles[0].contents);
  browser('open', pathToFileURL(`${dir}/host.html`).href);
  browser('set', 'viewport', '1280', '720', '2');
  async function refresh() {
    browser('wait', '#ready');
    assert(browser('snapshot').includes('onerror'));
    browser('press', 'Tab');
    browser('press', 'Enter');
    browser('wait', '#refresh');
    const params = JSON.parse(browser('eval', 'window.refresh'));
    assert.equal(params.name, tool.name);
    assert.deepEqual(params.arguments, {...call.arguments, targetId:result.structuredContent.targetId, knownRevision:result.structuredContent.revision});
    const response = await request('tools/call', params);
    browser('eval', `window.reply(${JSON.stringify(response)})`);
    return browser('snapshot');
  }
  tmux('send-keys', '-l', '\nupdated');
  assert((await refresh()).includes('updated'));
  const other = tmux('new-window', '-dP', '-t', 'visible', '-F', '#{pane_id}', 'bash', '--norc', '--noprofile').trim();
  const invoke = async (name, args) => {
    const reply = await request('tools/call', {name, arguments:args});
    assert(!reply.isError, JSON.stringify(reply.structuredContent.error));
    return reply.structuredContent;
  };
  const first = await invoke('execute-command', {paneId:other, command:'sleep 30', waitMs:250});
  const second = await invoke('execute-command', {paneId:other, command:'echo queued', waitMs:0});
  const nextCall = {name:tool.name, arguments:{paneId:other, lines:2}};
  const active = await request('tools/call', nextCall);
  assert.match(active.structuredContent.serverId, /^[0-9a-f]{8}$/);
  assert.equal(active.structuredContent.serverId, result.structuredContent.serverId);
  assert.notEqual(active.structuredContent.targetId, result.structuredContent.targetId);
  assert.deepEqual(active.structuredContent.queue.map(q => q.commandId), [first.commandId, second.commandId]);
  function click(label) {
    const button = browser('snapshot', '-i').match(new RegExp(`button "${label}" \\[ref=(e\\d+)\\]`));
    assert(button, browser('snapshot'));
    browser('click', `@${button[1]}`);
  }
  function startRefresh() {
    browser('eval', `document.body.id = 'pending'`);
    click('Refresh');
    browser('wait', '#refresh');
    return JSON.parse(browser('eval', 'window.refresh'));
  }
  // A late reply from the previous target must not repopulate the new pane.
  assert.equal(startRefresh().arguments.targetId, result.structuredContent.targetId);
  browser('eval', `bridge.sendToolInput({arguments:${JSON.stringify(nextCall.arguments)}})`);
  browser('eval', `window.reply(${JSON.stringify(result)})`);
  const waiting = browser('snapshot');
  assert(!waiting.includes('onerror') && waiting.includes('Loading pane'), waiting);
  browser('eval', `bridge.sendToolResult(${JSON.stringify(active)})`);
  const queue = browser('snapshot');
  assert(queue.includes(first.commandId.slice(0,8)) && queue.includes(second.commandId.slice(0,8)) && queue.includes('Queued'), queue);
  browser('eval', `document.body.id = 'pending'`);
  click('Live');
  browser('wait', '#refresh');
  const probe = JSON.parse(browser('eval', 'window.refresh'));
  assert.deepEqual(probe.arguments, {...nextCall.arguments, targetId:active.structuredContent.targetId, knownRevision:active.structuredContent.revision});
  const same = await request('tools/call', probe);
  assert.equal(same.structuredContent.unchanged, true);
  const count = browser('eval', 'window.calls');
  browser('eval', `bridge.setHostContext({theme:'dark'})`);
  browser('wait', '700');
  assert.equal(browser('eval', 'window.calls'), count, 'only one outstanding refresh');
  browser('eval', `document.body.id='pending'; window.reply(${JSON.stringify(same)})`);
  browser('wait', '#refresh');
  assert(browser('snapshot').includes('Running'));
  click('Pause');
  for (const {commandId} of [second, first]) {
    await invoke('cancel-command', {commandId});
    const done = await invoke('get-command-result', {commandId,waitMs:5000});
    assert.equal(done.status, 'cancelled');
  }
  const completed = await invoke('execute-command', {paneId:other, command:'echo finished', waitMs:5000});
  assert.equal(completed.exitCode, 0);
  const latest = JSON.parse(browser('eval', 'window.refresh'));
  assert.deepEqual(latest.arguments, probe.arguments);
  const empty = await request('tools/call', latest);
  const paused = browser('eval', 'window.calls');
  browser('eval', `window.reply(${JSON.stringify(empty)})`);
  browser('wait', '700');
  assert.equal(browser('eval', 'window.calls'), paused);
  assert(browser('snapshot').includes('No tracked commands'));
  // A noisy pane replaces the bounded tail; its row numbers refer to the
  // snapshot, not to the (possibly much longer) underlying tmux history.
  const noisy = tmux('new-window', '-dP', '-t', 'visible', '-F', '#{pane_id}', 'seq 1 10000; sleep 60').trim();
  const args = {paneId:noisy};
  let tail;
  for (let attempts = 0; attempts < 30; attempts++) {
    tail = await request('tools/call', {name:tool.name,arguments:args});
    if (tail.structuredContent.text?.endsWith('10000')) break;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(tail.structuredContent.text, Array.from({length:100}, (_,i) => 9901+i).join('\n'));
  assert(tail.structuredContent.truncated);
  browser('eval', `bridge.sendToolInput({arguments:${JSON.stringify(args)}})`);
  browser('eval', `bridge.sendToolResult(${JSON.stringify(tail)})`);
  const flooded = browser('snapshot');
  assert(flooded.includes('Rows 86–100 of 100') && flooded.includes('Earlier output omitted'), flooded);
  browser('eval', 'bridge.teardownResource({})');
  // Reopen the old snapshot after the live session drops out of the allowlist.
  tmux('rename-session', '-t', 'visible', 'denied');
  browser('reload');
  const denied = await refresh();
  assert(denied.includes('Pane access denied.'));
  assert(!denied.includes('onerror'));
  browser('eval', 'bridge.teardownResource({})');
  console.log('PASS: MCP Apps discovery, literal output, fallback, keyboard, Live, single flight, pause, target change, cancellation, denied refresh and teardown');
} finally {
  server.stdin.end();
  browser('close');
  tmux('kill-server');
  rmSync(dir, { recursive: true });
}
