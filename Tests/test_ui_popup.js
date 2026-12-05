const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const root = process.argv[2] || path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'Interface/static/js/main.js'), 'utf8');
const start = source.indexOf('                    const select = document.getElementById(selectId);');
const end = source.indexOf('                } else {', start);
assert(start >= 0 && end > start);
const handler = `(function () { ${source.slice(start, end)} })()`;
const flush = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };

async function run(api, expectedAlerts, expectedRefreshes) {
    let alerts = 0, refreshes = 0;
    const label = {textContent: 'Select', getAttribute: () => 'btn_select', setAttribute: () => {}};
    const select = {dataset: {}, nextElementSibling: {querySelector: () => label}};
    const context = {
        selectId: 'popup_select', document: {getElementById: () => select},
        window: {pywebview: {api: {...api, show_alert: async () => { alerts++; }}}},
        getMsg: key => key, refreshConfigLists: async () => { refreshes++; },
        updateCustomSelectUI: () => {}, console: {error: () => {}}
    };
    vm.runInNewContext(handler, context);
    assert.equal(label.textContent, 'msg_click_target');
    await flush();
    assert.equal(select.dataset.capturing, 'false');
    assert.equal(label.textContent, 'Select');
    assert.equal(alerts, expectedAlerts);
    assert.equal(refreshes, expectedRefreshes);
}

(async () => {
    await run({capture_popup_window: async () => ({id: 'x'}), add_popup_rule: async () => true}, 0, 1);
    await run({capture_popup_window: async () => ({id: 'x'}), add_popup_rule: async () => false}, 1, 0);
    await run({capture_popup_window: async () => { throw new Error('native failure'); }}, 1, 0);
    await run({capture_popup_window: () => { throw new Error('bridge failure'); }}, 1, 0);
    await run({capture_popup_window: async () => ({error: 'popup_capture_failed'})}, 1, 0);
    await run({capture_popup_window: async () => null}, 0, 0);
    console.log('6 popup UI cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
