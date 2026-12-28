/**
 * How hard the live scan panel drives the server: run with `node tests/scan_live_tests.cjs`.
 * A tiny fake page and a fake clock, so minutes of scanning take milliseconds.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(path.join(__dirname, '../com_colorpack_shield/media/js/scan-live.js'), 'utf8');

function element() {
    const node = {
        children: [], style: {}, hidden: false, textContent: '', className: '', listeners: {},
        classList: { add() {}, remove() {}, toggle() {} },
        setAttribute() {}, removeAttribute() {},
        appendChild(child) { node.children.push(child); return child; },
        addEventListener(type, fn) { node.listeners[type] = fn; }
    };

    return node;
}

/** Plays a scan where each step takes `plan[i].ms` and succeeds or fails; returns when each step was asked. */
async function play(plan, forMs) {
    const EPOCH = 1000000;
    let now = EPOCH;
    const timers = [];
    const asked = [];
    const notes = [];
    const root = element();
    const button = element();
    const context = {
        window: {},
        document: { title: 'Scan', documentElement: { lang: 'en' }, createElement: element },
        Date: { now: () => now },
        setTimeout(fn, ms) { timers.push({ at: now + ms, fn }); },
        setInterval(fn, ms) { const t = { at: now + ms, fn, every: ms }; timers.push(t); return t; },
        clearInterval(t) { if (t) { t.dead = true; } },
        Promise, Math, Number, String, Object, JSON
    };

    vm.createContext(context);
    vm.runInContext(source, context);

    const later = (ms, fn) => new Promise((resolve, reject) => context.setTimeout(() => fn(resolve, reject), ms));
    const labels = { slow: 'slow {s}', retry: 'retry in {s}', fail: 'failed', cont: 'Continue' };

    context.window.cpsScanLive({
        root, button, labels, resume: true,
        start: () => Promise.resolve({}),
        step: () => {
            const step = plan[Math.min(asked.length, plan.length - 1)];
            asked.push(now - EPOCH);

            return later(step.ms, (resolve, reject) => step.fail ? reject(new Error('http')) : resolve({ done: false, seen: 1, php: 0, findings: 0, high: 0, expected: 0, tops: [], latest: [] }));
        },
        onDone() {}
    });

    button.listeners.click();
    const note = () => root.children.find((c) => c.className === 'cps-live-note');

    while (timers.length) {
        timers.sort((a, b) => a.at - b.at);
        const next = timers.shift();

        if (next.at > EPOCH + forMs) { break; }
        if (next.dead) { continue; }

        now = next.at;
        next.fn();

        if (next.every && !next.dead) { next.at = now + next.every; timers.push(next); }

        for (let i = 0; i < 5; i++) { await null; }

        if (!note().hidden && notes[notes.length - 1] !== note().textContent) { notes.push(note().textContent); }
    }

    return { asked, notes, button };
}

const gaps = (asked, ms) => asked.slice(1).map((at, i) => at - asked[i] - ms);
let failed = 0;

function check(name, pass, detail) {
    if (!pass) { failed++; }
    console.log((pass ? '  ok   ' : '  FAIL ') + name + (pass ? '' : ' ' + JSON.stringify(detail)));
}

(async () => {
    let r = await play([{ ms: 2000 }], 20000);
    check('the server gets a rest as long as the step it just worked', gaps(r.asked, 2000).every((g) => g === 2000), gaps(r.asked, 2000));

    r = await play([{ ms: 200 }], 5000);
    check('a quick server still gets a short rest', gaps(r.asked, 200).every((g) => g === 750), gaps(r.asked, 200));

    r = await play([{ ms: 30000 }], 90000);
    check('the rest is never longer than 10 seconds', gaps(r.asked, 30000).every((g) => g === 10000), gaps(r.asked, 30000));

    r = await play([{ ms: 7000 }], 40000);
    check('its own pause is not reported as a slow host', r.notes.length === 0, r.notes);

    r = await play([{ ms: 12000 }], 30000);
    check('a request that stays unanswered is reported as slow', r.notes.some((n) => n.startsWith('slow')), r.notes);

    r = await play([{ ms: 1000, fail: true }], 600000);
    check('after errors it backs off: 5, 15, 30, 60 and 120 seconds, then stops', JSON.stringify(gaps(r.asked, 1000)) === '[5000,15000,30000,60000,120000]', gaps(r.asked, 1000));
    check('the wait is explained and the button continues afterwards', r.notes.includes('retry in 5') && r.notes[r.notes.length - 1] === 'failed' && r.button.textContent === 'Continue', r.notes);

    r = await play([{ ms: 1000, fail: true }, { ms: 1000 }, { ms: 1000, fail: true }, { ms: 1000 }], 20000);
    check('a good answer resets the backoff', gaps(r.asked, 1000)[2] === 5000, gaps(r.asked, 1000));

    console.log(failed ? failed + ' failed' : 'all passed');
    process.exit(failed ? 1 : 0);
})();
