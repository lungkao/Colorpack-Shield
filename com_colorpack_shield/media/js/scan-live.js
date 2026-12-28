/**
 * Colorpack Shield: the live panel of a running file scan. The same file is shipped by the Joomla
 * and the WordPress edition; each one only says how to talk to its server.
 *
 * window.cpsScanLive({
 *     root, button,          elements: where the panel is drawn, and the button that starts
 *     labels,                texts (see text() below for the placeholders)
 *     resume,                true when an earlier scan is waiting to be continued
 *     start(), step(),       return a Promise; step resolves the progress record (or {busy:true})
 *     onDone                 called shortly after the last step
 * })
 *
 * File names come from the disk of a possibly hacked site, so they are only ever set as text.
 */
(function () {
    'use strict';

    var SLOW_AFTER = 8000;

    // Shared hosting also has to serve visitors: rest about as long as the last step took.
    var REST_MIN = 750;
    var REST_MAX = 10000;

    // After an error (429, 500, 504 ...) wait longer each time before asking again, then give up.
    var BACKOFF = [5000, 15000, 30000, 60000, 120000];

    function el(tag, cls, parent) {
        var node = document.createElement(tag);

        if (cls) {
            node.className = cls;
        }

        if (parent) {
            parent.appendChild(node);
        }

        return node;
    }

    function text(template, values) {
        return String(template || '').replace(/\{(\w+)\}/g, function (all, key) {
            return Object.prototype.hasOwnProperty.call(values, key) ? values[key] : all;
        });
    }

    function num(n) {
        return Number(n || 0).toLocaleString(document.documentElement.lang || undefined);
    }

    function clock(seconds) {
        seconds = Math.max(0, Math.round(seconds));

        return Math.floor(seconds / 60) + ':' + ('0' + (seconds % 60)).slice(-2);
    }

    function build(root, labels) {
        var ui = {};

        root.textContent = '';
        root.className = 'cps-live';

        var head = el('div', 'cps-live-head', root);
        ui.dot = el('span', 'cps-live-dot', head);
        ui.dot.setAttribute('aria-hidden', 'true');
        ui.status = el('strong', '', head);
        ui.elapsed = el('span', 'cps-live-muted', head);

        ui.bar = el('div', 'cps-live-bar', root);
        ui.bar.setAttribute('role', 'progressbar');
        ui.bar.setAttribute('aria-label', labels.running);
        ui.fill = el('i', '', ui.bar);

        ui.current = el('p', 'cps-live-path', root);
        ui.current.hidden = true;
        ui.tops = el('ul', 'cps-live-tops', root);

        var tiles = el('div', 'cps-live-tiles', root);

        ['seen', 'php', 'findings'].forEach(function (key) {
            var tile = el('div', 'cps-live-tile', tiles);
            el('span', '', tile).textContent = labels[key];
            ui[key] = el('b', '', tile);
            ui[key].textContent = '0';
            ui[key + 'Tile'] = tile;
        });

        ui.feed = el('ul', 'cps-live-feed', root);
        ui.note = el('p', 'cps-live-note', root);
        ui.note.hidden = true;
        ui.keep = el('p', 'cps-live-muted', root);
        ui.keep.textContent = labels.keep;

        // Screen readers hear a short line now and then, not every step.
        ui.say = el('span', 'cps-live-sr', root);
        ui.say.setAttribute('role', 'status');

        return ui;
    }

    window.cpsScanLive = function (options) {
        var button = options.button;
        var labels = options.labels;
        var resume = !!options.resume;
        var title = document.title;
        var ui, ticker, begun, askedAt, retryAt, first, saidAt;

        if (!button || !options.root) {
            return;
        }

        function say(message, now) {
            if (now || Date.now() - saidAt > 15000) {
                ui.say.textContent = message;
                saidAt = Date.now();
            }
        }

        function tick() {
            // Only a request still waiting for its answer counts as slow, not our own rest.
            var quiet = askedAt ? Date.now() - askedAt : 0;
            var slow = quiet > SLOW_AFTER;
            var waiting = retryAt > Date.now();

            ui.elapsed.textContent = text(labels.elapsed, { t: clock((Date.now() - begun) / 1000) });
            ui.dot.classList.toggle('is-slow', slow || waiting);
            ui.bar.classList.toggle('is-slow', slow || waiting);
            ui.note.hidden = !slow && !waiting;

            if (waiting) {
                ui.note.textContent = text(labels.retry, { s: Math.ceil((retryAt - Date.now()) / 1000) });
                say(ui.note.textContent);
            } else if (slow) {
                ui.note.textContent = text(labels.slow, { s: Math.round(quiet / 1000) });
                say(ui.note.textContent);
            }
        }

        function paint(p) {
            var percent = p.expected > 0 ? Math.min(95, Math.floor(p.seen / p.expected * 100)) : null;
            var line = text(labels.running, {});

            if (!first) {
                first = { seen: p.seen, at: Date.now() };
            }

            if (percent === null) {
                ui.bar.classList.add('is-unknown');
                ui.bar.removeAttribute('aria-valuenow');
                ui.fill.style.width = '';
            } else {
                ui.bar.classList.remove('is-unknown');
                ui.bar.setAttribute('aria-valuenow', percent);
                ui.fill.style.width = percent + '%';
                line = text(labels.percent, { p: percent });

                // Time left, from the speed seen since the first answer of this visit.
                var gone = (Date.now() - first.at) / 1000;

                if (p.seen > first.seen && p.seen < p.expected && gone > 2) {
                    line += ' · ' + text(labels.left, { t: clock((p.expected - p.seen) * gone / (p.seen - first.seen)) });
                }

                document.title = percent + '% · ' + title;
            }

            ui.status.textContent = line;
            say(line);

            ui.seen.textContent = num(p.seen);
            ui.php.textContent = num(p.php);
            ui.findings.textContent = num(p.findings);
            ui.findingsTile.classList.toggle('is-bad', p.high > 0);
            ui.findingsTile.classList.toggle('is-warn', p.findings > 0 && !p.high);

            ui.current.hidden = !p.current;
            ui.current.textContent = p.current ? labels.current + ' ' + p.current : '';

            ui.tops.textContent = '';
            (p.tops || []).forEach(function (top) {
                var item = el('li', 'is-' + top.state, ui.tops);
                item.textContent = (top.state === 'ok' ? '✓ ' : '') + top.name;
            });

            ui.feed.textContent = '';
            (p.latest || []).forEach(function (f) {
                var item = el('li', '', ui.feed);
                var tag = el('span', 'cps-live-sev is-' + f.sev, item);
                var body = el('span', '', item);

                tag.textContent = labels[f.sev] || f.sev;
                el('code', '', body).textContent = f.path;
                el('span', 'cps-live-muted', body).textContent = (f.why || []).join(' · ');
            });
        }

        function stop() {
            clearInterval(ticker);
            ui.dot.className = 'cps-live-dot is-stopped';
            ui.current.hidden = true;
            ui.keep.hidden = true;
        }

        function finish(p) {
            stop();
            ui.bar.className = 'cps-live-bar';
            ui.fill.style.width = '100%';
            ui.bar.setAttribute('aria-valuenow', 100);
            ui.status.textContent = text(p.findings ? labels.done : labels.doneClean, { n: num(p.seen), h: num(p.findings) });
            ui.note.hidden = true;
            say(ui.status.textContent, true);
            document.title = '✓ ' + title;
            setTimeout(options.onDone, 2500);
        }

        // Once a scan has started the server keeps its state, so the same button then continues it.
        // A scan that could not even start has nothing to continue.
        function fail(started) {
            stop();
            ui.status.textContent = '';
            ui.bar.classList.remove('is-unknown');
            ui.bar.classList.add('is-slow');
            ui.note.hidden = false;
            ui.note.textContent = labels.fail;
            say(labels.fail, true);
            document.title = title;

            if (started) {
                resume = true;
                button.textContent = labels.cont;
            }

            button.disabled = false;
        }

        function loop(failures) {
            var asked = askedAt = Date.now();

            retryAt = 0;

            options.step().then(function (p) {
                var took = Date.now() - asked;

                askedAt = 0;

                if (p.busy) {
                    setTimeout(function () { loop(0); }, 1500);

                    return;
                }

                paint(p);

                if (p.done) {
                    finish(p);
                } else {
                    setTimeout(function () { loop(0); }, Math.min(REST_MAX, Math.max(REST_MIN, took)));
                }
            }).catch(function () {
                askedAt = 0;

                if (failures < BACKOFF.length) {
                    retryAt = Date.now() + BACKOFF[failures];
                    tick();
                    setTimeout(function () { loop(failures + 1); }, BACKOFF[failures]);
                } else {
                    fail(true);
                }
            });
        }

        button.addEventListener('click', function () {
            button.disabled = true;
            ui = build(options.root, labels);
            options.root.hidden = false;
            ui.status.textContent = labels.starting;
            ui.bar.classList.add('is-unknown');
            begun = Date.now();
            askedAt = resume ? 0 : begun;
            retryAt = 0;
            saidAt = 0;
            first = null;
            say(labels.starting, true);
            ticker = setInterval(tick, 500);
            tick();

            if (resume) {
                loop(0);

                return;
            }

            options.start().then(function () {
                loop(0);
            }).catch(function () {
                fail(false);
            });
        });
    };
}());
