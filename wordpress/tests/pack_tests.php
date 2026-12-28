<?php
/**
 * The signed rule pack: signature checks, rule validation, install rules, hit counters, the shield itself and the real
 * plugin flow. Included by run.php (uses ok()).
 *
 * @package     Colorpack Shield (WordPress)
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

$packBase = __DIR__ . '/../colorpack-shield/src';
require_once $packBase . '/Pack/PackStore.php';
require_once $packBase . '/Waf/Shield/PackShield.php';

use Colorpack\WP\ColorpackShield\Pack\PackStore;
use Colorpack\WP\ColorpackShield\Waf\RequestData;
use Colorpack\WP\ColorpackShield\Waf\Shield\PackShield;
use Colorpack\WP\ColorpackShield\Waf\WafEngine;
use Colorpack\WP\ColorpackShield\Waf\WafResult;

echo "== Rule pack: signature, rules, install, counters ==\n";

$kp       = sodium_crypto_sign_keypair();
$secret   = sodium_crypto_sign_secretkey($kp);
$otherKp  = sodium_crypto_sign_keypair();
$keys     = ['t1' => base64_encode(sodium_crypto_sign_publickey($kp))];
$packDir  = sys_get_temp_dir() . '/cp-pack-' . bin2hex(random_bytes(4));

$sign = static function (array $rules, int $v = 1, string $key = 't1', ?string $with = null) use ($secret): array {
    $payload = json_encode(['v' => $v, 'issued' => gmdate('c'), 'rules' => $rules]);

    return ['payload' => $payload, 'sig' => base64_encode(sodium_crypto_sign_detached($payload, $with ?? $secret)), 'key' => $key];
};
$rule = static fn (string $id, string $match, string $mode = 'log', array $extra = []): array => ['id' => $id, 'mode' => $mode, 'match' => $match] + $extra;

$store = new PackStore($packDir, $keys);
$good  = $sign([$rule('R-0001', 'evil_marker\(', 'enforce')]);

ok('a pack signed with a known key verifies', ($store->verify($good)['v'] ?? null) === 1);
ok('the built-in key id is the one the manager signs with', isset(PackStore::KEYS['cp1']) && strlen(base64_decode(PackStore::KEYS['cp1'])) === 32);

$tampered = $good;
$tampered['payload'] = str_replace('evil_marker', 'evil_markeX', $tampered['payload']);
ok('a payload changed after signing is refused', $store->verify($tampered) === null);
ok('a signature from another key is refused', $store->verify($sign([$rule('R-0001', 'abc')], 1, 't1', sodium_crypto_sign_secretkey($otherKp))) === null);
ok('an unknown key id is refused', $store->verify($sign([$rule('R-0001', 'abc')], 1, 'zz')) === null);
ok('a missing or garbage signature is refused', $store->verify(['payload' => $good['payload'], 'key' => 't1']) === null && $store->verify(['payload' => $good['payload'], 'sig' => '!!!', 'key' => 't1']) === null);
ok('an oversized payload is refused', $store->verify($sign(array_fill(0, 5000, $rule('R-0001', 'abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz')))) === null);

$mixed = $store->verify($sign([
    $rule('R-0001', 'fine_pattern'),
    $rule('X-1', 'bad_id_pattern'),
    $rule('R-0002', 'bad_mode_pattern', 'delete'),
    $rule('R-0003', '[unclosed'),
    $rule('R-0004', 'ab'),
    $rule('R-0005', 'scope_pattern', 'log', ['scope' => ['everywhere']]),
    $rule('R-0006', 'param_pattern', 'log', ['param' => ['bad name!']]),
    $rule('R-0007', 'good_all', 'enforce', ['scope' => ['site', 'administrator'], 'path' => '/index\.php', 'param' => ['id', 'jform[title]']]),
]));
ok('malformed rules are dropped, valid ones kept', array_column($mixed['rules'], 'id') === ['R-0001', 'R-0007']);
ok('a rule without a scope covers the public site and the API only', $mixed['rules'][0]['scope'] === ['site', 'api']);

ok('nothing installed yet: revision 0, no payload', $store->revision() === 0 && $store->payload() === null);
ok('install stores a verified pack', $store->install($good) === true && $store->revision() === 1);
$file = file_get_contents($packDir . '/rulepack.php');
ok('the pack file answers 404 if requested over the web', str_starts_with($file, "<?php http_response_code(404); exit; ?>\n"));
ok('an older or equal revision is not installed over a newer one', $store->install($sign([$rule('R-0009', 'other_pattern')], 1)) === false && $store->install($sign([$rule('R-0009', 'other_pattern')], 0)) === false);
ok('a newer revision replaces it', $store->install($sign([$rule('R-0002', 'second_pattern')], 2)) === true && (new PackStore($packDir, $keys))->revision() === 2);
ok('a pack that does not verify is never installed', $store->install($tampered) === false);

file_put_contents($packDir . '/rulepack.php', str_replace('second_pattern', 'secondXpattern', file_get_contents($packDir . '/rulepack.php')));
ok('editing the pack file on disk breaks it: no rules are used', (new PackStore($packDir, $keys))->payload() === null);
@unlink($packDir . '/rulepack.php');

$counts = new PackStore($packDir, $keys);
$counts->bump('R-0001', false);
$counts->bump('R-0001', true);
$counts->bump('R-0002', false);
$taken = $counts->takeCounts();
usort($taken, static fn ($a, $b) => strcmp($a['id'], $b['id']));
ok('hit counters add up, with editor hits counted apart', $taken === [['id' => 'R-0001', 'hits' => 2, 'fp' => 1], ['id' => 'R-0002', 'hits' => 1, 'fp' => 0]]);
ok('taking the counters clears them', $counts->takeCounts() === []);
$counts->putBack($taken);
$counts->bump('R-0001', false);
$again = $counts->takeCounts();
usort($again, static fn ($a, $b) => strcmp($a['id'], $b['id']));
ok('counters given back after a failed send are not lost', $again[0] === ['id' => 'R-0001', 'hits' => 3, 'fp' => 1]);
ok('the counters file answers 404 too', str_starts_with((string) file_get_contents($packDir . '/counts.php'), "<?php http_response_code(404); exit; ?>\n"));

echo "== Rule pack: the shield ==\n";

$data = static fn (array $get = [], array $post = []): RequestData => new RequestData(['GET' => $get, 'POST' => $post]);
$run  = static function (array $rules, array $req, string $client = 'site', string $path = '/index.php', bool $editor = false, ?array &$seen = null): ?WafResult {
    $seen = [];
    $r    = (new PackShield($rules, $client, $path, $editor, static function (string $id, bool $fp) use (&$seen): void {
        $seen[] = [$id, $fp];
    }))->inspectAll($req[0] ?? new RequestData([]));

    return $r[0] ?? null;
};

$enforce = [$rule('R-0001', 'evil_marker\(', 'enforce', ['scope' => ['site', 'api']])];
$hit     = $run($enforce, [$data(['x' => 'a evil_marker( b'])]);
ok('an enforce rule blocks a matching value', $hit !== null && $hit->mode === WafResult::MODE_BLOCK && $hit->shield === 'pack' && $hit->rule === 'R-0001');
ok('the same rule leaves other requests alone', $run($enforce, [$data(['x' => 'hello world', 'y' => 'select a colour'])]) === null);
$log = $run([$rule('R-0002', 'evil_marker\(', 'log', ['scope' => ['site']])], [$data(['x' => 'evil_marker('])]);
ok('a log rule records but does not block', $log !== null && $log->mode === WafResult::MODE_LOG);
ok('a URL-encoded or HTML-encoded form of the value is caught as well', $run($enforce, [$data(['x' => 'evil_marker%28'])]) !== null);
ok('a rule applies only to its own clients', $run($enforce, [$data(['x' => 'evil_marker('])], 'administrator') === null && $run($enforce, [$data(['x' => 'evil_marker('])], 'api') !== null);
$pathRule = [$rule('R-0003', 'evil_marker\(', 'enforce', ['path' => '^/index\.php$'])];
ok('a path condition limits where the rule runs', $run($pathRule, [$data(['x' => 'evil_marker('])], 'site', '/other') === null && $run($pathRule, [$data(['x' => 'evil_marker('])], 'site', '/index.php') !== null);
$paramRule = [$rule('R-0004', 'evil_marker\(', 'enforce', ['param' => ['id', 'title']])];
ok('a parameter condition limits which field is read, nested names included', $run($paramRule, [$data(['q' => 'evil_marker('])]) === null
    && $run($paramRule, [$data(['ID' => 'evil_marker('])]) !== null && $run($paramRule, [$data([], ['jform' => ['title' => 'evil_marker(']])]) !== null);

$editorHit = $run($enforce, [$data(['x' => 'evil_marker('])], 'site', '/index.php', true, $seen);
ok('a hit on a signed-in editor never blocks, is marked tolerated and counted as a mistake', $editorHit !== null && $editorHit->mode === WafResult::MODE_LOG && $editorHit->note === 'tolerated' && $seen === [['R-0001', true]]);
$run($enforce, [$data(['x' => 'evil_marker('])], 'site', '/index.php', false, $seen);
ok('a hit on a visitor is counted as a real attack', $seen === [['R-0001', false]]);

$t0   = microtime(true);
$slow = $run([$rule('R-0005', '(a+)+b$', 'enforce')], [$data(['x' => str_repeat('a', 30000)])]);
ok('a pathological pattern cannot hang the request (limits make it fail open, quickly)', $slow === null && microtime(true) - $t0 < 2.0);

$engine = new WafEngine([new PackShield($enforce, 'site', '/index.php', false)], ['pack' => ['site']]);
ok('through the engine an enforce rule becomes a block', $engine->inspect('site', $data(['x' => 'evil_marker(']))->matched === true && $engine->inspect('site', $data(['x' => 'fine']))->matched === false);

echo "== Rule pack: through the WordPress guard ==\n";

$pdir = sys_get_temp_dir() . '/cps-pack-guard-' . bin2hex(random_bytes(4));
$pdirPack = $pdir . '/colorpack-shield/rulepack';
mkdir($pdirPack, 0777, true);
$visitorCase = static fn (array $extra = []): array => $extra + ['settings' => ['waf_enabled' => '1'], 'get' => ['x' => 'evil_marker('], 'server' => ['REQUEST_URI' => '/?x=1'], 'dir' => $pdir];
$runGuard = static fn (array $case): string => trim((string) shell_exec('php ' . escapeshellarg(__DIR__ . '/guard_run.php') . ' ' . escapeshellarg((string) json_encode($case)) . ' 2>&1'));
$refused  = static fn (string $out): bool => str_starts_with($out, 'Forbidden');

$ownStore = new PackStore($pdirPack, $keys);
$ownStore->install($sign([$rule('R-0101', 'evil_marker\(', 'enforce')], 5));
ok('a pack signed with a key the plugin does not know is ignored', $runGuard($visitorCase()) === 'PASSED');
ok('an ignored pack leaves no counters', !is_file($pdirPack . '/counts.php'));
ok('an enforce rule from a properly signed pack blocks the attack', $refused($runGuard($visitorCase(['pack_keys' => $keys]))));
ok('the same pack leaves a normal request alone', $runGuard($visitorCase(['pack_keys' => $keys, 'get' => ['x' => 'hello']])) === 'PASSED');
ok('the rule pack can be switched off in the settings', $runGuard($visitorCase(['pack_keys' => $keys, 'settings' => ['waf_enabled' => '1', 'rule_pack' => '0']])) === 'PASSED');
ok('the blocked attack was counted as a real hit, not a mistake', (new PackStore($pdirPack, $keys))->takeCounts() === [['id' => 'R-0101', 'hits' => 1, 'fp' => 0]]);

(new PackStore($pdirPack, $keys))->install($sign([$rule('R-0102', 'evil_marker\(', 'log')], 6));
ok('a log rule lets the request through', $runGuard($visitorCase(['pack_keys' => $keys])) === 'PASSED');
(new PackStore($pdirPack, $keys))->takeCounts();

(new PackStore($pdirPack, $keys))->install($sign([$rule('R-0103', 'evil_marker\(', 'enforce')], 7));
ok('a signed-in editor is never blocked by a pack rule', $runGuard($visitorCase(['pack_keys' => $keys, 'user' => 1])) === 'PASSED');
ok('but the hit is reported as a mistake so the manager withdraws the rule', (new PackStore($pdirPack, $keys))->takeCounts() === [['id' => 'R-0103', 'hits' => 1, 'fp' => 1]]);

foreach (glob($pdirPack . '/*') ?: [] as $f) {
    @unlink($f);
}

@rmdir($pdirPack);
@rmdir($pdir . '/colorpack-shield');
@rmdir($pdir);
foreach (glob($packDir . '/*') ?: [] as $f) {
    @unlink($f);
}

@rmdir($packDir);
