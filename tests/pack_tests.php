<?php
/**
 * The signed rule pack: signature checks, rule validation, install rules, hit counters, the shield itself and the real
 * plugin flow. Included by run.php (reuses ipCheck, flow and the JPATH_ROOT of the plugin-flow tests).
 *
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

use Colorpack\Plugin\System\ColorpackShield\Pack\PackStore;
use Colorpack\Plugin\System\ColorpackShield\Waf\RequestData;
use Colorpack\Plugin\System\ColorpackShield\Waf\Shield\PackShield;
use Colorpack\Plugin\System\ColorpackShield\Waf\WafEngine;
use Colorpack\Plugin\System\ColorpackShield\Waf\WafResult;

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

ipCheck('a pack signed with a known key verifies', ($store->verify($good)['v'] ?? null) === 1);
ipCheck('the built-in key id is the one the manager signs with', isset(PackStore::KEYS['cp1']) && strlen(base64_decode(PackStore::KEYS['cp1'])) === 32);

$tampered = $good;
$tampered['payload'] = str_replace('evil_marker', 'evil_markeX', $tampered['payload']);
ipCheck('a payload changed after signing is refused', $store->verify($tampered) === null);
ipCheck('a signature from another key is refused', $store->verify($sign([$rule('R-0001', 'abc')], 1, 't1', sodium_crypto_sign_secretkey($otherKp))) === null);
ipCheck('an unknown key id is refused', $store->verify($sign([$rule('R-0001', 'abc')], 1, 'zz')) === null);
ipCheck('a missing or garbage signature is refused', $store->verify(['payload' => $good['payload'], 'key' => 't1']) === null && $store->verify(['payload' => $good['payload'], 'sig' => '!!!', 'key' => 't1']) === null);
ipCheck('an oversized payload is refused', $store->verify($sign(array_fill(0, 5000, $rule('R-0001', 'abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz')))) === null);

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
ipCheck('malformed rules are dropped, valid ones kept', array_column($mixed['rules'], 'id') === ['R-0001', 'R-0007']);
ipCheck('a rule without a scope covers the public site and the API only', $mixed['rules'][0]['scope'] === ['site', 'api']);

ipCheck('nothing installed yet: revision 0, no payload', $store->revision() === 0 && $store->payload() === null);
ipCheck('install stores a verified pack', $store->install($good) === true && $store->revision() === 1);
$file = file_get_contents($packDir . '/rulepack.php');
ipCheck('the pack file answers 404 if requested over the web', str_starts_with($file, "<?php http_response_code(404); exit; ?>\n"));
ipCheck('an older or equal revision is not installed over a newer one', $store->install($sign([$rule('R-0009', 'other_pattern')], 1)) === false && $store->install($sign([$rule('R-0009', 'other_pattern')], 0)) === false);
ipCheck('a newer revision replaces it', $store->install($sign([$rule('R-0002', 'second_pattern')], 2)) === true && (new PackStore($packDir, $keys))->revision() === 2);
ipCheck('a pack that does not verify is never installed', $store->install($tampered) === false);

file_put_contents($packDir . '/rulepack.php', str_replace('second_pattern', 'secondXpattern', file_get_contents($packDir . '/rulepack.php')));
ipCheck('editing the pack file on disk breaks it: no rules are used', (new PackStore($packDir, $keys))->payload() === null);
@unlink($packDir . '/rulepack.php');

$counts = new PackStore($packDir, $keys);
$counts->bump('R-0001', false);
$counts->bump('R-0001', true);
$counts->bump('R-0002', false);
$taken = $counts->takeCounts();
usort($taken, static fn ($a, $b) => strcmp($a['id'], $b['id']));
ipCheck('hit counters add up, with editor hits counted apart', $taken === [['id' => 'R-0001', 'hits' => 2, 'fp' => 1], ['id' => 'R-0002', 'hits' => 1, 'fp' => 0]]);
ipCheck('taking the counters clears them', $counts->takeCounts() === []);
$counts->putBack($taken);
$counts->bump('R-0001', false);
$again = $counts->takeCounts();
usort($again, static fn ($a, $b) => strcmp($a['id'], $b['id']));
ipCheck('counters given back after a failed send are not lost', $again[0] === ['id' => 'R-0001', 'hits' => 3, 'fp' => 1]);
ipCheck('the counters file answers 404 too', str_starts_with((string) file_get_contents($packDir . '/counts.php'), "<?php http_response_code(404); exit; ?>\n"));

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
ipCheck('an enforce rule blocks a matching value', $hit !== null && $hit->mode === WafResult::MODE_BLOCK && $hit->shield === 'pack' && $hit->rule === 'R-0001');
ipCheck('the same rule leaves other requests alone', $run($enforce, [$data(['x' => 'hello world', 'y' => 'select a colour'])]) === null);
$log = $run([$rule('R-0002', 'evil_marker\(', 'log', ['scope' => ['site']])], [$data(['x' => 'evil_marker('])]);
ipCheck('a log rule records but does not block', $log !== null && $log->mode === WafResult::MODE_LOG);
ipCheck('a URL-encoded or HTML-encoded form of the value is caught as well', $run($enforce, [$data(['x' => 'evil_marker%28'])]) !== null);
ipCheck('a rule applies only to its own clients', $run($enforce, [$data(['x' => 'evil_marker('])], 'administrator') === null && $run($enforce, [$data(['x' => 'evil_marker('])], 'api') !== null);
$pathRule = [$rule('R-0003', 'evil_marker\(', 'enforce', ['path' => '^/index\.php$'])];
ipCheck('a path condition limits where the rule runs', $run($pathRule, [$data(['x' => 'evil_marker('])], 'site', '/other') === null && $run($pathRule, [$data(['x' => 'evil_marker('])], 'site', '/index.php') !== null);
$paramRule = [$rule('R-0004', 'evil_marker\(', 'enforce', ['param' => ['id', 'title']])];
ipCheck('a parameter condition limits which field is read, nested names included', $run($paramRule, [$data(['q' => 'evil_marker('])]) === null
    && $run($paramRule, [$data(['ID' => 'evil_marker('])]) !== null && $run($paramRule, [$data([], ['jform' => ['title' => 'evil_marker(']])]) !== null);

$editorHit = $run($enforce, [$data(['x' => 'evil_marker('])], 'site', '/index.php', true, $seen);
ipCheck('a hit on a signed-in editor never blocks, is marked tolerated and counted as a mistake', $editorHit !== null && $editorHit->mode === WafResult::MODE_LOG && $editorHit->note === 'tolerated' && $seen === [['R-0001', true]]);
$run($enforce, [$data(['x' => 'evil_marker('])], 'site', '/index.php', false, $seen);
ipCheck('a hit on a visitor is counted as a real attack', $seen === [['R-0001', false]]);

$t0   = microtime(true);
$slow = $run([$rule('R-0005', '(a+)+b$', 'enforce')], [$data(['x' => str_repeat('a', 30000)])]);
ipCheck('a pathological pattern cannot hang the request (limits make it fail open, quickly)', $slow === null && microtime(true) - $t0 < 2.0);

$engine = new WafEngine([new PackShield($enforce, 'site', '/index.php', false)], ['pack' => ['site']]);
ipCheck('through the engine an enforce rule becomes a block', $engine->inspect('site', $data(['x' => 'evil_marker(']))->matched === true && $engine->inspect('site', $data(['x' => 'fine']))->matched === false);

echo "== Rule pack: through the real plugin ==\n";

$packLive = JPATH_ROOT . '/cache/colorpack_shield/rulepack';
@mkdir($packLive, 0755, true);
$visitor  = ['REMOTE_ADDR' => '198.51.100.7'];
$attackX  = ['x' => 'evil_marker('];

$ownStore = new PackStore($packLive, $keys);
$ownStore->install($sign([$rule('R-0101', 'evil_marker\(', 'enforce')], 5));
flowCheck('a pack signed with a key the plugin does not know is ignored', flow([], $visitor, $attackX), false);
ipCheck('an ignored pack leaves no counters', !is_file($packLive . '/counts.php'));

\define('COLORPACK_SHIELD_TEST_PACK_KEYS', $keys);
flowCheck('an enforce rule from a properly signed pack blocks the attack', flow([], $visitor, $attackX), true);
flowCheck('the same pack leaves a normal request alone', flow([], $visitor, ['x' => 'hello']), false);
flowCheck('the rule pack can be switched off in the settings', flow(['rule_pack' => 0], $visitor, $attackX), false);
flowCheck('the rule does not run on the administrator unless the rule says so', flow([], $visitor, $attackX, [], 'administrator'), false);
$taken = (new PackStore($packLive, $keys))->takeCounts();
ipCheck('the blocked attack was counted as a real hit, not a mistake', $taken === [['id' => 'R-0101', 'hits' => 1, 'fp' => 0]]);

$ownStore = new PackStore($packLive, $keys);
$ownStore->install($sign([$rule('R-0102', 'evil_marker\(', 'log')], 6));
flowCheck('a log rule lets the request through', flow([], $visitor, $attackX), false);
ipCheck('and the hit is written to the Shield log', str_contains(implode("\n", \Joomla\CMS\Log\Log::$messages), 'R-0102'));
(new PackStore($packLive, $keys))->takeCounts();

$editorFlow = static function (array $get): array {
    $_SERVER = ['REQUEST_URI' => '/index.php', 'CONTENT_TYPE' => '', 'REMOTE_ADDR' => '198.51.100.7'];
    $_GET    = $get;
    $_POST   = $_COOKIE = $_FILES = [];
    $user    = new class {
        public int $id = 7;
        public bool $guest = false;

        public function authorise(string $action): bool
        {
            return $action === 'core.manage';
        }
    };
    $plugin  = new \Colorpack\Plugin\System\ColorpackShield\Extension\ColorpackShield(new stdClass(), ['params' => []]);
    $app     = new \Colorpack\Tests\FakeApp('site', ['identity' => $user]);
    $plugin->setApplication($app);
    ob_start();

    try {
        $plugin->onAfterInitialise(new \Joomla\Event\Event('onAfterInitialise'));
        $blocked = false;
    } catch (\Colorpack\Tests\RequestEnded) {
        $blocked = true;
    }

    ob_end_clean();

    return ['blocked' => $blocked];
};
(new PackStore($packLive, $keys))->install($sign([$rule('R-0103', 'evil_marker\(', 'enforce')], 7));
flowCheck('a signed-in editor is never blocked by a pack rule', $editorFlow($attackX), false);
$mistakes = (new PackStore($packLive, $keys))->takeCounts();
ipCheck('but the hit is reported as a mistake so the manager withdraws the rule', $mistakes === [['id' => 'R-0103', 'hits' => 1, 'fp' => 1]]);

@unlink($packLive . '/rulepack.php');
@unlink($packLive . '/counts.php');
@rmdir($packLive);
@rmdir(JPATH_ROOT . '/cache/colorpack_shield');
@rmdir(JPATH_ROOT . '/cache');

foreach (glob($packDir . '/*') ?: [] as $f) {
    @unlink($f);
}

@rmdir($packDir);
