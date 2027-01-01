<?php
/**
 * Colorpack Shield (WordPress) — WAF core standalone test harness (no WordPress required).
 *
 * Run:  php pkg_colorpack_shield_wp/tests/run.php
 * Exits 0 if every fixture behaves, 1 otherwise.
 *
 * @package     Colorpack Shield (WordPress)
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

define('COLORPACK_SHIELD_WP_TEST', 1);

$waf = __DIR__ . '/../colorpack-shield/src/Waf';
require $waf . '/WafResult.php';
require $waf . '/Normalizer.php';
require $waf . '/PathNormalizer.php';
require $waf . '/RequestData.php';
require $waf . '/BodyParser.php';
require $waf . '/RequestMeta.php';
require $waf . '/Shield/ShieldInterface.php';
require $waf . '/Shield/MultiResultShield.php';
require $waf . '/Shield/AbstractRegexShield.php';
require $waf . '/Shield/SqliShield.php';
require $waf . '/Shield/XssShield.php';
require $waf . '/Shield/LfiShield.php';
require $waf . '/Shield/RfiShield.php';
require $waf . '/Shield/CmdiShield.php';
require $waf . '/Shield/SsrfShield.php';
require $waf . '/Shield/XxeShield.php';
require $waf . '/Shield/SstiShield.php';
require $waf . '/Shield/UserAgentShield.php';
require $waf . '/Shield/HeaderShield.php';
require $waf . '/Shield/PathShield.php';
require $waf . '/Rules/HeaderRules.php';
require $waf . '/Rules/PathRules.php';
require $waf . '/WafEngine.php';
require __DIR__ . '/../colorpack-shield/src/Net/ClientIpResolver.php';
require __DIR__ . '/../colorpack-shield/src/Net/ClientIp.php';
require __DIR__ . '/../colorpack-shield/src/Net/CloudflareRanges.php';
require __DIR__ . '/../colorpack-shield/src/Geo/CidrMatcher.php';
require __DIR__ . '/../colorpack-shield/src/Net/IpAllowList.php';
require __DIR__ . '/../colorpack-shield/src/Net/IpCountry.php';

$gemini = __DIR__ . '/../colorpack-shield/src/Gemini';
require $gemini . '/HttpTransport.php';
require $gemini . '/CurlTransport.php';
require $gemini . '/Config.php';
require $gemini . '/PromptBuilder.php';
require $gemini . '/Client.php';

$admin = __DIR__ . '/../colorpack-shield/src/Admin';
require $admin . '/LogReader.php';
require $admin . '/LogFilter.php';
require $admin . '/ActivityLog.php';
require $admin . '/SimpleMarkdown.php';

$ap = __DIR__ . '/../colorpack-shield/src/AdminProtect';
require $ap . '/StateStore.php';
require $ap . '/FileStateStore.php';
require $ap . '/MemoryStateStore.php';
require $ap . '/LockDecision.php';
require $ap . '/LockoutPolicy.php';
require $ap . '/LoginRateLimit.php';
require $ap . '/AccessGateConfig.php';
require $ap . '/AccessGate.php';
require $ap . '/KnownIps.php';
require $ap . '/AdminChangeDetector.php';
require $ap . '/AlertThrottle.php';
require $ap . '/AdminProtectConfig.php';
require $ap . '/MfaPolicy.php';

$scanner = __DIR__ . '/../colorpack-shield/src/Scanner';
require $scanner . '/SignatureRules.php';
require $scanner . '/LocationRules.php';
require $scanner . '/FileScanner.php';
require $scanner . '/ScanProgress.php';
require $scanner . '/ScanStore.php';
require $scanner . '/FileGuard.php';
require $scanner . '/Quarantine.php';
require $scanner . '/PhpSyntax.php';
require $scanner . '/LineMarker.php';

$admin2 = __DIR__ . '/../colorpack-shield/src/Admin';
require $admin2 . '/ScoreCalculator.php';
require $admin2 . '/DashboardPlanner.php';

require __DIR__ . '/../colorpack-shield/src/Headers/SecurityHeaders.php';
require __DIR__ . '/../colorpack-shield/src/Update/ReleaseFeed.php';

$mfa = __DIR__ . '/../colorpack-shield/src/Mfa';
require $mfa . '/Totp.php';
require $mfa . '/BackupCodes.php';
require $mfa . '/MfaChallenge.php';

$pass = 0;
$fail = 0;

/** Shared by every test file included below. */
function ok(string $label, bool $condition): void
{
    global $pass, $fail;

    if ($condition) {
        $pass++;
    } else {
        $fail++;
        echo "FAIL: $label\n";
    }
}

require __DIR__ . '/waf_tests.php';
require __DIR__ . '/waf_exceptions_tests.php';
require __DIR__ . '/gemini_tests.php';
require __DIR__ . '/admin_tests.php';
require __DIR__ . '/admin_protect_tests.php';
require __DIR__ . '/admin_gate_tests.php';
require __DIR__ . '/file_scanner_tests.php';
require __DIR__ . '/scanner_actions_tests.php';
require __DIR__ . '/dashboard_tests.php';
require __DIR__ . '/mfa_tests.php';

echo "== Security audit 0.17.3 ==\n";
defined('ABSPATH') || define('ABSPATH', __DIR__ . '/');
require_once __DIR__ . '/../colorpack-shield/src/Mfa/MfaStore.php';
$cpsMeta = [];
if (!function_exists('get_user_meta')) {
    function get_user_meta($id, $key, $single = false) { global $cpsMeta; return $cpsMeta[$id][$key] ?? ''; }
    function update_user_meta($id, $key, $value) { global $cpsMeta; $cpsMeta[$id][$key] = $value; }
    function delete_user_meta($id, $key) { global $cpsMeta; unset($cpsMeta[$id][$key]); }
}
$ms = \Colorpack\WP\ColorpackShield\Mfa\MfaStore::class;
$ms::startEnrollment(7, 'AAAA');
$ms::confirm(7, ['h1']);
$ms::startEnrollment(7, 'BBBB');
ok('MFA: "start" cannot replace a confirmed second factor', $ms::hasConfirmedMfa(7) && $ms::get(7)['secret'] === 'AAAA');
$ms::cancelEnrollment(7);
ok('MFA: "cancel" cannot remove a confirmed second factor', $ms::hasConfirmedMfa(7) && $ms::get(7)['backup_codes'] === ['h1']);
$ms::startEnrollment(8, 'CCCC');
$ms::cancelEnrollment(8);
ok('MFA: an unfinished enrolment can still be cancelled', $ms::get(8)['secret'] === null);

defined('ABSPATH') || define('ABSPATH', __DIR__ . '/');
foreach (['Net/TrustPolicy', 'Waf/UploadThreat', 'Waf/UploadScanner'] as $c) {
    require_once __DIR__ . "/../colorpack-shield/src/$c.php";
}
$wafSrv = ['REMOTE_ADDR' => '87.124.9.4', 'HTTP_X_FORWARDED_FOR' => '8.8.8.8'];
$bare = (new \Colorpack\WP\ColorpackShield\Net\ClientIpResolver([], [], true))->resolve($wafSrv);
ok('WAF not configured: a listed WAF address gets no trust at all', \Colorpack\WP\ColorpackShield\Net\TrustPolicy::decide($bare, true) === \Colorpack\WP\ColorpackShield\Net\TrustPolicy::NONE && $bare->unlistedProxy);
$set = (new \Colorpack\WP\ColorpackShield\Net\ClientIpResolver([], ['87.124.9.4'], true))->resolve($wafSrv);
ok('WAF configured as a proxy: the real visitor address is used', $set->ip === '8.8.8.8' && !$set->unlistedProxy);
$own = (new \Colorpack\WP\ColorpackShield\Net\ClientIpResolver([], [], true))->resolve(['REMOTE_ADDR' => '8.8.8.8', 'HTTP_X_REAL_IP' => '8.8.8.8']);
ok('a server that already restored the visitor address keeps full trust', !$own->unlistedProxy && \Colorpack\WP\ColorpackShield\Net\TrustPolicy::decide($own, true) === \Colorpack\WP\ColorpackShield\Net\TrustPolicy::FULL);
$img = ['name' => 'photo.JPG', 'type' => 'image/jpeg', 'tmp_name' => '', 'error' => 0, 'size' => 10];
foreach (['.jpg,.png', 'jpg png', 'jpg; png', '*.jpg, *.png'] as $typed) {
    ok('upload allow-list as people type it: ' . $typed, (new \Colorpack\WP\ColorpackShield\Waf\UploadScanner(0, [strtolower($typed)]))->inspectFile($img) === null && (new \Colorpack\WP\ColorpackShield\Waf\UploadScanner(0, preg_split('/,/', $typed)))->inspectFile(['name' => 'a.pdf'] + $img) !== null);
}
$lf = tempnam(sys_get_temp_dir(), 'cps');
(new \Colorpack\WP\ColorpackShield\Admin\ActivityLog($lf))->write('BLOCK', ['client' => 'site', 'shield' => 'xss', 'src' => 'JSON', 'key' => 'x shield=sqli src=GET key=id', 'uri' => '/a?b=1 shield=sqli', 'file' => 'my photo shield=sqli.php', 'detail' => 'd key=z', 'sample' => 'a b=c'], '203.0.113.9');
$lr = \Colorpack\WP\ColorpackShield\Admin\LogReader::parseLine(trim((string) file_get_contents($lf)))['f'];
unlink($lf);
ok('log: no value can forge another field of the line', $lr['shield'] === 'xss' && $lr['src'] === 'JSON' && !str_contains($lr['key'], ' ') && $lr['uri'] === '/a?b=1%20shield=sqli' && str_starts_with($lr['file'], 'my photo') && $lr['sample'] === 'a b=c');
require __DIR__ . '/ip_country_tests.php';
require __DIR__ . '/settings_tests.php';
require __DIR__ . '/guard_tests.php';
require __DIR__ . '/security_headers_tests.php';
require __DIR__ . '/injection_shields_tests.php';
require __DIR__ . '/update_tests.php';
require __DIR__ . '/upload_scanner_tests.php';
require __DIR__ . '/pack_tests.php';
require __DIR__ . '/yootheme_guard_tests.php';

echo "\n$pass passed, $fail failed.\n";
exit($fail === 0 ? 0 : 1);
