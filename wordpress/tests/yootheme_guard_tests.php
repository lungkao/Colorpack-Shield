<?php
/**
 * CVE-2026-154967 virtual patch (YOOtheme Pro preview data), pure rule. Included by run.php.
 *
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

use Colorpack\WP\ColorpackShield\Waf\YoothemePreviewGuard;

require_once __DIR__ . '/../colorpack-shield/src/Waf/YoothemePreviewGuard.php';

echo "== YOOtheme preview guard ==\n";

$ygPost = static function (array $data, bool $junk = false): array {
    $b = base64_encode(json_encode($data));

    return ['customizer_session' => 'abc_def', 'customizer' => $junk ? implode('!*', str_split($b, 5)) : $b];
};
$ygYes    = static fn (): bool => true;
$ygNo     = static fn (): bool => false;
$ygLayout = static function (string $directive): array {
    $field   = ['name' => 'x', 'directives' => [['name' => $directive, 'arguments' => []]]];
    $element = ['type' => 'section', 'source' => ['query' => ['name' => 'article', 'field' => $field]]];

    return ['templates' => ['t' => ['layout' => ['type' => 'layout', 'children' => [$element]]]]];
};
$ygPlain  = ['config' => [], 'page' => ['id' => 1]];

ok('a normal request has nothing to do with the preview: let through', YoothemePreviewGuard::check(['q' => 'x', 'customizer' => 'blue'], $ygNo) === '');
ok('preview data from a stranger is refused', YoothemePreviewGuard::check($ygPost($ygPlain), $ygNo) === 'unknown_visitor');
ok('preview data from a known administrator is let through', YoothemePreviewGuard::check($ygPost($ygPlain), $ygYes) === '');
ok('the builder\'s own @slice directive is fine for an editor', YoothemePreviewGuard::check($ygPost($ygLayout('slice')), $ygYes) === '');
ok('a layout that asks to call a function is refused even from a known address', YoothemePreviewGuard::check($ygPost($ygLayout('call')), $ygYes) === 'server_directive');
ok('…also the bind directive', YoothemePreviewGuard::check($ygPost($ygLayout('bind')), $ygYes) === 'server_directive');
ok('…also with junk characters in the base64 that YOOtheme would strip', YoothemePreviewGuard::check($ygPost($ygLayout('call'), true), $ygYes) === 'server_directive');
ok('…also inside a layout stored as a string', YoothemePreviewGuard::check($ygPost(['page' => ['content' => '<!-- ' . json_encode($ygLayout('call')) . ' -->']]), $ygYes) === 'server_directive');
ok('not an array in the field: nothing YOOtheme can use', YoothemePreviewGuard::check(['customizer_session' => 'a_b', 'customizer' => ['x']], $ygNo) === '');


$ygRun = static function (array $post, array $extra = []): string {
    $content = sys_get_temp_dir() . '/cps-yg-' . bin2hex(random_bytes(6));
    mkdir($content);
    $case = $extra + ['content' => $content, 'post' => $post, 'server' => ['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'POST', 'REMOTE_ADDR' => '8.8.4.4', 'HTTP_USER_AGENT' => 'Mozilla/5.0 test']];

    return trim((string) shell_exec('php ' . escapeshellarg(__DIR__ . '/guard_run.php') . ' ' . escapeshellarg((string) json_encode($case)) . ' 2>&1'));
};
ok('guard: an ordinary post reaches the site', $ygRun(['name' => 'somchai']) === 'PASSED');
ok('guard: a stranger\'s preview data does not', str_starts_with($ygRun($ygPost($ygPlain)), 'Forbidden'));
ok('guard: a signed-in editor may preview', $ygRun($ygPost($ygPlain), ['user' => 1]) === 'PASSED');
ok('guard: …but may not send a function call', str_starts_with($ygRun($ygPost($ygLayout('call')), ['user' => 1]), 'Forbidden'));

require_once __DIR__ . '/../colorpack-shield/src/Waf/KnownExploitGuard.php';

ok('guard: the image handler cannot be told to save a file', str_starts_with($ygRun([], ['get' => ['src' => 'a.jpg', 'hash' => 'x', 'SAVE' => 'a.php'], 'server' => ['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '8.8.4.4']]), 'Forbidden'));
ok('guard: an ordinary picture request passes', $ygRun([], ['get' => ['src' => 'a.jpg', 'hash' => 'x'], 'server' => ['REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '8.8.4.4']]) === 'PASSED');
