<?php
/**
 * CVE-2026-154967 virtual patch (YOOtheme Pro preview data), pure rule and through the real plugin. Included by run.php.
 *
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

use Colorpack\Plugin\System\ColorpackShield\AdminProtect\FileStateStore;
use Colorpack\Plugin\System\ColorpackShield\AdminProtect\KnownIps;
use Colorpack\Plugin\System\ColorpackShield\Waf\YoothemePreviewGuard;
use Joomla\CMS\Log\Log;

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

ipCheck('a normal request has nothing to do with the preview: let through', YoothemePreviewGuard::check(['q' => 'x', 'customizer' => 'blue'], $ygNo) === '');
ipCheck('preview data from a stranger is refused', YoothemePreviewGuard::check($ygPost($ygPlain), $ygNo) === 'unknown_visitor');
ipCheck('preview data from a known administrator is let through', YoothemePreviewGuard::check($ygPost($ygPlain), $ygYes) === '');
ipCheck('the builder\'s own @slice directive is fine for an editor', YoothemePreviewGuard::check($ygPost($ygLayout('slice')), $ygYes) === '');
ipCheck('a layout that asks to call a function is refused even from a known address', YoothemePreviewGuard::check($ygPost($ygLayout('call')), $ygYes) === 'server_directive');
ipCheck('…also the bind directive', YoothemePreviewGuard::check($ygPost($ygLayout('bind')), $ygYes) === 'server_directive');
ipCheck('…also with junk characters in the base64 that YOOtheme would strip', YoothemePreviewGuard::check($ygPost($ygLayout('call'), true), $ygYes) === 'server_directive');
ipCheck('…also inside a layout stored as a string', YoothemePreviewGuard::check($ygPost(['page' => ['content' => '<!-- ' . json_encode($ygLayout('call')) . ' -->']]), $ygYes) === 'server_directive');
ipCheck('not an array in the field: nothing YOOtheme can use', YoothemePreviewGuard::check(['customizer_session' => 'a_b', 'customizer' => ['x']], $ygNo) === '');

$ygServer = ['REQUEST_URI' => '/index.php', 'REQUEST_METHOD' => 'POST', 'SCRIPT_NAME' => '/index.php'];
$ygReq    = static function (array $params, array $post, array $server = [], string $client = 'site') use ($ygServer): bool {
    $_SERVER = $ygServer + $server + ['REMOTE_ADDR' => '8.8.4.4', 'CONTENT_TYPE' => '', 'HTTP_USER_AGENT' => 'Mozilla/5.0 test'];
    $_GET    = $_FILES = $_COOKIE = [];
    $_POST   = $post;
    $subject = new stdClass();
    $plugin  = new \Colorpack\Plugin\System\ColorpackShield\Extension\ColorpackShield($subject, ['params' => $params]);
    $plugin->setApplication(new \Colorpack\Tests\FakeApp($client, ['secret' => 'site-secret']));
    ob_start();

    try {
        $plugin->onAfterInitialise(new \Joomla\Event\Event('onAfterInitialise'));

        return false;
    } catch (\Colorpack\Tests\RequestEnded) {
        return true;
    } finally {
        ob_end_clean();
    }
};

exec('rm -rf ' . escapeshellarg(JPATH_ROOT . '/cache/colorpack_shield'));
Log::$messages = [];
ipCheck('plugin: a stranger\'s preview data is blocked on the front end', $ygReq([], $ygPost($ygPlain)));
ipCheck('…and logged as shield=yootheme', str_contains(implode("\n", Log::$messages), 'shield=yootheme rule=unknown_visitor'));
ipCheck('plugin: an ordinary form post goes through', !$ygReq([], ['name' => 'somchai']));
$ygStore = new FileStateStore(JPATH_ROOT . '/cache/colorpack_shield/admin');
KnownIps::rememberAdminAddress($ygStore, '8.8.4.4', hash_hmac('sha256', 'colorpack_shield-admin-salt', 'site-secret'), time());
ipCheck('plugin: the address an administrator logged in from may preview', !$ygReq([], $ygPost($ygPlain)));
ipCheck('plugin: …but may not send a function call', $ygReq([], $ygPost($ygLayout('call'))));
ipCheck('plugin: an address on the trusted list is not touched', !$ygReq(['allow_ips' => '9.9.9.9'], $ygPost($ygPlain), ['REMOTE_ADDR' => '9.9.9.9']));
ipCheck('plugin: an address that is not one visitor cannot be judged by address', !$ygReq([], $ygPost($ygPlain), ['REMOTE_ADDR' => '10.0.0.5']));
ipCheck('plugin: with the front end not covered nothing is blocked', !$ygReq(['cover_site' => '0'], $ygPost($ygLayout('call')), ['REMOTE_ADDR' => '8.8.8.8']));
exec('rm -rf ' . escapeshellarg(JPATH_ROOT . '/cache/colorpack_shield'));
$_POST = [];
