<?php
/**
 * The WordPress probe block (WpBotPolicy).
 * Included by run.php.
 *
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later
 */

require_once __DIR__ . '/../plugins/system/colorpack_shield/src/Export/WpBotPolicy.php';

use Colorpack\Plugin\System\ColorpackShield\Export\HtaccessBlock;
use Colorpack\Plugin\System\ColorpackShield\Export\WpBotPolicy;

echo "== WordPress bot block: rule text ==\n";

// The pattern of the one rule in the text, matched as the server would: case-insensitive; nginx sees a leading slash.
$wpHit = static function (string $text, string $path): bool {
    preg_match('/^(?:RewriteRule (\S+) - \[F,L,NC\]|if \(\$uri ~\* "([^"]+)"\) \{ return 403; \})$/m', $text, $m);
    $nginx = isset($m[2]);

    return preg_match('~' . ($nginx ? $m[2] : $m[1]) . '~i', ($nginx ? '/' : '') . $path) === 1;
};

foreach (['apache' => WpBotPolicy::apache(), 'nginx' => WpBotPolicy::nginx()] as $wpKind => $wpText) {
    $blocked = ['wp-login.php', 'blog/wp-includes/js/json2.js', 'WP-ADMIN/', 'xmlrpc.php', 'wp-json', 'a/b/wlwmanifest.xml', 'wp-config.php', 'wp-content/x'];
    $open    = ['', 'index.php', 'news/wp-admin-guide.html', 'images/wp-content.jpg', 'administrator/index.php', 'xmlrpc.phps', 'my-wp-admin/x'];
    ipCheck("$wpKind: WordPress paths are refused", array_filter($blocked, static fn ($p) => !$wpHit($wpText, $p)) === []);
    ipCheck("$wpKind: ordinary Joomla paths that only contain the words stay open", array_filter($open, static fn ($p) => $wpHit($wpText, $p)) === []);
}

$wpOff = HtaccessBlock::render();
$wpOn  = HtaccessBlock::render([], ['wp_bots' => true]);
ipCheck('.htaccess block: no WordPress rule unless asked', !str_contains($wpOff, 'wp-includes'));
ipCheck('.htaccess block: the rule is inside <IfModule mod_rewrite.c> and before the end marker', (bool) preg_match('~<IfModule mod_rewrite\.c>\nRewriteEngine On\n[^<]*RewriteRule [^\n]*wp-includes[^\n]*\n</IfModule>~', $wpOn) && str_ends_with($wpOn, HtaccessBlock::END . "\n"));
ipCheck('.htaccess block with the rule: remove(insert(x)) gives back x', HtaccessBlock::remove(HtaccessBlock::insert("a\nb\n", $wpOn)) === "a\nb\n");

echo "== .htaccess block: the choices of the block already in the file are read back ==\n";

$rbNone = HtaccessBlock::read("RewriteEngine On\n");
ipCheck('no block: nothing to read back', $rbNone === null);

foreach ([
    'all on'  => ['headers' => true, 'hsts' => true, 'samesite' => true, 'code_dirs' => true, 'wp_bots' => true],
    'all off' => ['headers' => false, 'hsts' => false, 'samesite' => false, 'code_dirs' => false, 'wp_bots' => false],
] as $rbName => $rbOpts) {
    $rbAllow = $rbOpts['code_dirs'] ? ['/components/com_pay/notify.php', '/api-hooks/'] : [];
    $rbGot   = HtaccessBlock::read("# mine\r\n" . HtaccessBlock::insert("x\r\n", HtaccessBlock::render($rbAllow, $rbOpts)));
    ipCheck("read back, $rbName: the same options and exceptions", $rbGot === $rbOpts + ['allow' => $rbAllow]);
}

$rbOld = str_replace("# WordPress bot block: off\n", '', HtaccessBlock::render());
ipCheck('a block written before the WordPress rule existed offers it ticked', (HtaccessBlock::read($rbOld)['wp_bots'] ?? null) === true);
