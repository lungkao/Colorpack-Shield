<?php
/**
 * Runs ONE request through the WordPress guard (Waf\Bootstrap) with a tiny stand-in for the WordPress
 * functions it calls, in its own process because a blocked request ends with exit.
 *
 * Usage: php guard_run.php '<json: {"settings":{...},"server":{...},"get":{...},"post":{...},"files":{...},"dir":"..."}>'
 * Prints "PASSED" when the request was let through; a blocked one prints what the guard answered.
 */

define('COLORPACK_SHIELD_WP_TEST', 1);
define('ABSPATH', '/nonexistent-abspath/');

if (isset(json_decode((string) ($argv[1] ?? '{}'), true)['content'])) {
    define('WP_CONTENT_DIR', json_decode((string) $argv[1], true)['content']);
}

$in = json_decode((string) ($argv[1] ?? '{}'), true) ?: [];

spl_autoload_register(static function (string $class): void {
    $prefix = 'Colorpack\\WP\\ColorpackShield\\';

    if (str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/../colorpack-shield/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

        if (is_file($file)) {
            require_once $file;
        }
    }
});

// Test seams for the rule pack: a key the plugin should trust, and a signed-in user.
if (!empty($in['pack_keys'])) {
    define('COLORPACK_SHIELD_WP_TEST_PACK_KEYS', $in['pack_keys']);
}

// A signed-in back-end user: 'admin' or 'editor'.
if (!empty($in['signed_in'])) {
    function wp_validate_auth_cookie(...$a): int { return 9; }
    function user_can($user, string $cap): bool { global $in; return $cap === 'edit_others_posts' || $in['signed_in'] === 'admin'; }
}

if (!empty($in['user'])) {
    function wp_get_current_user(): object { return (object) ['ID' => 7]; }
    function user_can($user, string $cap): bool { return $cap === 'edit_others_posts'; }
}

$GLOBALS['cps_options'] = ['colorpack_shield_settings' => $in['settings'] ?? []];
$GLOBALS['cps_dir']     = $in['dir'] ?? sys_get_temp_dir();
$GLOBALS['cps_filters'] = $in['filters'] ?? [];
$GLOBALS['cps_actions'] = [];

// With "dump_actions" the public WordPress actions the guard fired are printed after its answer (also when it ended with exit).
if (!empty($in['dump_actions'])) {
    register_shutdown_function(static function (): void {
        echo "\nACTIONS:" . json_encode($GLOBALS['cps_actions']);
    });
}

function add_action(...$a): void {}
function do_action(string $tag, ...$a): void { $GLOBALS['cps_actions'][] = [$tag, $a]; }
function apply_filters(string $tag, $value) { return $GLOBALS['cps_filters'][$tag] ?? $value; }
function get_option(string $k, $d = false) { return $GLOBALS['cps_options'][$k] ?? $d; }
function update_option(string $k, $v): bool { $GLOBALS['cps_options'][$k] = $v; return true; }
function delete_option(string $k): bool { return true; }
function wp_unslash($v) { return $v; }
function is_admin(): bool { return !empty($GLOBALS['cps_is_admin']); }
function trailingslashit(string $s): string { return rtrim($s, '/') . '/'; }
function wp_upload_dir(): array { return ['basedir' => $GLOBALS['cps_dir']]; }
function get_user_locale(): string { return 'en_US'; }
function wp_salt(string $scheme = 'auth'): string { return 'test-salt-' . $scheme; }
function wp_mail(...$a): bool { return true; }

$_SERVER = array_merge(['REMOTE_ADDR' => '198.51.100.20', 'REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET'], $in['server'] ?? []);
$_GET    = $in['get'] ?? [];
$_POST   = $in['post'] ?? [];
$_FILES  = $in['files'] ?? [];
$GLOBALS['cps_is_admin'] = !empty($in['admin']);

register_shutdown_function(static function (): void {
    // A guard that blocks calls exit; anything printed before then is its answer.
});

\Colorpack\WP\ColorpackShield\Waf\Bootstrap::maybeInspect();

echo 'PASSED';
