<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\WP\ColorpackShield\Waf;

\defined('ABSPATH') || \defined('COLORPACK_SHIELD_WP_TEST') || die;

/**
 * How far the firewall steps back for someone who is signed in to the back end. The door (access key,
 * lock-out, two-step sign-in) keeps strangers out; whoever is inside writes articles, code and uploads
 * documents all day and must not be stopped for it. Only what that person sends from this site's own
 * pages is relaxed: the address itself is always checked, so a crafted link gains nothing.
 */
final class AdminRelax
{
    public const NONE = 'none';

    /** A back-end user: ordinary writing is tolerated, attacks are still refused. */
    public const EDITOR = 'editor';

    /** A Super User: what is sent in a form is not inspected. */
    public const SUPER = 'super';

    /**
     * @param  array<string,mixed>  $server
     */
    public static function level(bool $enabled, bool $signedIn, bool $superUser, array $server): string
    {
        if (!$enabled || !$signedIn || !self::fromOwnPage($server)) {
            return self::NONE;
        }

        return $superUser ? self::SUPER : self::EDITOR;
    }

    /**
     * @param  array<string,mixed>  $server
     */
    private static function fromOwnPage(array $server): bool
    {
        $site = strtolower((string) ($server['HTTP_SEC_FETCH_SITE'] ?? ''));

        if ($site !== '') {
            return $site === 'same-origin' || $site === 'none';
        }

        // Older browsers and plain HTTP send no Sec-Fetch-Site; a form from elsewhere still names its Origin.
        $origin = (string) ($server['HTTP_ORIGIN'] ?? '');

        if ($origin === '') {
            return true;
        }

        $port = parse_url($origin, PHP_URL_PORT);

        return strcasecmp(parse_url($origin, PHP_URL_HOST) . ($port ? ':' . $port : ''), (string) ($server['HTTP_HOST'] ?? '')) === 0;
    }
}
