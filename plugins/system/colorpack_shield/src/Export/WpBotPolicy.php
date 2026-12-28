<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\Plugin\System\ColorpackShield\Export;

\defined('_JEXEC') || \defined('COLORPACK_SHIELD_TEST') || die;

/**
 * Refuses the requests WordPress bots send to a Joomla site, in the web server, so that PHP never starts.
 * Only WordPress's own names, as whole path segments; the wider scanner rules stay in the WAF. A Joomla
 * site has no WordPress inside it, so there are no exceptions.
 */
final class WpBotPolicy
{
    private const PATTERN = '(?:^|/)(?:wp-login\.php|wp-config\.php|xmlrpc\.php|wlwmanifest\.xml|wp-admin|wp-content|wp-includes|wp-json)(?:/|$)';

    public static function apache(): string
    {
        return '# WordPress bots: there is no WordPress here, so refuse before PHP starts' . "\n"
            . 'RewriteRule ' . self::PATTERN . ' - [F,L,NC]' . "\n";
    }

    public static function nginx(): string
    {
        return '# Colorpack Shield — WordPress bot block for nginx (generated; review before use)' . "\n"
            . '# Put it inside the domain\'s server { } block, run "nginx -t", then reload.' . "\n"
            . 'if ($uri ~* "' . self::PATTERN . '") { return 403; }' . "\n";
    }
}
