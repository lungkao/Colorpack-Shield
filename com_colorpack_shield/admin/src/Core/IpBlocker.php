<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\Component\ColorpackShield\Administrator\Core;

use Colorpack\Plugin\System\ColorpackShield\AdminProtect\LockoutPolicy;
use Colorpack\Plugin\System\ColorpackShield\AdminProtect\StateStore;
use Colorpack\Plugin\System\ColorpackShield\Net\IpAllowList;
use Colorpack\Plugin\System\ColorpackShield\Waf\TargetedBanPolicy;

\defined('_JEXEC') || \defined('COLORPACK_SHIELD_TEST') || die;

/**
 * The owner's own "block this address" button on the Activity screen, on the same ban store the automatic attacker bans
 * use (so it is rejected before any other work, on every part of the site). A manual ban lasts a week and is marked
 * `manual`, which the request path honours whatever the other settings are - it is the owner's explicit decision.
 *
 * Refuses what would hurt the owner: an address that is not public, the visitor's own address, and any trusted address.
 */
final class IpBlocker
{
    public const HOURS  = 168;
    public const REASON = 'manual';

    public function __construct(private readonly StateStore $store)
    {
    }

    /**
     * @param  string  $ownIp     the address of the person pressing the button
     * @param  string  $allowText the "never block" list from the settings (one address or range per line)
     *
     * @return string  '' when blocked, else why not: invalid | not_public | self | trusted | failed
     */
    public function block(string $ip, int $now, string $ownIp, string $allowText): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false || LockoutPolicy::bucket($ip) === null) {
            return 'invalid';
        }

        if (!self::isPublic($ip)) {
            return 'not_public';
        }

        if ($ownIp !== '' && LockoutPolicy::bucket($ownIp) === LockoutPolicy::bucket($ip)) {
            return 'self';
        }

        if (trim($allowText) !== '' && IpAllowList::fromText($allowText)->matches($ip)) {
            return 'trusted';
        }

        return (new TargetedBanPolicy($this->store))->ban($ip, $now, self::HOURS * 3600, self::REASON) > 0 ? '' : 'failed';
    }

    /**
     * Whether an address could belong to a real visitor: not private/link-local, and not one of IANA's
     * documentation-only ranges (RFC 5737 TEST-NET-1/2/3, RFC 3849 IPv6 documentation prefix). PHP's own
     * FILTER_FLAG_NO_RES_RANGE flags those documentation ranges on some PHP builds but not others, which made
     * this check depend on the PHP version rather than the address. Deciding them here, the same way on every
     * version, keeps the owner's "block this address" button behaving the same regardless of PHP build.
     */
    private static function isPublic(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {
            return false;
        }

        if (preg_match('/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/', $ip) === 1 || stripos($ip, '2001:db8:') === 0) {
            return true;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /** Lifts any ban on the address (manual or automatic). True when there was one to lift. */
    public function unblock(string $ip, int $now): bool
    {
        $b = LockoutPolicy::bucket($ip);

        if ($b === null || !$this->isBlocked($ip, $now)) {
            return false;
        }

        $this->store->mutate('ban:' . $b, $now, static fn (?array $e): ?array => null);

        return true;
    }

    public function isBlocked(string $ip, int $now): bool
    {
        return (new TargetedBanPolicy($this->store))->check($ip, $now)['banned'];
    }
}
