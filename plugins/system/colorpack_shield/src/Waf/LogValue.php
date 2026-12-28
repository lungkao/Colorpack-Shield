<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\Plugin\System\ColorpackShield\Waf;

\defined('_JEXEC') || die;

/**
 * Makes a value the visitor controls safe to put in a "name=value name=value" log line: whatever
 * it says, it cannot read back as another field (which would let a request dictate what the
 * Activity screen shows and what its "Allow" button saves).
 */
final class LogValue
{
    /** A short value such as a field name: no space, no "=". */
    public static function field(string $value): string
    {
        return self::uri(self::text($value));
    }

    /** An address: "=" belongs in a query string, so only the spaces go. */
    public static function uri(string $value): string
    {
        return preg_replace('/\s/', '%20', $value) ?? '';
    }

    /** Free text read up to the next field (a file name): spaces stay, "=" goes. */
    public static function text(string $value): string
    {
        return str_replace('=', '%3D', $value);
    }
}
