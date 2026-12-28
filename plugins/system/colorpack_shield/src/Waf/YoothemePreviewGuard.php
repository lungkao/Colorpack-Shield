<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\Plugin\System\ColorpackShield\Waf;

\defined('_JEXEC') || \defined('COLORPACK_SHIELD_TEST') || die;

/**
 * Virtual patch for CVE-2026-154967 (YOOtheme Pro 4.5.0-4.5.37 and 5.0.0-5.0.59, unauthenticated code execution).
 *
 * The site builder's live preview posts `customizer_session` + `customizer` (base64 JSON with page layouts) to the
 * front end. Only a person editing the site has a reason to send it, and no saved layout ever asks GraphQL to call a
 * PHP function. This does not replace updating YOOtheme Pro, and it does nothing for a site already broken into.
 */
final class YoothemePreviewGuard
{
    /** Directives the schema uses internally; a layout sent by a browser has no business naming them. */
    private const SERVER_DIRECTIVES = ['call', 'bind'];

    private const MAX_BYTES = 4194304;

    private const MAX_DEPTH = 64;

    /**
     * @param  array<mixed>    $post          $_POST as received
     * @param  callable():bool $knownVisitor  is this an editor or administrator? Asked only for preview requests.
     *
     * @return string '' to let the request through, otherwise why it is refused
     */
    public static function check(array $post, callable $knownVisitor): string
    {
        if (!isset($post['customizer_session'], $post['customizer']) || !\is_string($post['customizer'])) {
            return '';
        }

        $raw = $post['customizer'];

        // YOOtheme drops every character outside the base64 alphabet before decoding, so do the same.
        if (\strlen($raw) <= self::MAX_BYTES) {
            $json = base64_decode((string) preg_replace('#[^A-Z0-9/+=]#i', '', $raw));

            if (self::namesServerDirective(json_decode((string) $json, true), 0)) {
                return 'server_directive';
            }
        }

        return $knownVisitor() ? '' : 'unknown_visitor';
    }

    private static function namesServerDirective(mixed $node, int $depth): bool
    {
        if ($depth > self::MAX_DEPTH) {
            return false;
        }

        // A layout may travel as a string of JSON, plain or inside the builder's HTML comment.
        if (\is_string($node)) {
            $text = trim($node);

            if (str_starts_with($text, '<!--')) {
                $text = trim(substr($text, 4, str_ends_with($text, '-->') ? -3 : null));
            }

            return $text !== '' && ($text[0] === '{' || $text[0] === '[') && self::namesServerDirective(json_decode($text, true), $depth + 1);
        }

        if (!\is_array($node)) {
            return false;
        }

        foreach ($node as $key => $value) {
            if ($key === 'directives' && \is_array($value)) {
                foreach ($value as $directive) {
                    if (\is_array($directive) && \in_array($directive['name'] ?? null, self::SERVER_DIRECTIVES, true)) {
                        return true;
                    }
                }
            }

            if (self::namesServerDirective($value, $depth + 1)) {
                return true;
            }
        }

        return false;
    }
}
