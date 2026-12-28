<?php
/**
 * @package     Colorpack Shield (WordPress)
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\WP\ColorpackShield\Pack;

\defined('ABSPATH') || \defined('COLORPACK_SHIELD_WP_TEST') || die;

/**
 * The signed rule pack on this site: a list of extra detection rules (data, not code) that arrives between releases.
 *
 * Nothing is trusted unless it carries a valid Ed25519 signature from one of the public keys built into this file, and the
 * file is checked again every time it is read, so editing it on disk achieves nothing. A pack is only accepted when its
 * revision is newer than the one in use. Every rule is re-validated here as well: whatever the signer sends, a malformed
 * or oversized rule is dropped rather than run.
 *
 * The pack file and the hit counters sit under the web root, so they start with the same "answer 404" line as the other
 * state files.
 */
final class PackStore
{
    /** Public keys of the signer, by key id. */
    public const KEYS = ['cp1' => '2MHS3rQOwn6x2uWj544TgLRcNmIeA8VLdxBENJ1i/8k='];

    private const HEADER    = "<?php http_response_code(404); exit; ?>\n";
    private const MAX_BYTES = 262144;
    private const MAX_RULES = 200;

    private ?array $memo = null;

    /** @param array<string,string> $keys */
    public function __construct(private readonly string $dir, private readonly array $keys = self::KEYS)
    {
    }

    /**
     * Verify an envelope {payload, sig, key}; returns the cleaned pack {v, rules} or null.
     *
     * @return array{v:int,rules:array<int,array<string,mixed>>}|null
     */
    public function verify(array $envelope): ?array
    {
        $key     = $envelope['key'] ?? null;
        $payload = $envelope['payload'] ?? null;
        $sig     = $envelope['sig'] ?? null;

        if (!\is_string($key) || !isset($this->keys[$key]) || !\is_string($payload) || !\is_string($sig)
            || $payload === '' || \strlen($payload) > self::MAX_BYTES || !\function_exists('sodium_crypto_sign_verify_detached')) {
            return null;
        }

        $pub = base64_decode($this->keys[$key], true);
        $raw = base64_decode($sig, true);

        if ($pub === false || $raw === false || \strlen($pub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || \strlen($raw) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }

        try {
            if (!sodium_crypto_sign_verify_detached($raw, $payload, $pub)) {
                return null;
            }
        } catch (\Throwable) {
            return null;
        }

        $data = json_decode($payload, true, 8);

        if (!\is_array($data) || !isset($data['v']) || !\is_int($data['v']) || $data['v'] < 0 || !isset($data['rules']) || !\is_array($data['rules'])) {
            return null;
        }

        $rules = [];

        foreach (\array_slice($data['rules'], 0, self::MAX_RULES) as $rule) {
            $clean = \is_array($rule) ? self::cleanRule($rule) : null;

            if ($clean !== null) {
                $rules[] = $clean;
            }
        }

        return ['v' => $data['v'], 'rules' => $rules];
    }

    /** @return array<string,mixed>|null */
    private static function cleanRule(array $r): ?array
    {
        $id    = $r['id'] ?? null;
        $mode  = $r['mode'] ?? null;
        $match = $r['match'] ?? null;

        if (!\is_string($id) || preg_match('/^R-\d{1,6}$/', $id) !== 1 || !\in_array($mode, ['log', 'enforce'], true)
            || !\is_string($match) || \strlen($match) < 3 || \strlen($match) > 300 || @preg_match(self::compile($match), '') === false) {
            return null;
        }

        $out = ['id' => $id, 'mode' => $mode, 'match' => $match, 'scope' => ['site', 'api']];

        if (isset($r['scope'])) {
            if (!\is_array($r['scope']) || $r['scope'] === [] || array_diff($r['scope'], ['site', 'administrator', 'api']) !== []) {
                return null;
            }

            $out['scope'] = array_values($r['scope']);
        }

        if (isset($r['path'])) {
            if (!\is_string($r['path']) || \strlen($r['path']) > 200 || @preg_match(self::compile($r['path']), '') === false) {
                return null;
            }

            $out['path'] = $r['path'];
        }

        if (isset($r['param'])) {
            if (!\is_array($r['param']) || \count($r['param']) > 10) {
                return null;
            }

            foreach ($r['param'] as $name) {
                if (!\is_string($name) || preg_match('/^[A-Za-z0-9_.\-\[\]]{1,64}$/', $name) !== 1) {
                    return null;
                }
            }

            $out['param'] = array_values($r['param']);
        }

        return $out;
    }

    /** The pattern as the signer's tooling tests it: ~ delimiter, any case, dot matches a newline. */
    public static function compile(string $body): string
    {
        return '~' . str_replace('~', '\~', $body) . '~si';
    }

    /** The verified pack in use, or null (no pack, or the file does not verify). */
    public function payload(): ?array
    {
        if ($this->memo !== null) {
            return $this->memo ?: null;
        }

        $envelope   = $this->read('rulepack.php');
        $this->memo = $envelope === null ? [] : ($this->verify($envelope) ?? []);

        return $this->memo ?: null;
    }

    public function revision(): int
    {
        return $this->payload()['v'] ?? 0;
    }

    /** Store a pack if it verifies and is newer than the one in use. */
    public function install(array $envelope): bool
    {
        $pack = $this->verify($envelope);

        if ($pack === null || $pack['v'] <= $this->revision()) {
            return false;
        }

        $this->memo = null;

        return $this->write('rulepack.php', ['payload' => $envelope['payload'], 'sig' => $envelope['sig'], 'key' => $envelope['key']]);
    }

    /** Count a rule hit; $falsePositive is a hit on a signed-in editor. Never throws. */
    public function bump(string $ruleId, bool $falsePositive): void
    {
        try {
            $this->update(static function (array $c) use ($ruleId, $falsePositive): array {
                $c[$ruleId]['hits'] = (int) ($c[$ruleId]['hits'] ?? 0) + 1;
                $c[$ruleId]['fp']   = (int) ($c[$ruleId]['fp'] ?? 0) + ($falsePositive ? 1 : 0);

                return \count($c) > 400 ? \array_slice($c, -400, null, true) : $c;
            });
        } catch (\Throwable) {
        }
    }

    /**
     * Take the counters for sending to the manager (and clear them). Give them back with putBack() if the send fails.
     *
     * @return array<int,array{id:string,hits:int,fp:int}>
     */
    public function takeCounts(): array
    {
        $taken = [];

        try {
            $this->update(static function (array $c) use (&$taken): array {
                foreach ($c as $id => $v) {
                    if (((int) ($v['hits'] ?? 0)) > 0) {
                        $taken[] = ['id' => (string) $id, 'hits' => (int) $v['hits'], 'fp' => (int) ($v['fp'] ?? 0)];
                    }
                }

                return [];
            });
        } catch (\Throwable) {
        }

        return $taken;
    }

    /** @param array<int,array{id:string,hits:int,fp:int}> $rows */
    public function putBack(array $rows): void
    {
        try {
            $this->update(static function (array $c) use ($rows): array {
                foreach ($rows as $r) {
                    $c[$r['id']]['hits'] = (int) ($c[$r['id']]['hits'] ?? 0) + $r['hits'];
                    $c[$r['id']]['fp']   = (int) ($c[$r['id']]['fp'] ?? 0) + $r['fp'];
                }

                return $c;
            });
        } catch (\Throwable) {
        }
    }

    private function update(callable $change): void
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0755, true) && !is_dir($this->dir)) {
            return;
        }

        $fh = @fopen($this->dir . '/counts.php', 'c+b');

        if ($fh === false) {
            return;
        }

        try {
            if (!flock($fh, LOCK_EX)) {
                return;
            }

            $raw = stream_get_contents($fh);
            $cur = [];

            if (\is_string($raw) && str_starts_with($raw, self::HEADER)) {
                $decoded = json_decode(substr($raw, \strlen(self::HEADER)), true);
                $cur     = \is_array($decoded) ? $decoded : [];
            }

            $next = $change($cur);
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, self::HEADER . json_encode($next));
            fflush($fh);
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
    }

    private function read(string $name): ?array
    {
        $raw = @file_get_contents($this->dir . '/' . $name);

        if (!\is_string($raw) || !str_starts_with($raw, self::HEADER)) {
            return null;
        }

        $data = json_decode(substr($raw, \strlen(self::HEADER)), true, 8);

        return \is_array($data) ? $data : null;
    }

    private function write(string $name, array $data): bool
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0755, true) && !is_dir($this->dir)) {
            return false;
        }

        $tmp = $this->dir . '/' . $name . '.' . bin2hex(random_bytes(4)) . '.tmp';

        if (@file_put_contents($tmp, self::HEADER . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)) === false) {
            return false;
        }

        if (!@rename($tmp, $this->dir . '/' . $name)) {
            @unlink($tmp);

            return false;
        }

        return true;
    }
}
