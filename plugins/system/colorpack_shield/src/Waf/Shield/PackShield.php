<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\Plugin\System\ColorpackShield\Waf\Shield;

use Colorpack\Plugin\System\ColorpackShield\Pack\PackStore;
use Colorpack\Plugin\System\ColorpackShield\Waf\Normalizer;
use Colorpack\Plugin\System\ColorpackShield\Waf\RequestData;
use Colorpack\Plugin\System\ColorpackShield\Waf\WafResult;

\defined('_JEXEC') || \defined('COLORPACK_SHIELD_TEST') || die;

/**
 * Runs the rules of the signed rule pack (see PackStore) over the request.
 *
 * A "log" rule only records; an "enforce" rule blocks. A hit on a signed-in editor never blocks: it is recorded as a
 * would-have-blocked-an-editor mistake, which the manager uses to withdraw the rule from every site at once. All hits are
 * counted through $onHit so the manager sees how each rule performs.
 */
final class PackShield implements MultiResultShield
{
    private const MAX_FINDINGS = 8;

    /**
     * @param array<int,array<string,mixed>>  $rules    cleaned rules from PackStore
     * @param callable(string,bool):void|null $onHit    (ruleId, hitASignedInEditor)
     */
    public function __construct(
        private readonly array $rules,
        private readonly string $client,
        private readonly string $path,
        private readonly bool $trustedVisitor,
        private readonly mixed $onHit = null
    ) {
    }

    public function id(): string
    {
        return 'pack';
    }

    public function inspect(RequestData $data): WafResult
    {
        foreach ($this->inspectAll($data) as $r) {
            if ($r->mode === WafResult::MODE_BLOCK) {
                return $r;
            }
        }

        return WafResult::clean();
    }

    public function inspectAll(RequestData $data): array
    {
        $out   = [];
        $limit = (string) @ini_get('pcre.backtrack_limit');
        @ini_set('pcre.backtrack_limit', '200000');

        try {
            foreach ($this->rules as $rule) {
                if (!\in_array($this->client, $rule['scope'] ?? ['site', 'api'], true) || !$this->pathApplies($rule)) {
                    continue;
                }

                $hit = $this->firstHit($rule, $data);

                if ($hit === null) {
                    continue;
                }

                if ($this->onHit !== null) {
                    try {
                        ($this->onHit)($rule['id'], $this->trustedVisitor);
                    } catch (\Throwable) {
                    }
                }

                $block = $rule['mode'] === 'enforce' && !$this->trustedVisitor;
                $out[] = WafResult::hit('pack', $rule['id'], $hit['source'], $hit['key'], $hit['value'], $block ? WafResult::MODE_BLOCK : WafResult::MODE_LOG, $this->trustedVisitor ? 'tolerated' : '');

                if (\count($out) >= self::MAX_FINDINGS || $block) {
                    break;
                }
            }
        } finally {
            if ($limit !== '') {
                @ini_set('pcre.backtrack_limit', $limit);
            }
        }

        return $out;
    }

    /** @param array<string,mixed> $rule */
    private function pathApplies(array $rule): bool
    {
        return !isset($rule['path']) || @preg_match(PackStore::compile($rule['path']), $this->path) === 1;
    }

    /**
     * @param  array<string,mixed> $rule
     * @return array{source:string,key:string,value:string}|null
     */
    private function firstHit(array $rule, RequestData $data): ?array
    {
        $pattern = PackStore::compile($rule['match']);
        $names   = isset($rule['param']) ? array_map('strtolower', $rule['param']) : null;

        foreach ($data->items() as $item) {
            if ($item['source'] === 'HEADER' || $item['source'] === 'PATH') {
                continue;
            }

            if ($names !== null && !$this->nameApplies($item['key'], $names)) {
                continue;
            }

            foreach ([$item['value'], Normalizer::normalize($item['value'])] as $subject) {
                if ($subject !== '' && @preg_match($pattern, $subject) === 1) {
                    return ['source' => $item['source'], 'key' => $item['key'], 'value' => $item['value']];
                }
            }
        }

        return null;
    }

    /** @param array<int,string> $names lowercase */
    private function nameApplies(string $key, array $names): bool
    {
        $key  = strtolower($key);
        $last = strrchr($key, '.');

        return \in_array($key, $names, true) || ($last !== false && \in_array(substr($last, 1), $names, true));
    }
}
