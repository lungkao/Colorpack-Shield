<?php
/**
 * @package     Colorpack Shield (WordPress)
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

namespace Colorpack\WP\ColorpackShield\Scanner;

\defined('ABSPATH') || \defined('COLORPACK_SHIELD_WP_TEST') || die;

/**
 * What the screen shows while a scan runs, worked out from the scan state: counts, the top folders
 * and how far they are, the file looked at last and the newest findings. Pure; changes nothing.
 */
final class ScanProgress
{
    private const LATEST   = 5;
    private const MAX_TOPS = 30;

    /**
     * @param  array<string,mixed>  $state     FileScanner state, running or finished
     * @param  int                  $expected  files seen by the last finished scan (0 when there is none)
     *
     * @return array{done:bool,seen:int,php:int,findings:int,high:int,expected:int,current:string,tops:array<int,array{name:string,state:string}>,latest:array<int,array{path:string,sev:string,rules:array<int,string>}>}
     */
    public static function of(array $state, int $expected): array
    {
        $findings = (array) ($state['findings'] ?? []);
        $latest   = [];

        foreach (array_reverse(\array_slice($findings, -self::LATEST)) as $f) {
            $latest[] = ['path' => (string) $f['path'], 'sev' => (string) $f['sev'], 'rules' => array_values((array) $f['rules'])];
        }

        return [
            'done'     => (bool) ($state['done'] ?? false),
            'seen'     => (int) ($state['seen'] ?? 0),
            'php'      => (int) ($state['php'] ?? 0),
            'findings' => \count($findings),
            'high'     => \count(array_filter($findings, static fn (array $f): bool => $f['sev'] === 'high')),
            'expected' => max(0, $expected),
            'current'  => (string) ($state['current'] ?? ''),
            'tops'     => self::tops($state),
            'latest'   => $latest,
        ];
    }

    /**
     * The queue is a stack: the folder found last is walked first, so the list is reversed.
     *
     * @param  array<string,mixed>  $state
     *
     * @return array<int,array{name:string,state:string}>
     */
    private static function tops(array $state): array
    {
        $queue   = (array) ($state['queue'] ?? []);
        $first   = static fn (string $path): string => explode('/', $path, 2)[0];
        $pending = [];

        foreach ($queue as [$dir]) {
            if ($dir !== '') {
                $pending[$first((string) $dir)] = true;
            }
        }

        $next = $queue === [] ? '' : $first((string) $queue[array_key_last($queue)][0]);
        $out  = [];

        foreach (\array_slice(array_reverse((array) ($state['tops'] ?? [])), 0, self::MAX_TOPS) as $name) {
            $name  = (string) $name;
            $out[] = ['name' => FileScanner::clean($name), 'state' => !isset($pending[$name]) ? 'ok' : ($name === $next ? 'now' : 'wait')];
        }

        return $out;
    }
}
