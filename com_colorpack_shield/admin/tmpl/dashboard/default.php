<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

\defined('_JEXEC') || die;

use Colorpack\Component\ColorpackShield\Administrator\Core\LogStats;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Router\Route;

/** @var \Colorpack\Component\ColorpackShield\Administrator\View\Dashboard\HtmlView $this */
$s      = $this->summary;
$go     = static fn (string $screen, ?string $f = null): string => Route::_('index.php?option=com_colorpack_shield&view=' . $screen . ($f !== null ? '&field=' . $f : ''));
$number = static fn (int $n): string => number_format($n);
$t      = static fn (string $key): string => Text::_('COM_COLORPACK_SHIELD_' . $key);

$score   = $s['score'];
$counts  = $s['plan']['counts'] ?? ['ok' => 0, 'warn' => 0, 'bad' => 0, 'unknown' => 0];
$todo    = $s['plan']['todo'] ?? [];
$passed  = array_filter($score['items'] ?? [], static fn (array $i): bool => $i['status'] === 'ok');
$hasLog  = $s['day'] !== null;
$scan    = $s['scan'];
$vel     = $s['vulnerable'];
$adm     = $s['admin'];
$attacks = $s['attacks'];
$weekly  = array_sum(array_column($attacks, 'total'));
$byType  = [];

foreach (LogStats::ATTACK_TYPES as $type) {
    $byType[$type] = array_sum(array_map(static fn (array $d): int => $d['types'][$type], $attacks));
}

$kpis = [
    ['blue', 'KPI_SCORE', $score === null ? null : (int) ($score['score'] ?? 0), '#cps-checks-h', 'ink'],
    ['red', 'KPI_BAD', $score === null ? null : $counts['bad'], '#cps-todo', 'red'],
    ['orange', 'KPI_WARN', $score === null ? null : $counts['warn'], '#cps-todo', 'orange'],
    ['blue', 'KPI_ATTACKS', $hasLog ? $weekly : null, $go('activity'), 'ink'],
    ['red', 'REPORT_BLOCKED_ADMIN', $adm['blockedAdmin'] ?? null, $go('login'), 'red'],
    ['orange', 'LOCKOUTS', $adm['locks'] ?? null, $go('login'), 'orange'],
    ['red', 'KPI_SERIOUS', $scan['high'] ?? null, $go('scan'), 'red'],
];
?>
<div id="cps-app" class="j-main-container">
    <?php require __DIR__ . '/../nav.php'; ?>

    <div class="cps-dash">
        <?php if (!$s['installed']) : ?>
            <div class="alert alert-danger" role="alert"><?php echo $t('PLUGIN_MISSING'); ?></div>
        <?php else : ?>
            <?php if (!$s['enabled']) : ?>
                <div class="alert alert-danger" role="alert"><?php echo $t('PLUGIN_DISABLED'); ?></div>
            <?php endif; ?>
            <?php if (!$s['php_ok']) : ?>
                <div class="alert alert-danger" role="alert"><?php echo Text::sprintf('COM_COLORPACK_SHIELD_PHP_OLD', $this->escape(PHP_VERSION)); ?></div>
            <?php endif; ?>
            <?php if (!$s['log']['readable']) : ?>
                <div class="alert alert-info"><?php echo $t('LOG_NONE'); ?></div>
            <?php elseif ($s['log']['truncated']) : ?>
                <div class="alert alert-info"><?php echo $t('LOG_TRUNCATED'); ?></div>
            <?php endif; ?>

            <div class="cps-kpis">
                <?php foreach ($kpis as $i => [$dot, $label, $value, $href, $ink]) :
                    $ring = $label === 'KPI_SCORE';
                    $tone = $ring ? 'score' : ($value === null ? 'none' : ($value === 0 && $ink !== 'ink' ? 'calm' : ($ink === 'ink' ? 'blue' : $ink)));
                    ?>
                    <a class="cps-kpi cps-tone-<?php echo $tone; ?>" href="<?php echo $href; ?>">
                        <small><?php echo $t($label); ?></small>
                        <?php if ($ring) : ?>
                            <span class="cps-d-ring" style="--p:<?php echo (int) $value; ?>"><strong><?php echo $value === null ? '–' : $number($value); ?></strong></span>
                        <?php else : ?>
                            <strong><?php echo $value === null ? '–' : $number($value); ?></strong>
                        <?php endif; ?>
                        <em><?php echo $t('KPI_VIEW'); ?> ›</em>
                    </a>
                <?php endforeach; ?>
            </div>

            <div class="cps-two">
                <div class="cps-col">
                    <?php if ($hasLog) :
                        $peak = max(1, ...array_column($attacks, 'total'));
                        ?>
                        <section class="cps-glass cps-panel-d cps-d-chart" aria-labelledby="cps-chart-h">
                            <div class="cps-panel-h">
                                <h3 id="cps-chart-h"><?php echo $t('CHART_TITLE'); ?></h3>
                                <span><b class="cps-total"><?php echo $number($weekly); ?></b> <?php echo $t('TIMES'); ?></span>
                            </div>
                            <div class="cps-panel-b">
                                <?php
                                // Positions on a 700 x 200 drawing: one column per day, the tallest day near the top.
                                $totals = array_column($attacks, 'total');
                                $points = [];

                                foreach ($totals as $i => $n) {
                                    $points[] = [$i * 100 + 50, round(180 - $n / $peak * 140, 1)];
                                }

                                $line = 'M' . $points[0][0] . ',' . $points[0][1];

                                for ($i = 1; $i < \count($points); $i++) {
                                    $mid   = ($points[$i - 1][0] + $points[$i][0]) / 2;
                                    $line .= ' C' . $mid . ',' . $points[$i - 1][1] . ' ' . $mid . ',' . $points[$i][1] . ' ' . $points[$i][0] . ',' . $points[$i][1];
                                }

                                $busiest = (int) array_search(max($totals), $totals, true);
                                $ranked  = $byType;
                                arsort($ranked);
                                $most = max(1, ...array_values($ranked));
                                ?>
                                <div class="cps-line" aria-hidden="true">
                                    <svg viewBox="0 0 700 200" preserveAspectRatio="none" focusable="false">
                                        <defs><linearGradient id="cps-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3b8fe0" stop-opacity=".4"/><stop offset="1" stop-color="#3b8fe0" stop-opacity="0"/></linearGradient></defs>
                                        <path d="<?php echo $line; ?> L<?php echo $points[\count($points) - 1][0]; ?>,200 L<?php echo $points[0][0]; ?>,200 Z" fill="url(#cps-fill)"/>
                                        <path class="cps-line-stroke" d="<?php echo $line; ?>" fill="none" vector-effect="non-scaling-stroke"/>
                                    </svg>
                                    <div class="cps-days">
                                        <?php foreach ($attacks as $i => $d) :
                                            $tip = $d['date'];

                                            foreach ($d['types'] as $type => $n) {
                                                $tip .= "\n" . $t('ATTACK_' . strtoupper($type)) . ': ' . $n;
                                            }
                                            ?>
                                            <div title="<?php echo $this->escape($tip); ?>">
                                                <span<?php echo $weekly > 0 && $i === $busiest ? ' class="cps-peak"' : ''; ?> style="top:<?php echo round($points[$i][1] / 2, 2); ?>%"><b><?php echo $number($d['total']); ?></b></span>
                                                <small><?php echo $t('DOW_' . gmdate('w', (int) strtotime($d['date'] . ' UTC'))) . ' ' . (int) substr($d['date'], 8, 2); ?></small>
                                            </div>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                                <ul class="cps-rank">
                                    <?php foreach ($ranked as $type => $n) : ?>
                                        <li class="cps-a-<?php echo $type; ?>"><span><?php echo $t('ATTACK_' . strtoupper($type)); ?></span><span class="cps-track" aria-hidden="true"><i style="width:<?php echo round($n / $most * 100, 1); ?>%"></i></span><b><?php echo $number($n); ?></b></li>
                                    <?php endforeach; ?>
                                </ul>
                                <details>
                                    <summary><?php echo $t('CHART_TABLE'); ?></summary>
                                    <div class="table-responsive">
                                        <table class="table table-sm">
                                            <thead><tr><th scope="col"></th><?php foreach ($attacks as $d) : ?><th scope="col" class="cps-num"><?php echo (int) substr($d['date'], 8, 2); ?></th><?php endforeach; ?></tr></thead>
                                            <tbody>
                                                <?php foreach (array_keys($byType) as $type) : ?>
                                                    <tr><th scope="row"><?php echo $t('ATTACK_' . strtoupper($type)); ?></th><?php foreach ($attacks as $d) : ?><td class="cps-num"><?php echo $number($d['types'][$type]); ?></td><?php endforeach; ?></tr>
                                                <?php endforeach; ?>
                                            </tbody>
                                        </table>
                                    </div>
                                </details>
                                <p class="cps-d-note"><?php echo $t('CHART_NOTE'); ?></p>
                            </div>
                        </section>
                    <?php endif; ?>

                    <?php if ($score !== null) : ?>
                        <section class="cps-d-todo" id="cps-todo" aria-labelledby="cps-todo-h">
                            <div class="cps-open-h"><h3 id="cps-todo-h"><?php echo $t('TODO_TITLE'); ?></h3></div>
                            <?php if ($todo === []) : ?>
                                <p class="cps-glass cps-panel-b"><?php echo $t('TODO_NONE'); ?></p>
                            <?php endif; ?>
                            <?php foreach ($todo as $item) : $tid = strtoupper($item['id']); ?>
                                <div class="cps-issue cps-task cps-task-<?php echo $this->escape($item['status']); ?>">
                                    <span class="cps-chip cps-chip-<?php echo $this->escape($item['status']); ?>"><?php echo $t('STATUS_' . strtoupper($item['status'])); ?></span>
                                    <div><b><?php echo $t('ITEM_' . $tid); ?></b><span><?php echo $t('ITEM_' . $tid . '_' . strtoupper($item['status'])); ?></span></div>
                                    <?php if ($item['screen'] !== null) : ?>
                                        <a class="cps-b" href="<?php echo $go($item['screen'], $item['field']); ?>"><?php echo $t('GO_FIX'); ?><span class="visually-hidden">: <?php echo $t('ITEM_' . $tid); ?></span></a>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </section>
                    <?php endif; ?>

                    <section class="cps-glass cps-panel-d cps-vel" aria-labelledby="cps-vel-h">
                        <div class="cps-panel-h"><h3 id="cps-vel-h"><?php echo $t('VEL_EYEBROW'); ?></h3></div>
                        <div class="cps-panel-b">
                            <p><?php echo $vel === null ? $t('VEL_NEVER') : ($vel['count'] === 0 ? $t('VEL_NONE') : Text::sprintf('COM_COLORPACK_SHIELD_VEL_SOME', $vel['count'])); ?></p>
                        </div>
                        <?php foreach ($vel['found'] ?? [] as $f) : ?>
                            <div class="cps-issue">
                                <span class="cps-chip cps-chip-<?php echo $f['sev'] === 'medium' ? 'warn' : 'bad'; ?>"><?php echo $t('VEL_SEV_' . strtoupper($f['sev'])); ?></span>
                                <div><b><?php echo $this->escape($f['name']); ?></b><span><?php echo Text::sprintf('COM_COLORPACK_SHIELD_VEL_INSTALLED', $this->escape($f['installed'])); ?> · <?php echo $f['fixed'] !== null ? Text::sprintf('COM_COLORPACK_SHIELD_VEL_FIXED_IN', $this->escape($f['fixed'])) : $t('VEL_NOFIX'); ?></span></div>
                                <a class="cps-b" href="<?php echo $this->escape($f['url']); ?>" target="_blank" rel="noopener noreferrer"><?php echo $t('VEL_DETAILS'); ?></a>
                            </div>
                        <?php endforeach; ?>
                        <div class="cps-panel-b">
                            <form action="<?php echo Route::_('index.php?option=com_colorpack_shield&task=dashboard.checkVulnerable'); ?>" method="post">
                                <button type="submit" class="cps-b"><?php echo $t('VEL_CHECK_NOW'); ?></button>
                                <?php echo \Joomla\CMS\HTML\HTMLHelper::_('form.token'); ?>
                            </form>
                            <p class="cps-d-note"><?php echo $t('VEL_NOTE'); ?><?php echo $vel !== null ? ' ' . Text::sprintf('COM_COLORPACK_SHIELD_VEL_CHECKED', gmdate('Y-m-d H:i', $vel['at'])) : ''; ?></p>
                        </div>
                    </section>
                </div>

                <div class="cps-col">
                    <?php if ($hasLog) : ?>
                        <section class="cps-glass cps-panel-d cps-timeline" aria-labelledby="cps-recent-h">
                            <div class="cps-panel-h"><h3 id="cps-recent-h"><?php echo $t('RECENT_TITLE'); ?></h3></div>
                            <?php if ($s['recent'] === []) : ?><p class="cps-panel-b"><?php echo $t('NONE_YET'); ?></p><?php endif; ?>
                            <?php foreach ($s['recent'] as $r) : ?>
                                <div class="cps-li cps-a-<?php echo $r['type']; ?>">
                                    <b><i></i><?php echo $t('ATTACK_' . strtoupper($r['type'])); ?></b>
                                    <?php if ($r['path'] !== '') : ?><code><?php echo $this->escape($r['path']); ?></code><?php endif; ?>
                                    <span><?php echo gmdate('d/m H:i', $r['time'] + $s['offset']); ?> · <?php echo $t($r['blocked'] ? 'BLOCKED' : 'LOGGED_ONLY'); ?></span>
                                </div>
                            <?php endforeach; ?>
                        </section>
                    <?php endif; ?>

                    <section class="cps-glass cps-panel-d" aria-labelledby="cps-scan-h">
                        <div class="cps-panel-h"><h3 id="cps-scan-h"><?php echo $t('REPORT_SCAN'); ?></h3></div>
                        <div class="cps-panel-b">
                            <?php if ($scan === null) : ?>
                                <p><?php echo $t('REPORT_SCAN_NEVER'); ?></p>
                            <?php else : ?>
                                <div class="cps-d-tiles">
                                    <?php foreach ([['SEV_HIGH', $scan['high'], 'red'], ['SEV_MEDIUM', $scan['medium'], 'orange'], ['REPORT_CHANGED', $scan['changed'], 'blue']] as [$label, $n, $tone]) : ?>
                                        <div class="cps-tone-<?php echo $n > 0 ? $tone : 'calm'; ?>"><strong><?php echo $number($n); ?></strong><span><?php echo $t($label); ?></span></div>
                                    <?php endforeach; ?>
                                </div>
                                <p class="cps-d-note"><?php echo Text::sprintf('COM_COLORPACK_SHIELD_REPORT_SCAN_WHEN', gmdate('Y-m-d H:i', $scan['finished'] + $s['offset'])); ?></p>
                            <?php endif; ?>
                            <a class="cps-b" href="<?php echo $go('scan'); ?>"><?php echo $t($scan === null ? 'SCAN_START' : 'ACTION_SCAN'); ?></a>
                        </div>
                    </section>

                    <?php if ($hasLog) : ?>
                        <?php if (($adm['newIp'] ?? 0) > 0) : ?>
                            <div class="cps-glass cps-panel-b"><p><?php echo $t('REPORT_NEWIP'); ?>: <b><?php echo $number($adm['newIp']); ?></b> · <a href="<?php echo $go('login'); ?>"><?php echo $t('ACTION_LOGIN'); ?></a></p></div>
                        <?php endif; ?>
                        <?php foreach (['topRules' => 'TOP_RULES', 'topPaths' => 'TOP_PATHS'] as $key => $label) : ?>
                            <section class="cps-glass cps-panel-d cps-top-list">
                                <div class="cps-panel-h"><h3><?php echo $t($label); ?></h3></div>
                                <?php if ($s['week'][$key] === []) : ?><p class="cps-panel-b"><?php echo $t('NONE_YET'); ?></p><?php endif; ?>
                                <?php foreach ($s['week'][$key] as $name => $count) : ?>
                                    <div class="cps-kv" style="--w:<?php echo round($count / max(1, ...array_values($s['week'][$key])) * 100); ?>%"><code><?php echo $this->escape((string) $name); ?></code><b><?php echo $number((int) $count); ?></b></div>
                                <?php endforeach; ?>
                            </section>
                        <?php endforeach; ?>
                        <section class="cps-glass cps-panel-d">
                            <div class="cps-panel-h"><h3><?php echo $t('BY_APP'); ?></h3></div>
                            <?php if ($s['week']['byClient'] === []) : ?><p class="cps-panel-b"><?php echo $t('NONE_YET'); ?></p><?php endif; ?>
                            <?php if ($s['week']['byClient'] !== []) : ?>
                                <div class="cps-panel-b cps-d-tiles">
                                    <?php foreach ($s['week']['byClient'] as $client => $c) : ?>
                                        <div class="cps-tone-blue"><strong><?php echo $number($c['blocked']); ?><small> / <?php echo $number($c['detected']); ?></small></strong><span><?php echo $t('CLIENT_' . strtoupper($client)); ?></span></div>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                            <p class="cps-panel-b cps-d-note"><?php echo $t('BY_APP_NOTE'); ?></p>
                        </section>
                    <?php endif; ?>

                    <?php if ($score !== null) : ?>
                        <section class="cps-glass cps-panel-d cps-checks" aria-labelledby="cps-checks-h">
                            <div class="cps-panel-h"><h3 id="cps-checks-h"><?php echo $t('SCORE_TITLE'); ?></h3></div>
                            <div class="cps-panel-b">
                                <div class="cps-meter" aria-hidden="true"><i style="width:<?php echo round(\count($passed) / max(1, (int) $score['total']) * 100); ?>%"></i></div>
                                <p><?php echo Text::sprintf('COM_COLORPACK_SHIELD_SCORE_TESTED', (int) $score['tested'], (int) $score['total']); ?></p>
                                <p class="cps-d-note"><?php echo $t('SCORE_NOTE'); ?></p>
                                <?php if ($passed !== []) : ?>
                                    <details>
                                        <summary><?php echo Text::sprintf('COM_COLORPACK_SHIELD_PASSED_N', \count($passed)); ?></summary>
                                        <ul>
                                            <?php foreach ($passed as $it) : ?><li><?php echo $t('ITEM_' . strtoupper($it['id'])); ?></li><?php endforeach; ?>
                                        </ul>
                                    </details>
                                <?php endif; ?>
                            </div>
                        </section>
                    <?php endif; ?>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <?php require __DIR__ . '/../footer.php'; ?>
</div>
