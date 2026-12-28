<?php
/**
 * @package     Colorpack Shield
 * @copyright   Copyright (C) 2026 COLORPACK CREATION CO., LTD. All rights reserved.
 * @license     GNU General Public License version 3 or later; see LICENSE.txt
 */

\defined('_JEXEC') || die;

use Colorpack\Component\ColorpackShield\Administrator\Service\Screens;
use Joomla\CMS\HTML\HTMLHelper;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Router\Route;
use Joomla\CMS\Uri\Uri;

/** @var \Joomla\CMS\MVC\View\HtmlView $this */
$cpsTag = \Colorpack\Component\ColorpackShield\Administrator\Service\Locale::tag();
?>
<header class="cps-top">
    <div>
        <div class="cps-title">
            <h2><?php echo Text::_('COM_COLORPACK_SHIELD'); ?></h2>
            <?php if ($this->shieldVersion !== '') : ?>
                <span class="cps-ver"><?php echo Text::sprintf('COM_COLORPACK_SHIELD_VERSION_N', $this->escape($this->shieldVersion)); ?></span>
            <?php endif; ?>
        </div>
        <span class="cps-host"><?php echo $this->escape(Uri::getInstance()->getHost()); ?></span>
    </div>
    <form class="cps-lang" action="<?php echo Route::_('index.php?option=com_colorpack_shield&task=display.language'); ?>" method="post" role="group" aria-label="<?php echo $this->escape(Text::_('COM_COLORPACK_SHIELD_LANG')); ?>">
        <input type="hidden" name="return" value="<?php echo $this->escape($this->screen); ?>">
        <button type="submit" name="lang" value="th-TH" lang="th"<?php echo $cpsTag === 'th-TH' ? ' aria-current="true"' : ''; ?>>ภาษาไทย</button>
        <button type="submit" name="lang" value="en-GB" lang="en"<?php echo $cpsTag === 'en-GB' ? ' aria-current="true"' : ''; ?>>English</button>
        <?php echo HTMLHelper::_('form.token'); ?>
    </form>
</header>
<nav class="cps-nav" aria-label="<?php echo $this->escape(Text::_('COM_COLORPACK_SHIELD')); ?>">
    <ul>
        <?php foreach (Screens::ALL as $cpsView => $cpsKey) : ?>
            <li><a href="<?php echo Route::_('index.php?option=com_colorpack_shield&view=' . $cpsView); ?>"<?php echo $this->screen === $cpsView ? ' aria-current="page"' : ''; ?>><?php echo Text::_($cpsKey); ?></a></li>
        <?php endforeach; ?>
    </ul>
</nav>
