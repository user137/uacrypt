<?php

// T-336: PER-CS (the PHP-FIG coding style) over this binding's own PHP. `php php-cs-fixer.phar
// check` in CI and `cargo xtask php`; `fix` applies it.

declare(strict_types=1);

return (new PhpCsFixer\Config())
    ->setRules(['@PER-CS' => true])
    ->setUsingCache(false)
    ->setFinder(
        PhpCsFixer\Finder::create()
            ->in(__DIR__)
            ->exclude(['target'])
            ->name('*.php')
            ->notName('*.phar'),
    );
