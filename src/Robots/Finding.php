<?php

declare(strict_types=1);

namespace Siteinel\Core\Robots;

/** Something to change in a robots.txt. The code says what; the words are up to whoever shows it. */
final class Finding
{
    /** It does not work as meant. */
    public const PROBLEM = 'problem';

    /** It works, but could be better. */
    public const ADVICE = 'advice';

    public function __construct(
        public readonly string $code,
        public readonly string $severity,
        /** The line, from 1, or null for the file as a whole. */
        public readonly ?int $line = null,
        /** What it is about: a path, a name, a line. From the file, so escape it. */
        public readonly string $subject = '',
    ) {}
}
