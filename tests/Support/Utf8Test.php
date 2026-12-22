<?php

use Siteinel\Core\Behavior\Event;
use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Support\Utf8;

test('text is cut by whole characters and bad bytes are replaced', function (string $in, int $max, string $out): void {
    expect(Utf8::clean($in, $max))->toBe($out);
})->with([
    'ascii' => ['abcdef', 3, 'abc'],
    'short' => ['abc', 512, 'abc'],
    'empty' => ['', 5, ''],
    'newlines' => ["a\nb\r\nc", 4, "a\nb\r"],
    'numbers stay text' => ['123', 2, '12'],
    'accents' => ['éééé', 2, 'éé'],
    'emoji after ascii' => ['a😀😀😀', 3, 'a😀😀'],
    'bad byte' => ["a\xFFb", 5, "a\u{FFFD}b"],
    'cut character' => ["ab\xF0\x9F", 5, "ab\u{FFFD}"],
]);

test('events are built on PHP without mbstring', function (): void {
    // Only src/ is loaded: the dev autoloader would bring in mbstring polyfills.
    $code = 'spl_autoload_register(fn ($c) => require '.var_export(dirname(__DIR__, 2).'/src/', true).'.str_replace("\\\\", "/", substr($c, 14)).".php");'
        .'$e = '.Event::class.'::make('.EventType::class.'::cases()[0], "203.0.113.5", "Bot\xFF é", "/a?b=1", 1);'
        .'echo function_exists("mb_substr") ? "mbstring on" : json_encode([$e->userAgent, $e->path], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);';
    // A file, not `-r`: shells differ in how they quote inline code.
    $script = (string) tempnam(sys_get_temp_dir(), 'siteinel');
    file_put_contents($script, '<?php '.$code);
    exec(escapeshellarg(PHP_BINARY).' -d disable_functions=mb_substr,mb_scrub,mb_strlen '.escapeshellarg($script), $out);
    unlink($script);

    expect(end($out))->toBe("[\"Bot\u{FFFD} é\",\"/a\"]");
});

test('the library never calls mbstring', function (): void {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/src', FilesystemIterator::SKIP_DOTS));
    $users = [];
    foreach ($files as $file) {
        if (preg_match('/\bmb_[a-z_]+\s*\(/', (string) file_get_contents((string) $file)) === 1) {
            $users[] = (string) $file;
        }
    }

    expect($users)->toBe([]);
});
