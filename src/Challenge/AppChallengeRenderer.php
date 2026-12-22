<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

use Siteinel\Core\Support\Utf8;
use Siteinel\Core\Support\VisitorText;

/**
 * HTML for App-minted challenges (Challenge-System.md L1–L3). The App picks the template and
 * sends a renderer id plus a payload; the client only knows how to draw each renderer, so new
 * puzzles ship from the App without a client release as long as the renderer ids are known.
 *
 * The App sends plain words over the signed connection. Here they are drawn, and what a button sends is
 * sealed with the site's secret, so the page's code does not give the answer away.
 */
final class AppChallengeRenderer
{
    public const FIELD_ID = 'siteinel_ch_id';

    public const FIELD_ANSWER = 'siteinel_ch_answer';

    /** Visitors without JavaScript type the sequence instead of clicking it. */
    public const FIELD_TYPED = 'siteinel_ch_typed';

    public const RENDERERS = ['challenge.light.click', 'challenge.medium.pick', 'challenge.hard.sequence'];

    public static function supports(string $renderer): bool
    {
        return in_array($renderer, self::RENDERERS, true);
    }

    /**
     * @param  array<string, mixed>  $minted  POST /challenge/mint response
     * @param  string  $secret  The site's secret; {@see self::answerFrom()} needs the same one.
     * @param  string  $lang  One of {@see VisitorText::LANGUAGES}, for the words around the puzzle.
     * @return string|null HTML, or null when the renderer or payload is not one this version knows
     */
    public static function render(array $minted, string $actionUrl, string $secret, ?string $error = null, string $lang = VisitorText::DEFAULT): ?string
    {
        $lang = in_array($lang, VisitorText::LANGUAGES, true) ? $lang : VisitorText::DEFAULT;
        $t = static fn (string $v): string => VisitorText::get($v, $lang);
        $renderer = is_string($minted['renderer'] ?? null) ? $minted['renderer'] : '';
        $payload = is_array($minted['payload'] ?? null) ? $minted['payload'] : [];
        $id = is_string($minted['challenge_id'] ?? null) ? $minted['challenge_id'] : '';
        $options = array_values(array_filter(is_array($payload['options'] ?? null) ? $payload['options'] : [], 'is_scalar'));
        $mode = $payload['mode'] ?? null;
        if (! self::supports($renderer) || $id === '' || $options === [] || ! in_array($mode, ['single', 'multi', 'ordered'], true)) {
            return null;
        }

        $e = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        // A pack may use characters there is no drawing for: better readable than empty.
        $draw = static fn (mixed $v, string $label): string => DrawnText::canDraw((string) $v) ? DrawnText::svg((string) $v, $label) : $e($v);
        $seal = static fn (mixed $v): string => $e(SealedAnswer::seal((string) $v, $secret));
        $field = self::FIELD_ANSWER;
        $numbers = range(1, count($options));
        $items = '';
        if (is_array($payload['items'] ?? null) && $payload['items'] !== []) {
            $items = '<p class="items">'.implode(' ', array_map(static fn ($i): string => '<span>'.$draw($i, $t('Picture')).'</span>', array_filter($payload['items'], 'is_scalar'))).'</p>';
        }

        $controls = match ($mode) {
            'single' => '<div class="opts">'.implode('', array_map(static fn ($o, $n): string => '<button type="submit" name="'.$field.'" value="'.$seal($o).'"'.(! empty($payload['colors']) ? self::colorStyle((string) $o) : '').'>'.$draw($o, sprintf($t('Choice %d'), $n)).'</button>', $options, $numbers)).'</div>',
            'multi' => '<div class="opts">'.implode('', array_map(static fn ($o, $n): string => '<label class="pick"><input type="checkbox" name="'.$field.'[]" value="'.$seal($o).'"> '.$draw($o, sprintf($t('Choice %d'), $n)).'</label>', $options, $numbers)).'</div><p><button type="submit" class="go">'.$e($t('Continue')).'</button></p>',
            'ordered' => '<div class="opts seq">'.implode('', array_map(static fn ($o, $n): string => '<button type="button" data-v="'.$seal($o).'">'.$draw($o, sprintf($t('Choice %d'), $n)).'</button>', $options, $numbers)).'</div>'
                .'<input type="hidden" name="'.$field.'" id="seq" value="">'
                .'<noscript><p><label>'.$e($t('Type them in order, separated by commas')).'<br><input type="text" name="'.self::FIELD_TYPED.'" autocomplete="off"></label></p><p><button type="submit" class="go">'.$e($t('Continue')).'</button></p></noscript>'
                .'<script>(function(){var o=[],f=document.getElementById("seq"),b=document.querySelectorAll(".seq button");b.forEach(function(x){x.addEventListener("click",function(){if(x.disabled)return;x.disabled=true;o.push(x.getAttribute("data-v"));f.value=o.join(",");if(o.length===b.length){f.form.submit();}});});})();</script>',
        };
        $errorHtml = $error !== null ? '<p class="err" role="alert">'.$e($t($error)).'</p>' : '';
        $prompt = $draw(is_scalar($payload['prompt'] ?? null) ? $payload['prompt'] : 'Please complete the check.', $t('The question is a picture. Use the sound button below if you cannot see it.'));
        $sound = L0Renderer::soundForm($actionUrl, $lang);
        $htmlLang = $e($lang);
        $title = $e($t('Quick check'));
        $intro = $e($t('Please confirm you are a person to continue.'));

        return implode("\n", [
            '<!DOCTYPE html>',
            '<html lang="'.$htmlLang.'">',
            '<head>',
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            '<meta name="robots" content="noindex, nofollow">',
            '<title>'.$title.'</title>',
            '<style>',
            'body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;color:#1d2330;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}',
            'main{background:#fff;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08);padding:2rem;max-width:28rem;width:90%}',
            'h1{font-size:1.25rem;margin:0 0 .5rem}p{margin:.5rem 0 1rem}',
            '.opts{display:grid;grid-template-columns:1fr 1fr;gap:.5rem}',
            'button,.pick{font:inherit;padding:.75rem;border:1px solid #c9ced8;border-radius:8px;background:#fff;cursor:pointer;display:block}',
            'button:hover,button:focus,.pick:hover{border-color:#2f6fed;outline:none}button:disabled{opacity:.45}',
            '.go{background:#2f6fed;color:#fff;border-color:#2f6fed;width:100%}.items span{display:inline-block;margin:.15rem;padding:.2rem .5rem;background:#eef1f6;border-radius:6px}',
            '.err{color:#b42318}form+form{margin-top:1rem}.alt{border:0;padding:.25rem 0;text-decoration:underline;background:none}',
            '</style>',
            '</head>',
            '<body>',
            '<main>',
            '<h1>'.$title.'</h1>',
            '<p>'.$intro.'</p>',
            $errorHtml,
            '<form method="post" action="'.$e($actionUrl).'">',
            '<p><strong>'.$prompt.'</strong></p>',
            $items,
            '<input type="hidden" name="'.$e(self::FIELD_ID).'" value="'.$e($id).'">',
            $controls,
            '</form>',
            $sound,
            '</main>',
            '</body>',
            '</html>',
        ]);
    }

    /** The color, not its name, and never quite the same: the code must not say "red". */
    private static function colorStyle(string $name): string
    {
        $colors = ['red' => [196, 40, 40], 'blue' => [35, 85, 200], 'green' => [30, 130, 60], 'orange' => [205, 95, 10], 'purple' => [120, 50, 160], 'yellow' => [245, 205, 40]];
        $rgb = $colors[strtolower(trim($name))] ?? null;
        if ($rgb === null) {
            return '';
        }
        $rgb = array_map(static fn (int $part): int => max(0, min(255, $part + random_int(-9, 9))), $rgb);

        return ' style="background:rgb('.implode(',', $rgb).');color:'.(strtolower(trim($name)) === 'yellow' ? '#111' : '#fff').'"';
    }

    /**
     * What the visitor chose, as the plain words the App expects.
     *
     * @param  array<string, mixed>  $post
     * @param  string  $secret  The one given to {@see self::render()}.
     */
    public static function answerFrom(array $post, string $secret): string
    {
        $typed = $post[self::FIELD_TYPED] ?? null;
        if (is_string($typed) && trim($typed) !== '') {
            return self::typedSequence(Utf8::clean($typed, 256));
        }
        $answer = $post[self::FIELD_ANSWER] ?? '';
        if (is_array($answer)) {
            $answer = implode(',', array_filter($answer, 'is_string'));
        }
        if (! is_string($answer) || strlen($answer) > 4096) {
            return '';
        }
        $words = array_map(static fn (string $part): string => SealedAnswer::open($part, $secret) ?? '', explode(',', $answer));

        return Utf8::clean(implode(',', $words), 256);
    }

    /**
     * The same comma-joined form the buttons send. With commas (or semicolons, or lines) only those
     * separate, so an option may hold a space; otherwise anything between words or numbers does.
     */
    private static function typedSequence(string $typed): string
    {
        $separator = preg_match('/[,;，、\r\n]/u', trim($typed)) === 1 ? '/[,;，、\r\n]+/u' : '/[^\p{L}\p{N}]+/u';
        $parts = array_map(static fn (string $part): string => trim($part, " \t.\"'"), preg_split($separator, $typed) ?: []);

        return implode(',', array_filter($parts, static fn (string $part): bool => $part !== ''));
    }
}
