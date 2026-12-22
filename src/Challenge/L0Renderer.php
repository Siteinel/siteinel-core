<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

use Siteinel\Core\Support\VisitorText;

/**
 * Framework-free HTML for the L0 page. No external assets; works without JavaScript. The question and the
 * choices are drawn, never written, so the page's code does not give the answer away.
 */
final class L0Renderer
{
    public const FIELD_TOKEN = 'siteinel_l0_token';

    public const FIELD_ANSWER = 'siteinel_l0_answer';

    /** Asks for the sound challenge instead of the picture. */
    public const FIELD_SOUND = 'siteinel_l0_sound';

    /**
     * @param  string  $lang  One of {@see VisitorText::LANGUAGES}, usually from {@see VisitorText::negotiate()}.
     */
    public static function render(L0Challenge $challenge, string $actionUrl, string $siteName = '', ?string $error = null, string $lang = VisitorText::DEFAULT): string
    {
        $e = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $lang = in_array($lang, VisitorText::LANGUAGES, true) ? $lang : VisitorText::DEFAULT;
        $t = static fn (string $v): string => VisitorText::get($v, $lang);
        if ($challenge->sound !== null) {
            $question = '<p><strong>'.$e($t($challenge->prompt)).'</strong></p><p><audio controls src="data:audio/wav;base64,'.base64_encode($challenge->sound).'"></audio></p>'
                .'<p><label>'.$e($t('Number of high beeps')).'<br><input type="text" inputmode="numeric" autocomplete="off" required maxlength="3" name="'.self::FIELD_ANSWER.'"></label></p>'
                .'<input type="hidden" name="'.self::FIELD_SOUND.'" value="1"><button type="submit">'.$e($t('Continue')).'</button>';
        } else {
            $buttons = '';
            foreach ($challenge->options as $i => $option) {
                $buttons .= '<button type="submit" name="'.self::FIELD_ANSWER.'" value="'.$e($challenge->values[$i] ?? '').'">'.DrawnText::svg($option, sprintf($t('Choice %d'), $i + 1)).'</button>';
            }
            $question = '<p>'.DrawnText::svg($challenge->prompt, $t('The question is a picture. Use the sound button below if you cannot see it.')).'</p><div class="opts">'.$buttons.'</div>';
        }
        $other = $challenge->sound !== null ? '' : self::soundForm($actionUrl, $lang);
        $title = $siteName !== '' ? $e(sprintf($t('%s — quick check'), $siteName)) : $e($t('Quick check'));
        $errorHtml = $error !== null ? '<p class="err" role="alert">'.$e($t($error)).'</p>' : '';
        $htmlLang = $e($lang);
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
            'main{background:#fff;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08);padding:2rem;max-width:26rem;width:90%}',
            'h1{font-size:1.25rem;margin:0 0 .5rem}p{margin:.5rem 0 1rem}',
            '.opts{display:grid;grid-template-columns:1fr 1fr;gap:.5rem}',
            'button{font:inherit;padding:.75rem;border:1px solid #c9ced8;border-radius:8px;background:#fff;cursor:pointer}',
            'button:hover,button:focus{border-color:#2f6fed;outline:none}',
            '.err{color:#b42318}form+form{margin-top:1rem}.alt{border:0;padding:.25rem 0;text-decoration:underline}',
            'input[type=text]{font:inherit;padding:.6rem;border:1px solid #c9ced8;border-radius:8px;margin-top:.25rem}audio{width:100%}',
            '</style>',
            '</head>',
            '<body>',
            '<main>',
            '<h1>'.$title.'</h1>',
            '<p>'.$intro.'</p>',
            $errorHtml,
            '<form method="post" action="'.$e($actionUrl).'">',
            '<input type="hidden" name="'.$e(self::FIELD_TOKEN).'" value="'.$e($challenge->token).'">',
            $question,
            '</form>',
            $other,
            '</main>',
            '</body>',
            '</html>',
        ]);
    }

    /** The way out for people who cannot see the picture, on every captcha page. */
    public static function soundForm(string $actionUrl, string $lang = VisitorText::DEFAULT): string
    {
        $e = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<form method="post" action="'.$e($actionUrl).'"><button type="submit" class="alt" name="'.self::FIELD_SOUND.'" value="1">'.$e(VisitorText::get('Cannot see the picture? Use sound instead', $lang)).'</button></form>';
    }
}
