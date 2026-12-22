<?php

declare(strict_types=1);

namespace Siteinel\Core\Support;

/**
 * Words on the pages a protected site shows its visitors (challenge, sound check, access denied).
 * Those pages are drawn before the host framework loads, so they cannot use its translations: the
 * language comes from the browser's Accept-Language and the words from this table.
 *
 * Keys are the English text. A key or language that is not here comes back in English. Words that
 * are drawn as pictures stay English: the drawing has letters for plain ASCII only.
 */
final class VisitorText
{
    public const DEFAULT = 'en';

    /** @var list<string> */
    public const LANGUAGES = ['en', 'es', 'fr', 'de', 'pt', 'it', 'ja'];

    /** @var array<string, array<string, string>> English => [language => text] */
    private const TEXT = [
        'Quick check' => [
            'es' => 'Comprobación rápida', 'fr' => 'Vérification rapide', 'de' => 'Kurze Prüfung',
            'pt' => 'Verificação rápida', 'it' => 'Verifica rapida', 'ja' => '簡単な確認',
        ],
        '%s — quick check' => [
            'es' => '%s — comprobación rápida', 'fr' => '%s — vérification rapide', 'de' => '%s — kurze Prüfung',
            'pt' => '%s — verificação rápida', 'it' => '%s — verifica rapida', 'ja' => '%s — 簡単な確認',
        ],
        'Please confirm you are a person to continue.' => [
            'es' => 'Confirma que eres una persona para continuar.',
            'fr' => 'Veuillez confirmer que vous êtes une personne pour continuer.',
            'de' => 'Bitte bestätigen Sie, dass Sie ein Mensch sind, um fortzufahren.',
            'pt' => 'Confirme que você é uma pessoa para continuar.',
            'it' => 'Conferma di essere una persona per continuare.',
            'ja' => '続行するには、人間であることを確認してください。',
        ],
        'Continue' => [
            'es' => 'Continuar', 'fr' => 'Continuer', 'de' => 'Weiter', 'pt' => 'Continuar', 'it' => 'Continua', 'ja' => '続行',
        ],
        'Choice %d' => [
            'es' => 'Opción %d', 'fr' => 'Choix %d', 'de' => 'Auswahl %d', 'pt' => 'Opção %d', 'it' => 'Scelta %d', 'ja' => '選択肢 %d',
        ],
        'Picture' => [
            'es' => 'Imagen', 'fr' => 'Image', 'de' => 'Bild', 'pt' => 'Imagem', 'it' => 'Immagine', 'ja' => '画像',
        ],
        'The question is a picture. Use the sound button below if you cannot see it.' => [
            'es' => 'La pregunta es una imagen. Si no puedes verla, usa el botón de sonido de abajo.',
            'fr' => 'La question est une image. Si vous ne pouvez pas la voir, utilisez le bouton audio ci-dessous.',
            'de' => 'Die Frage ist ein Bild. Wenn Sie es nicht sehen können, nutzen Sie unten die Audio-Schaltfläche.',
            'pt' => 'A pergunta é uma imagem. Se não conseguir vê-la, use o botão de som abaixo.',
            'it' => 'La domanda è un\'immagine. Se non riesci a vederla, usa il pulsante audio qui sotto.',
            'ja' => '質問は画像です。見えない場合は、下の音声ボタンを使ってください。',
        ],
        'Cannot see the picture? Use sound instead' => [
            'es' => '¿No ves la imagen? Usa el sonido',
            'fr' => 'Vous ne voyez pas l\'image ? Utilisez le son',
            'de' => 'Bild nicht sichtbar? Stattdessen Audio verwenden',
            'pt' => 'Não consegue ver a imagem? Use o som',
            'it' => 'Non vedi l\'immagine? Usa l\'audio',
            'ja' => '画像が見えませんか？音声を使う',
        ],
        'How many high beeps do you hear? Do not count the low ones.' => [
            'es' => '¿Cuántos pitidos agudos oyes? No cuentes los graves.',
            'fr' => 'Combien de bips aigus entendez-vous ? Ne comptez pas les graves.',
            'de' => 'Wie viele hohe Pieptöne hören Sie? Die tiefen nicht mitzählen.',
            'pt' => 'Quantos bipes agudos você ouve? Não conte os graves.',
            'it' => 'Quanti bip acuti senti? Non contare quelli bassi.',
            'ja' => '高いビープ音は何回聞こえますか？低い音は数えないでください。',
        ],
        'Number of high beeps' => [
            'es' => 'Número de pitidos agudos', 'fr' => 'Nombre de bips aigus', 'de' => 'Anzahl der hohen Pieptöne',
            'pt' => 'Número de bipes agudos', 'it' => 'Numero di bip acuti', 'ja' => '高いビープ音の回数',
        ],
        'Type them in order, separated by commas' => [
            'es' => 'Escríbelos en orden, separados por comas',
            'fr' => 'Saisissez-les dans l\'ordre, séparés par des virgules',
            'de' => 'Geben Sie sie der Reihe nach ein, durch Kommas getrennt',
            'pt' => 'Digite-os em ordem, separados por vírgulas',
            'it' => 'Scrivili in ordine, separati da virgole',
            'ja' => '順番に、カンマで区切って入力してください',
        ],
        'Please complete the check.' => [
            'es' => 'Completa la comprobación.', 'fr' => 'Veuillez effectuer la vérification.', 'de' => 'Bitte schließen Sie die Prüfung ab.',
            'pt' => 'Conclua a verificação.', 'it' => 'Completa la verifica.', 'ja' => '確認を完了してください。',
        ],
        'Please try again.' => [
            'es' => 'Inténtalo de nuevo.', 'fr' => 'Veuillez réessayer.', 'de' => 'Bitte versuchen Sie es erneut.',
            'pt' => 'Tente novamente.', 'it' => 'Riprova.', 'ja' => 'もう一度お試しください。',
        ],
        'That was not right. Please try again.' => [
            'es' => 'No es correcto. Inténtalo de nuevo.', 'fr' => 'Ce n\'est pas correct. Veuillez réessayer.',
            'de' => 'Das war nicht richtig. Bitte versuchen Sie es erneut.', 'pt' => 'Não está correto. Tente novamente.',
            'it' => 'Non è corretto. Riprova.', 'ja' => '正しくありません。もう一度お試しください。',
        ],
        'Access denied.' => [
            'es' => 'Acceso denegado.', 'fr' => 'Accès refusé.', 'de' => 'Zugriff verweigert.',
            'pt' => 'Acesso negado.', 'it' => 'Accesso negato.', 'ja' => 'アクセスが拒否されました。',
        ],
    ];

    /**
     * The visitor's language from an Accept-Language header: the first supported one by weight, or
     * English. Malformed parts are skipped; at most 20 parts are read.
     */
    public static function negotiate(mixed $acceptLanguage): string
    {
        if (! is_string($acceptLanguage) || $acceptLanguage === '') {
            return self::DEFAULT;
        }
        $best = self::DEFAULT;
        $bestQ = 0.0;
        foreach (array_slice(explode(',', substr($acceptLanguage, 0, 512)), 0, 20) as $i => $part) {
            if (preg_match('/^\s*([A-Za-z]{1,8})(?:-[A-Za-z0-9]{1,8})*\s*(?:;\s*q\s*=\s*([01](?:\.\d{0,3})?))?\s*$/', $part, $m) !== 1) {
                continue;
            }
            $lang = strtolower($m[1]);
            $q = isset($m[2]) ? (float) $m[2] : 1.0;
            // Earlier parts win ties: that is the order the visitor chose.
            if (in_array($lang, self::LANGUAGES, true) && $q > $bestQ) {
                $best = $lang;
                $bestQ = $q;
            }
        }

        return $best;
    }

    /** The text in $lang, or the English key when there is none. */
    public static function get(string $english, string $lang): string
    {
        return self::TEXT[$english][$lang] ?? $english;
    }

    /** @return array<string, array<string, string>> */
    public static function all(): array
    {
        return self::TEXT;
    }
}
