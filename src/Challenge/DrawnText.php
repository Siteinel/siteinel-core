<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * Draws text as an SVG picture, so a program that reads the page's code finds no words in it.
 *
 * Letters are pen strokes cut into short lines, moved a little at random and written in random order in
 * one path: the code shows neither letters nor their sequence, and the same word never gives the same
 * code twice. No image extension or font is needed. A program that looks at the rendered page can still
 * read it, like a person does.
 */
final class DrawnText
{
    private const UNIT = 3.8;

    private const LINE = 12;

    private const MAX_LINE_WIDTH = 88;

    /** Strokes on a grid of 5 by 9 points: "xy xy xy;xy xy" is two strokes. Letters stand on row 6. */
    private const GLYPHS = [
        'a' => '42 12 03 05 16 36 45;42 46', 'b' => '00 06;03 12 32 43 45 36 16 05', 'c' => '43 32 12 03 05 16 36 45',
        'd' => '40 46;43 32 12 03 05 16 36 45', 'e' => '04 44 43 32 12 03 05 16 36 45', 'f' => '31 20 11 16;02 32',
        'g' => '42 47 38 18 07;43 32 12 03 05 16 36 45', 'h' => '00 06;03 12 32 43 46', 'i' => '02 06;00 01',
        'j' => '12 17 08;10 11', 'k' => '00 06;32 04 36', 'l' => '00 05 16', 'm' => '02 06;03 12 23 26;23 32 43 46',
        'n' => '02 06;03 12 32 43 46', 'o' => '12 32 43 45 36 16 05 03 12', 'p' => '02 08;03 12 32 43 45 36 16 05',
        'q' => '42 48;43 32 12 03 05 16 36 45', 'r' => '02 06;04 13 22 32', 's' => '43 32 12 03 14 34 45 36 16 05',
        't' => '10 15 26 36;02 32', 'u' => '02 05 16 36 45;42 46', 'v' => '02 26 42', 'w' => '02 16 23 36 42',
        'x' => '02 46;42 06', 'y' => '02 26;42 18 08', 'z' => '02 42 06 46',
        '0' => '10 30 41 45 36 16 05 01 10', '1' => '01 10 16;06 26', '2' => '01 10 30 41 42 06 46', '3' => '01 10 30 41 42 33 44 45 36 16 05;13 33',
        '4' => '30 04 44;30 36', '5' => '40 00 03 32 43 45 36 16 05', '6' => '31 20 10 01 05 16 36 45 44 33 13 04', '7' => '00 40 16',
        '8' => '13 02 01 10 30 41 42 33 13 04 05 16 36 45 44 33', '9' => '42 33 13 02 01 10 30 41 45 36 16',
        '.' => '05 06', ',' => '05 06 07', '?' => '01 10 30 41 42 23 24;26 26', '!' => '00 04;06 06', '"' => '00 01;20 21', "'" => '00 01',
        '-' => '04 34', '+' => '22 26;04 44', ':' => '03 03;06 06',
    ];

    /** False when the text has a character without a drawing. Case is ignored: everything is drawn in small letters. */
    public static function canDraw(string $text): bool
    {
        return $text !== '' && strlen($text) <= 200 && strspn(strtolower($text), implode('', array_map('strval', array_keys(self::GLYPHS))).' ') === strlen($text);
    }

    /**
     * @param  string  $label  What a screen reader says instead. Must not give the text away.
     */
    public static function svg(string $text, string $label): string
    {
        $strokes = [];
        $width = 0.0;
        $row = 0;
        foreach (self::lines(strtolower($text)) as $row => $line) {
            $x = 1.5;
            foreach (str_split($line) as $letter) {
                $x += self::letter($letter, $x, 1.5 + $row * self::LINE, $strokes);
            }
            $width = max($width, $x);
            // A wavy line below the words, made of the same strokes as the letters. Not through them: that
            // would hinder people more than programs.
            $y = $row * self::LINE + 1.5 + random_int(76, 86) / 10;
            for ($from = 0.5, $step = max(3.0, $x / 7); $from + $step <= $x; $from += $step) {
                $strokes[] = [$from, $y, $from + $step, $y += random_int(-3, 3) / 10];
            }
        }
        shuffle($strokes);
        $path = '';
        foreach ($strokes as [$x1, $y1, $x2, $y2]) {
            $points = [self::point($x1, $y1), self::point($x2, $y2)];
            if (random_int(0, 1) === 1) {
                $points = array_reverse($points);
            }
            $path .= 'M'.$points[0].'L'.$points[1];
        }
        $w = (int) ceil(($width + 0.5) * self::UNIT);
        $h = (int) ceil(($row + 1) * self::LINE * self::UNIT);
        $label = htmlspecialchars($label, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<svg role="img" aria-label="'.$label.'" width="'.$w.'" height="'.$h.'" viewBox="0 0 '.$w.' '.$h.'" style="max-width:100%;height:auto;vertical-align:middle"><path d="'.$path.'" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"/></svg>';
    }

    /**
     * @param  list<array{float, float, float, float}>  $strokes
     * @return float How far the pen moved.
     */
    private static function letter(string $letter, float $left, float $top, array &$strokes): float
    {
        if (! isset(self::GLYPHS[$letter])) {
            return 3.2; // A space.
        }
        $angle = random_int(-12, 12) / 100;
        $rise = random_int(-6, 6) / 10;
        $widest = 0;
        foreach (explode(';', self::GLYPHS[$letter]) as $stroke) {
            $from = null;
            foreach (explode(' ', $stroke) as $point) {
                $gx = (int) $point[0];
                $gy = (int) $point[1];
                $widest = max($widest, $gx);
                $x = $gx - 2;
                $y = $gy - 4;
                $to = [$left + 2 + $x * cos($angle) - $y * sin($angle) + random_int(-16, 16) / 100, $top + 4 + $rise + $x * sin($angle) + $y * cos($angle) + random_int(-16, 16) / 100];
                if ($from !== null) {
                    $mid = [($from[0] + $to[0]) / 2 + random_int(-8, 8) / 100, ($from[1] + $to[1]) / 2 + random_int(-8, 8) / 100];
                    $strokes[] = [$from[0], $from[1], $mid[0], $mid[1]];
                    $strokes[] = [$mid[0], $mid[1], $to[0], $to[1]];
                }
                $from = $to;
            }
        }

        return $widest + 1.7;
    }

    private static function point(float $x, float $y): string
    {
        return number_format($x * self::UNIT, 1, '.', '').' '.number_format($y * self::UNIT, 1, '.', '');
    }

    /** @return list<string> */
    private static function lines(string $text): array
    {
        $lines = [''];
        foreach (explode(' ', $text) as $word) {
            $last = count($lines) - 1;
            $joined = ltrim($lines[$last].' '.$word);
            if ($lines[$last] !== '' && strlen($joined) * 5.2 > self::MAX_LINE_WIDTH) {
                $lines[] = $word;
            } else {
                $lines[$last] = $joined;
            }
        }

        return $lines;
    }
}
