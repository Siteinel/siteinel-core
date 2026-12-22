<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * High and low beeps as a WAV file (8 kHz, 8 bit, mono), for people who cannot see the picture.
 */
final class Beeps
{
    private const RATE = 8000;

    public static function wav(int $high, int $low): string
    {
        $tones = array_merge(array_fill(0, $high, true), array_fill(0, $low, false));
        shuffle($tones);
        $samples = self::tone(0, 3000);
        foreach ($tones as $isHigh) {
            $samples .= self::tone($isHigh ? random_int(1150, 1350) : random_int(330, 400), random_int(1300, 1700));
            $samples .= self::tone(0, random_int(2000, 2700));
        }

        return 'RIFF'.pack('V', 36 + strlen($samples)).'WAVEfmt '.pack('VvvVVvv', 16, 1, 1, self::RATE, self::RATE, 1, 8).'data'.pack('V', strlen($samples)).$samples;
    }

    private static function tone(int $hertz, int $length): string
    {
        $out = '';
        $turn = 2 * M_PI * $hertz / self::RATE;
        for ($i = 0; $i < $length; $i++) {
            $fade = min(1.0, $i / 80, ($length - $i) / 80); // No clicks at the edges.
            $out .= chr(max(0, min(255, (int) (128 + ($hertz === 0 ? 0 : 70 * $fade * sin($turn * $i)) + random_int(-5, 5)))));
        }

        return $out;
    }
}
