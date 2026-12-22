<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * L0: the built-in, offline human check used by Free installs and as the fallback when the App
 * cannot be reached. Stateless: the answer is folded into the token's MAC, never stored in it.
 */
final class L0ChallengeService
{
    public const MIN_SOLVE_MS = 800;

    public const MAX_AGE_SECONDS = 300;

    private const OPTIONS = 6;

    private const WORDS = ['apple', 'river', 'candle', 'tiger', 'cloud', 'pencil', 'garden', 'violin', 'rocket', 'lemon', 'anchor', 'forest'];

    private const NUMBERS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen'];

    private AllowToken $allow;

    public function __construct(private string $siteSecret)
    {
        $this->allow = new AllowToken($siteSecret);
    }

    public function issue(string $ip, int $nowMs): L0Challenge
    {
        return random_int(0, 1) === 0 ? $this->pick($ip, $nowMs) : $this->sum($ip, $nowMs);
    }

    /** For people who cannot see the picture: count the high beeps. */
    public function issueSound(string $ip, int $nowMs): L0Challenge
    {
        $high = random_int(2, 7);

        return new L0Challenge('sound', 'How many high beeps do you hear? Do not count the low ones.', [], $this->token('sound', $ip, $nowMs, (string) $high), [], Beeps::wav($high, random_int(2, 4)));
    }

    /**
     * The token stays valid until it expires, so the caller must accept one answer per token
     * ({@see self::tokenId()}): otherwise a bot simply sends every option.
     */
    public function verify(string $token, string $answer, string $ip, int $nowMs): L0Result
    {
        $payload = SignedToken::decode($token, $this->siteSecret, 'l0|'.self::normalize(SealedAnswer::open($answer, $this->siteSecret) ?? ''));
        if ($payload === null) {
            // Wrong answer, tampered token, or another site's token all look the same from here.
            return new L0Result(false, 'wrong_answer');
        }
        if (($payload['ip'] ?? null) !== SignedToken::ipHash($ip, $this->siteSecret)) {
            return new L0Result(false, 'ip_mismatch');
        }
        $issued = $payload['t'] ?? null;
        if (! is_int($issued)) {
            return new L0Result(false, 'invalid_token');
        }
        if ($nowMs - $issued < self::MIN_SOLVE_MS) {
            return new L0Result(false, 'too_fast');
        }
        if ($nowMs - $issued > self::MAX_AGE_SECONDS * 1000) {
            return new L0Result(false, 'expired');
        }

        return new L0Result(true, 'passed', $this->allow->issue($ip, intdiv($nowMs, 1000)));
    }

    /** Short name of a token, to remember that it was answered. */
    public static function tokenId(string $token): string
    {
        // What is signed only: the rest could be varied to look like another token.
        return substr(hash('sha256', explode('.', $token)[0]), 0, 24);
    }

    private function pick(string $ip, int $nowMs): L0Challenge
    {
        $words = self::WORDS;
        shuffle($words);
        $options = array_slice($words, 0, self::OPTIONS);
        $answer = $options[random_int(0, self::OPTIONS - 1)];

        return new L0Challenge('pick', 'Select the word "'.$answer.'".', $options, $this->token('pick', $ip, $nowMs, $answer), $this->seal($options));
    }

    private function sum(string $ip, int $nowMs): L0Challenge
    {
        $a = random_int(1, 9);
        $b = random_int(1, 9);
        $answer = self::NUMBERS[$a + $b];
        $options = [$answer];
        while (count($options) < self::OPTIONS) {
            $candidate = self::NUMBERS[random_int(2, 18)];
            if (! in_array($candidate, $options, true)) {
                $options[] = $candidate;
            }
        }
        shuffle($options);

        return new L0Challenge('sum', "What is {$a} plus {$b}?", $options, $this->token('sum', $ip, $nowMs, $answer), $this->seal($options));
    }

    /**
     * @param  list<string>  $options
     * @return list<string>
     */
    private function seal(array $options): array
    {
        return array_map(fn (string $option): string => SealedAnswer::seal($option, $this->siteSecret), $options);
    }

    private function token(string $kind, string $ip, int $nowMs, string $answer): string
    {
        return SignedToken::encode(
            ['v' => 1, 'k' => $kind, 'ip' => SignedToken::ipHash($ip, $this->siteSecret), 't' => $nowMs, 'n' => bin2hex(random_bytes(8))],
            $this->siteSecret,
            'l0|'.self::normalize($answer),
        );
    }

    private static function normalize(string $answer): string
    {
        return strtolower(trim($answer));
    }
}
