<?php

declare(strict_types=1);

namespace Siteinel\Core\AiAgent;

use Siteinel\Core\IpList\IpList;
use Siteinel\Core\SearchEngine\SearchEngines;
use Siteinel\Core\UserAgent\ProductTokens;

/**
 * AI crawlers and assistants that identify themselves in the User-Agent header.
 *
 * A match is a claim, not proof of who is calling, so it is only used to refuse a request and
 * never to allow one: faking one of these names can only get the sender blocked.
 *
 * OPERATORS is the catalog bundled with each client release, so every site has it, with or without an
 * account. It holds AI companies only. The signed list adds newer names on the plan's cadence, and on
 * paid plans the AI crawlers of big platforms such as Meta and Google ({@see IpList::$aiAgents}).
 */
final class AiAgents
{
    /**
     * User-agent product tokens by operator.
     *
     * Leave out robots.txt-only tokens (Google-Extended, Applebot-Extended), which never appear in
     * a request, and crawlers that serve search or link previews (Googlebot, Bingbot, Applebot,
     * facebookexternalhit).
     *
     * @var array<string, list<string>>
     */
    public const OPERATORS = [
        'openai' => ['GPTBot', 'ChatGPT-User', 'OAI-SearchBot'],
        'anthropic' => ['ClaudeBot', 'Claude-User', 'Claude-SearchBot', 'Claude-Code', 'Claude-Agent', 'Claude-Web', 'anthropic-ai'],
        'perplexity' => ['PerplexityBot', 'Perplexity-User'],
        'common_crawl' => ['CCBot'],
        'mistral' => ['MistralAI-User', 'MistralAI-Index', 'MistralAI-Training'],
        'cohere' => ['cohere-ai', 'cohere-training-data-crawler'],
        'you' => ['YouBot'],
        'ai2' => ['AI2Bot'],
        'diffbot' => ['Diffbot'],
        'timpi' => ['Timpibot'],
        'webz' => ['omgili', 'omgilibot', 'webzio-extended'],
        'hive' => ['ImagesiftBot'],
        'firecrawl' => ['FirecrawlAgent'],
        'deepseek' => ['DeepSeekBot'],
        'xai' => ['GrokBot', 'xAI-Grok'],
        'moonshot' => ['KimiBot', 'Kimi-User', 'Kimi-SearchBot', 'Kimi-Agent', 'MoonshotBot'],
        'manus' => ['Manus-User'],
        'minimax' => ['MiniMaxAgent'],
        'zhipu' => ['ChatGLM-Spider'],
        'exa' => ['ExaBot', 'ExaSearchBot', 'ExaUser'],
        'tavily' => ['TavilyBot'],
        'phind' => ['PhindBot'],
        'linkup' => ['LinkupBot'],
        'laion' => ['LAIONDownloader', 'laion-huggingface-processor', 'img2dataset'],
        'crawl4ai' => ['Crawl4AI'],
    ];

    /**
     * True when the user agent names a known AI agent, as a whole token in any letter case.
     *
     * @param  list<string>  $delivered  Names from the signed list, on top of the bundled catalog.
     */
    public static function matches(string $userAgent, array $delivered = []): bool
    {
        return ProductTokens::contains($userAgent, array_merge(...array_values(self::OPERATORS), ...[$delivered]));
    }

    /**
     * Companies whose agents sign their requests (RFC 9421, "Web Bot Auth") and name themselves in the
     * Signature-Agent header. ChatGPT's agent does this while its user agent is that of plain Chrome.
     */
    private const SIGNERS = ['chatgpt.com', 'openai.com', 'anthropic.com', 'claude.ai', 'claude.com', 'perplexity.ai', 'mistral.ai'];

    /** True when a Signature-Agent header names a known AI company. Like a user agent, only ever used to refuse. */
    public static function signs(string $signatureAgent): bool
    {
        if (preg_match_all('~https?://([a-z0-9.-]{1,253})~i', substr($signatureAgent, 0, 2048), $m) < 1) {
            return false;
        }
        foreach ($m[1] as $host) {
            foreach (self::SIGNERS as $signer) {
                if (str_ends_with('.'.strtolower(rtrim($host, '.')), '.'.$signer)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Whether a delivered name is safe to use: well formed, and not part of a browser or search-engine user agent. */
    public static function isUsableToken(string $token): bool
    {
        return ProductTokens::isSafe($token) && SearchEngines::claimedOperator($token) === null;
    }
}
