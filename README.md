# Siteinel core

> **Not released yet.** The code comes with the first release, and the commands below work from then on.

[![Tests](https://github.com/Siteinel/siteinel-core/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Siteinel/siteinel-core/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/Siteinel/siteinel-core?include_prereleases)](https://github.com/Siteinel/siteinel-core/releases)
[![License: GPL v2 or later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE.txt)

The shared, framework-free part of [Siteinel](https://siteinel.app), which keeps AI bots away from websites. The WordPress plugin, the Laravel package, the InEngine module and the Siteinel website all use it, so they decide and sign in the same way.

To protect a site, install [Siteinel for Laravel](https://github.com/Siteinel/siteinel-laravel), [for InEngine](https://github.com/Siteinel/siteinel-inengine) or [for WordPress](https://github.com/Siteinel/siteinel-wp): they bring this package with them. Use it directly to build a client for another platform.

## Install

You need PHP 8.5, with `sodium` for signatures.

```bash
composer require siteinel/core
```

## What is in here

| Namespace | Purpose |
| --- | --- |
| `Signing` | HMAC-SHA256 client request signing and verification, Ed25519 push and artifact signing, App key chain |
| `Ip` | IPv4/IPv6 and CIDR parsing, longest-prefix `CidrSet` |
| `IpList` | Signed IP list artifact, delta updates, policy cut-offs, `ListStore` adapter interface |
| `AiAgent` | Known AI user agents and the robots.txt-style rules for URLs they may and may not use |
| `SearchEngine` | Verified search-engine allow path (allow list + forward-confirmed reverse DNS) |
| `Decision` | Local-first decision engine and plan entitlements |
| `Clock` | Injectable clock for tests |

## Decision order

The engine never calls the App and fails open:

1. Known AI user agent (GPTBot, ClaudeBot, PerplexityBot, …) on a URL the site closed to AI → 403, whatever the IP. Sites set closed and allowed URLs; the longer matching rule wins. `/robots.txt` is always allowed. Names come from the bundled catalog plus those delivered in the signed list.
2. Unparseable IP → allow.
3. Verified search engine (allow list or FCrDNS) → allow. A user agent alone never earns an allow.
4. Valid allow token (passed a challenge) → allow.
5. Local block list match, by suspicion level:
   - low or mid → track;
   - high → challenge (App-minted on paid plans, local L0 otherwise);
   - confirmed → 403 if the site opts in, otherwise a hard challenge;
   - on a URL the site allowed for AI, `ai_*` ranges are only tracked.
6. A pending L0 after an earlier App timeout → local challenge.
7. Otherwise allow. Guardian and Sentinel also monitor the IP for the behavior escalation check.

A known AI user agent that step 1 does not block gets no special treatment: it continues with step 2.

## Usage

```php
use Siteinel\Core\Decision\{Context, DecisionEngine, Plan};
use Siteinel\Core\IpList\IpListUpdater;

$updater = new IpListUpdater($store, $trustedAppKeys);   // adapter's ListStore + PublicKeyResolver
$updater->apply($signedArtifactFromPushOrPull);

$decision = (new DecisionEngine(Plan::Scout))
    ->decide(new Context($ip, $userAgent, requestUri: $uri, aiDisallowedPaths: ['/'], aiAllowedPaths: ['/blog/']), $updater->current());
```

## Support

- Help with your site or account: [help@siteinel.app](mailto:help@siteinel.app)
- A bug or an idea: [open an issue](https://github.com/Siteinel/siteinel-core/issues). Leave out IP addresses, keys and setup codes.
- **A security problem, or a way past the protection:** please [report it privately](https://github.com/Siteinel/siteinel-core/security/advisories/new), or write to [help@siteinel.app](mailto:help@siteinel.app) with "Security" in the subject.

## Contribute

Make a `bug/…` or `feature/…` branch from **`dev`** in your fork, and open a pull request into `dev`. Setup and rules: [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## License

[GPL-2.0-or-later](LICENSE.txt). A service by [Excellent InGenuity LLC](https://excellentingenuity.com).
