# Changelog

All notable changes to `core` will be documented in this file.

## 1.1.1

- The license is now GPL-2.0-or-later, like the WordPress plugin.
- For everything else, see 1.1.0: this is the first public release.

## 1.1.0

Address, user agent and behavior are judged together.

- Requests by tools such as Go-http-client count together for an address, with a limit of their own (`tool_requests`, 20 per minute).
- New event `agent_mix`: three or more different tools from one address within an hour.
- `Suspicion::add(..., $watched)`: an address that the list says to watch needs one point less (`listed_points`).
- The page script may report `idle`: pages opened one after another without any touch of mouse, keyboard or screen. From `idle_pages` (8) on it counts as automation.
- A report of the page script counts for 40 minutes, not two hours.
- `BrowsingMonitor::toolName()`.
- `Robots\RobotsCheck`: what is wrong with a robots.txt, or could be better, as codes for the words of each platform. It also checks the file against the URLs the owner closed to AI bots, and those they opened to them.
- `Ip\VisitorAddress`: the visitor's address behind Cloudflare or a proxy in the server's own network, without a setting. A forwarded address from anywhere else is only a claim, unless it comes from a proxy that the owner named. `fromHeader()` reads the one header the owner chose.
- `Country\CountryFile`: the country of an address, from a file the App builds from DB-IP Lite. `VisitorCountry` prefers what Cloudflare says, or a proxy whose header the owner named.
- `Context::$country` and `$blockedCountries`: 403 for the countries an owner chose, on every plan. `Plan::hasCountryFile()` says who gets the App's country file, which works without a CDN.
- `IpList::$challengeAgents`: user agents that always get a captcha.
- `Stats\Outcome`: what became of a request. Each has exactly one, so they add up to all requests.
- `ApiClient::visits()` and `countries()`.

Lists made by an older App have no values for these: the built-in ones are used. An App that receives events needs to know `agent_mix` (Siteinel App 1.0.6).
