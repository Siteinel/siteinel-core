<?php

namespace Siteinel\Core\Demo;

use Database\Seeders\DemoUsersSeeder;

/**
 * Shared constants for local/demo testing across App, WP plugin, and packages.
 * Values mirror App {@see DemoUsersSeeder}.
 */
final class DemoFixtures
{
    public const PASSWORD = 'password';

    public const API_SECRET = 'siteinel-demo-secret-local-only';

    public const CONNECTED_KEY_ID = 'sk_demo_connected_local';

    public const SETUP_CODE_SCOUT = '111111';

    public const SETUP_CODE_EXPIRED = '222222';

    public const SETUP_CODE_READY = '333333';

    public const HOST_SCOUT = 'scout-one.example';

    public const HOST_READY = 'ready.example';

    public const HOST_CONNECTED = 'connected.example';

    public const API_BASE_HERD = 'https://siteinel.app/api/v1';

    /**
     * @return list<string>
     */
    public static function memberEmails(): array
    {
        return [
            'free.empty@siteinel.test',
            'scout.one@siteinel.test',
            'guardian.multi@siteinel.test',
            'sentinel.heavy@siteinel.test',
            'mixed.plans@siteinel.test',
            'chargeback.case@siteinel.test',
            'handshake.ready@siteinel.test',
            'connected.plugin@siteinel.test',
        ];
    }
}
