<?php

use Siteinel\Core\Demo\DemoFixtures;

it('exposes stable handshake demo codes', function () {
    expect(DemoFixtures::SETUP_CODE_SCOUT)->toHaveLength(6)
        ->and(DemoFixtures::SETUP_CODE_READY)->toBe('333333')
        ->and(DemoFixtures::API_BASE_HERD)->toContain('siteinel.app');
});

it('lists siteinel.test member emails', function () {
    expect(DemoFixtures::memberEmails())->toContain('handshake.ready@siteinel.test')
        ->and(DemoFixtures::memberEmails())->toContain('connected.plugin@siteinel.test');
});
