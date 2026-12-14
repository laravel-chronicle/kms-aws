<?php

declare(strict_types=1);

use Aws\Exception\UnresolvedApiException;
use Aws\Kms\KmsClient;
use Chronicle\KmsAws\KmsAwsServiceProvider;
use Chronicle\KmsAws\KmsDoctorCheck;
use Chronicle\KmsAws\Tests\TestCase;
use Illuminate\Support\ServiceProvider;

uses(TestCase::class);

it('registers KmsClient as a singleton', function () {
    $first = app(KmsClient::class);
    $second = app(KmsClient::class);

    expect($first)->toBeInstanceOf(KmsClient::class)
        ->and($first)->toBe($second);
});

it('merges the package config with defaults for every key', function () {
    expect(config('chronicle-kms.region'))->toBe('us-east-1')
        ->and(config('chronicle-kms.version'))->toBe('latest')
        ->and(config('chronicle-kms.endpoint'))->toBeNull()
        ->and(config('chronicle-kms.connect_timeout'))->toBe(2)
        ->and(config('chronicle-kms.timeout'))->toBe(5);
});

it('builds the KmsClient with the default region', function () {
    expect(app(KmsClient::class)->getRegion())->toBe('us-east-1');
});

it('builds the KmsClient with the configured region', function () {
    config()->set('chronicle-kms.region', 'eu-west-1');

    expect(app(KmsClient::class)->getRegion())->toBe('eu-west-1');
});

it('uses the SDK-derived endpoint when none is configured', function () {
    // No 'endpoint' key is passed to the client, so the SDK derives it from the
    // region - byte-for-byte the pre-config default.
    expect((string) app(KmsClient::class)->getEndpoint())
        ->toBe('https://kms.us-east-1.amazonaws.com');
});

it('builds the KmsClient with a configured custom endpoint', function () {
    config()->set('chronicle-kms.endpoint', 'http://localhost:4566');

    expect((string) app(KmsClient::class)->getEndpoint())
        ->toBe('http://localhost:4566');
});

it('ignores an empty-string endpoint and falls back to the SDK default', function () {
    config()->set('chronicle-kms.endpoint', '');

    expect((string) app(KmsClient::class)->getEndpoint())
        ->toBe('https://kms.us-east-1.amazonaws.com');
});

it('builds the KmsClient with the latest API version by default', function () {
    // 'latest' resolves to the newest KMS API version the installed SDK ships.
    $latest = (new KmsClient(['region' => 'us-east-1', 'version' => 'latest']))
        ->getApi()->getApiVersion();

    expect(app(KmsClient::class)->getApi()->getApiVersion())->toBe($latest);
});

it('passes the configured version through to the client', function () {
    // A bogus version is rejected at construction - proof the config value
    // reaches the client rather than a hard-coded 'latest'.
    config()->set('chronicle-kms.version', '9999-99-99');

    expect(fn () => app(KmsClient::class))
        ->toThrow(UnresolvedApiException::class);
});

/**
 * The HTTP options every command of the client is sent with.
 *
 * @return array<string, mixed>
 */
function kmsHttpOptions(): array
{
    return app(KmsClient::class)->getCommand('DescribeKey', ['KeyId' => 'k'])['@http'];
}

it('builds the KmsClient with a 2 second connect and 5 second request timeout by default', function () {
    expect(kmsHttpOptions())->toBe(['connect_timeout' => 2.0, 'timeout' => 5.0]);
});

it('passes configured timeouts through, also as strings from the environment', function () {
    config()->set('chronicle-kms.connect_timeout', '0.5');
    config()->set('chronicle-kms.timeout', 10);

    expect(kmsHttpOptions())->toBe(['connect_timeout' => 0.5, 'timeout' => 10.0]);
});

it('lets 0 turn a timeout off', function () {
    config()->set('chronicle-kms.timeout', '0');

    expect(kmsHttpOptions()['timeout'])->toBe(0.0);
});

it('refuses a timeout that is not a number of seconds', function (mixed $value) {
    config()->set('chronicle-kms.timeout', $value);

    expect(fn () => app(KmsClient::class))
        ->toThrow(InvalidArgumentException::class, 'chronicle-kms.timeout');
})->with(['text' => 'five', 'negative' => -1, 'array' => [[5]]]);

it('falls back to the default timeouts for empty values', function () {
    config()->set('chronicle-kms.connect_timeout', '');
    config()->set('chronicle-kms.timeout', null);

    expect(kmsHttpOptions())->toBe(['connect_timeout' => 2.0, 'timeout' => 5.0]);
});

it('lets an app-level re-bind of KmsClient win over this provider', function () {
    // The documented escape hatch: re-binding after this provider registered
    // (the normal AppServiceProvider case) replaces the singleton entirely.
    $sentinel = new KmsClient([
        'region' => 'ap-southeast-2',
        'version' => 'latest',
        'credentials' => ['key' => 'sentinel', 'secret' => 'sentinel'],
    ]);

    app()->instance(KmsClient::class, $sentinel);

    expect(app(KmsClient::class))->toBe($sentinel);
});

it('publishes the config file under the chronicle-kms-config tag', function () {
    $paths = ServiceProvider::pathsToPublish(KmsAwsServiceProvider::class, 'chronicle-kms-config');

    expect($paths)->toHaveCount(1)
        ->and(realpath((string) array_key_first($paths)))->toBe(realpath(__DIR__.'/../../config/chronicle-kms.php'))
        ->and(array_values($paths)[0])->toBe(config_path('chronicle-kms.php'));
});

it('adds the KMS check to chronicle:doctor', function () {
    $tagged = iterator_to_array(app()->tagged('chronicle.doctor'), false);

    expect(array_map(fn (object $check) => $check::class, $tagged))
        ->toContain(KmsDoctorCheck::class);
});
