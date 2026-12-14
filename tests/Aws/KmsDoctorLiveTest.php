<?php

declare(strict_types=1);

use Aws\Kms\KmsClient;
use Chronicle\Doctor\DoctorResult;
use Chronicle\Doctor\DoctorStatus;
use Chronicle\KmsAws\AwsKmsSigningProvider;
use Chronicle\KmsAws\KmsDoctorCheck;
use Chronicle\KmsAws\KmsKeyEncryptionProvider;
use Chronicle\KmsAws\Tests\TestCase;

// Real-AWS tier for the doctor check: DescribeKey on the same pre-existing,
// operator-supplied test keys as KmsLiveTest. Reads only, creates nothing.
// Skips unless KMS_AWS_TESTS=1 (see CONTRIBUTING.md).

uses(TestCase::class);

/**
 * The test key ARNs, with a real KmsClient bound. Skips when the tier is off.
 *
 * @return array{signing: string, encryption: string}
 */
function kmsDoctorLiveKeys(): array
{
    $value = fn (string $name): ?string => ($v = getenv($name)) === false || $v === '' ? null : $v;

    if ($value('KMS_AWS_TESTS') !== '1') {
        test()->markTestSkipped('AWS live tier skipped: set KMS_AWS_TESTS=1 and the KMS_TEST_* key env vars to run (see CONTRIBUTING.md).');
    }

    $missing = array_values(array_filter(
        ['AWS_DEFAULT_REGION', 'KMS_TEST_SIGNING_KEY_ARN', 'KMS_TEST_ENCRYPTION_KEY_ARN'],
        fn (string $name) => $value($name) === null,
    ));

    if ($missing !== []) {
        throw new RuntimeException('KMS_AWS_TESTS=1 but required env vars are missing: '.implode(', ', $missing).'.');
    }

    app()->instance(KmsClient::class, new KmsClient(['region' => (string) $value('AWS_DEFAULT_REGION'), 'version' => 'latest']));

    return [
        'signing' => (string) $value('KMS_TEST_SIGNING_KEY_ARN'),
        'encryption' => (string) $value('KMS_TEST_ENCRYPTION_KEY_ARN'),
    ];
}

it('passes the real signing key and KEK', function () {
    $keys = kmsDoctorLiveKeys();
    config([
        'chronicle.signing.active' => 'kms-live',
        'chronicle.signing.keys' => ['kms-live' => ['provider' => AwsKmsSigningProvider::class, 'key_arn' => $keys['signing']]],
        'chronicle.encryption.enabled' => true,
        'chronicle.encryption.kek' => ['provider' => KmsKeyEncryptionProvider::class, 'key' => $keys['encryption']],
    ]);

    $results = iterator_to_array(app(KmsDoctorCheck::class)->run(), false);

    expect(array_map(fn (DoctorResult $r) => $r->status, $results))->toBe([DoctorStatus::Ok, DoctorStatus::Ok]);
})->group('aws');

it('fails the signing key when it is used as the KEK', function () {
    $keys = kmsDoctorLiveKeys();
    config([
        'chronicle.signing.keys' => [],
        'chronicle.encryption.enabled' => true,
        'chronicle.encryption.kek' => ['provider' => KmsKeyEncryptionProvider::class, 'key' => $keys['signing']],
    ]);

    [$result] = iterator_to_array(app(KmsDoctorCheck::class)->run(), false);

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain('SIGN_VERIFY');
})->group('aws');
