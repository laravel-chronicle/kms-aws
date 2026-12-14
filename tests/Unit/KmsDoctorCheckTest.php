<?php

declare(strict_types=1);

use Aws\CommandInterface;
use Aws\Exception\AwsException;
use Aws\Exception\CredentialsException;
use Aws\Kms\KmsClient;
use Aws\MockHandler;
use Aws\Result;
use Chronicle\Doctor\DoctorResult;
use Chronicle\Doctor\DoctorStatus;
use Chronicle\KmsAws\AwsKmsSigningProvider;
use Chronicle\KmsAws\KmsDoctorCheck;
use Chronicle\KmsAws\KmsKeyEncryptionProvider;
use Chronicle\KmsAws\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

uses(TestCase::class);

const KMS_DOCTOR_SIGNING_ARN = 'arn:aws:kms:us-east-1:111122223333:key/sign-1';
const KMS_DOCTOR_KEK_ARN = 'arn:aws:kms:us-east-1:111122223333:key/kek-1';

/**
 * Binds a KmsClient that answers DescribeKey with the given responses, in order,
 * and records the KeyId of every call.
 *
 * @param  list<Result|callable>  $responses
 * @return ArrayObject<int, string>
 */
function kmsDoctorAnswers(array $responses): ArrayObject
{
    $asked = new ArrayObject;
    $mock = new MockHandler($responses);
    $client = new KmsClient([
        'region' => 'us-east-1',
        'version' => 'latest',
        'retries' => 0,
        'credentials' => ['key' => 'AKIAIOSFODNN7EXAMPLE', 'secret' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
        'handler' => function (CommandInterface $cmd, $request) use ($mock, $asked) {
            $asked[] = $cmd->getName().':'.$cmd['KeyId'];

            return $mock($cmd, $request);
        },
    ]);
    app()->instance(KmsClient::class, $client);

    return $asked;
}

/**
 * @param  array<string, string>  $extra
 */
function kmsDoctorKey(string $usage, string $spec, string $state = 'Enabled', array $extra = []): Result
{
    return new Result(['KeyMetadata' => $extra + [
        'KeyId' => 'k',
        'KeyState' => $state,
        'Enabled' => $state === 'Enabled',
        'KeyUsage' => $usage,
        'KeySpec' => $spec,
    ]]);
}

function kmsDoctorSigningKey(): Result
{
    return kmsDoctorKey('SIGN_VERIFY', 'ECC_NIST_P256');
}

function kmsDoctorKekKey(): Result
{
    return kmsDoctorKey('ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT');
}

function kmsDoctorUseSigning(string $provider = AwsKmsSigningProvider::class): void
{
    config([
        'chronicle.signing.active' => 'kms-1',
        'chronicle.signing.keys' => [
            'local' => ['provider' => 'Chronicle\\Signing\\Ed25519SigningProvider', 'algorithm' => 'ed25519'],
            'kms-1' => ['provider' => $provider, 'key_arn' => KMS_DOCTOR_SIGNING_ARN],
        ],
    ]);
}

/**
 * @param  array<string, mixed>  $extra
 */
function kmsDoctorUseKek(array $extra = [], bool $enabled = true): void
{
    config([
        'chronicle.encryption.enabled' => $enabled,
        'chronicle.encryption.kek' => ['provider' => KmsKeyEncryptionProvider::class, 'key' => KMS_DOCTOR_KEK_ARN, 'id' => 'kms-kek'] + $extra,
    ]);
}

/**
 * @return list<DoctorResult>
 */
function kmsDoctor(): array
{
    return iterator_to_array(app(KmsDoctorCheck::class)->run(), false);
}

function kmsDoctorTable(string $name = 'chronicle_subject_keys'): void
{
    Schema::create($name, function (Blueprint $table) {
        $table->ulid('id')->primary();
        $table->string('subject_type');
        $table->string('subject_id');
        $table->text('wrapped_dek')->nullable();
        $table->string('kek_id');
        $table->string('status')->default('active');
        $table->timestamp('created_at')->nullable();
        $table->timestamp('erased_at')->nullable();
    });
}

function kmsDoctorRow(string $id, ?string $wrapped, string $status = 'active', string $table = 'chronicle_subject_keys'): void
{
    DB::table($table)->insert([
        'id' => strtolower((string) Str::ulid()),
        'subject_type' => 'App\\Models\\User',
        'subject_id' => $id,
        'wrapped_dek' => $wrapped,
        'kek_id' => 'kms-kek',
        'status' => $status,
        'created_at' => now(),
    ]);
}

/**
 * @param  list<DoctorResult>  $results
 * @return list<DoctorStatus>
 */
function kmsDoctorStatuses(array $results): array
{
    return array_map(fn (DoctorResult $r) => $r->status, $results);
}

it('is grouped under AWS KMS', function () {
    expect(app(KmsDoctorCheck::class)->group())->toBe('AWS KMS');
});

it('reports nothing when no KMS key is configured', function () {
    config(['chronicle.encryption.kek' => ['provider' => 'Chronicle\\Encryption\\LocalKeyEncryptionProvider', 'key' => 'x']]);
    $asked = kmsDoctorAnswers([]);

    expect(kmsDoctor())->toBe([])
        ->and($asked->getArrayCopy())->toBe([]);
});

it('does not build the KMS client when no KMS key is configured', function () {
    app()->bind(KmsClient::class, fn () => throw new InvalidArgumentException('Missing required client configuration options: region'));

    expect(kmsDoctor())->toBe([]);
});

it('fails a key when the KMS client cannot be built, and goes on', function () {
    kmsDoctorUseSigning();
    kmsDoctorUseKek();
    app()->bind(KmsClient::class, fn () => throw new InvalidArgumentException('Missing required client configuration options: region'));

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Failure, DoctorStatus::Failure])
        ->and($results[0]->fix)->toContain('AWS_DEFAULT_REGION');
});

it('names the timeouts in the fix when a bad timeout stops the client', function () {
    kmsDoctorUseSigning();
    config()->set('chronicle-kms.timeout', 'five');

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Failure])
        ->and($results[0]->fix)->toContain('CHRONICLE_KMS_TIMEOUT');
});

it('passes the active signing key and a KEK of the right kind', function () {
    kmsDoctorUseSigning();
    kmsDoctorUseKek();
    $asked = kmsDoctorAnswers([kmsDoctorSigningKey(), kmsDoctorKekKey()]);

    $results = kmsDoctor();

    expect($asked->getArrayCopy())->toBe(['DescribeKey:'.KMS_DOCTOR_SIGNING_ARN, 'DescribeKey:'.KMS_DOCTOR_KEK_ARN])
        ->and(kmsDoctorStatuses($results))->toBe([DoctorStatus::Ok, DoctorStatus::Ok])
        ->and($results[0]->message)->toContain('kms-1')->toContain(KMS_DOCTOR_SIGNING_ARN)
        ->and($results[1]->message)->toContain(KMS_DOCTOR_KEK_ARN);
});

it('warns when the KEK is an alias, and names the key it points to', function (string $alias) {
    kmsDoctorUseKek();
    config(['chronicle.encryption.kek.key' => $alias]);
    kmsDoctorAnswers([kmsDoctorKey('ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT', extra: ['Arn' => KMS_DOCTOR_KEK_ARN])]);

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Ok, DoctorStatus::Warning])
        ->and($results[1]->message)->toContain($alias)->toContain(KMS_DOCTOR_KEK_ARN)
        ->and($results[1]->fix)->toContain(KMS_DOCTOR_KEK_ARN)->toContain('rotate-kek');
})->with([
    'alias name' => ['alias/chronicle-kek'],
    'alias ARN' => ['arn:aws:kms:us-east-1:111122223333:alias/chronicle-kek'],
]);

it('warns when the active signing key is an alias', function () {
    kmsDoctorUseSigning();
    config(['chronicle.signing.keys.kms-1.key_arn' => 'alias/chronicle-signing']);
    kmsDoctorAnswers([kmsDoctorKey('SIGN_VERIFY', 'ECC_NIST_P256', extra: ['Arn' => KMS_DOCTOR_SIGNING_ARN])]);

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Ok, DoctorStatus::Warning])
        ->and($results[1]->message)->toContain('alias/chronicle-signing')->toContain(KMS_DOCTOR_SIGNING_ARN)
        ->and($results[1]->fix)->toContain(KMS_DOCTOR_SIGNING_ARN)->toContain('public key');
});

it('does not warn about an alias that cannot be reached, only fails it', function () {
    kmsDoctorUseKek();
    config(['chronicle.encryption.kek.key' => 'alias/missing']);
    kmsDoctorAnswers([fn (CommandInterface $cmd) => new AwsException('not found', $cmd, ['code' => 'NotFoundException'])]);

    expect(kmsDoctorStatuses(kmsDoctor()))->toBe([DoctorStatus::Failure]);
});

it('does not take a key id or key ARN that mentions an alias for an alias', function () {
    kmsDoctorUseKek();
    config(['chronicle.encryption.kek.key' => 'arn:aws:kms:us-east-1:111122223333:key/alias-like-0000']);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    expect(kmsDoctorStatuses(kmsDoctor()))->toBe([DoctorStatus::Ok]);
});

it('checks a subclass of the providers, and a class name with a leading backslash', function (string $provider) {
    kmsDoctorUseSigning($provider);
    $asked = kmsDoctorAnswers([kmsDoctorSigningKey()]);

    expect(kmsDoctorStatuses(kmsDoctor()))->toBe([DoctorStatus::Ok])
        ->and($asked->getArrayCopy())->toHaveCount(1);
})->with([
    'subclass' => [KmsDoctorSigningSubclass::class],
    'leading backslash' => ['\\'.AwsKmsSigningProvider::class],
]);

it('skips a signing key that is not active, without calling KMS', function () {
    kmsDoctorUseSigning();
    config(['chronicle.signing.active' => 'local']);
    $asked = kmsDoctorAnswers([]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Skipped)
        ->and($result->message)->toContain('kms-1')->toContain('not active')
        ->and($asked->getArrayCopy())->toBe([]);
});

it('skips a KMS signing key without a key ARN', function () {
    config([
        'chronicle.signing.active' => 'kms-1',
        'chronicle.signing.keys' => ['kms-1' => ['provider' => AwsKmsSigningProvider::class]],
    ]);
    $asked = kmsDoctorAnswers([]);

    expect(kmsDoctor())->toBe([])
        ->and($asked->getArrayCopy())->toBe([]);
});

it('fails a signing key of the wrong kind', function (string $usage, string $spec) {
    kmsDoctorUseSigning();
    kmsDoctorAnswers([kmsDoctorKey($usage, $spec)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($usage)->toContain($spec)
        ->and($result->fix)->toContain('SIGN_VERIFY')->toContain('ECC_NIST_P256');
})->with([
    'symmetric' => ['ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT'],
    'other curve' => ['SIGN_VERIFY', 'ECC_NIST_P384'],
]);

it('fails a KEK of the wrong kind', function (string $usage, string $spec) {
    kmsDoctorUseKek();
    kmsDoctorAnswers([kmsDoctorKey($usage, $spec)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($usage)->toContain($spec)
        ->and($result->fix)->toContain('SYMMETRIC_DEFAULT');
})->with([
    'signing key' => ['SIGN_VERIFY', 'ECC_NIST_P256'],
    'RSA encryption key' => ['ENCRYPT_DECRYPT', 'RSA_2048'],
]);

it('reads the key spec of an SDK that only knows CustomerMasterKeySpec', function () {
    kmsDoctorUseKek();
    kmsDoctorAnswers([new Result(['KeyMetadata' => [
        'KeyState' => 'Enabled',
        'KeyUsage' => 'ENCRYPT_DECRYPT',
        'CustomerMasterKeySpec' => 'SYMMETRIC_DEFAULT',
    ]])]);

    expect(kmsDoctorStatuses(kmsDoctor()))->toBe([DoctorStatus::Ok]);
});

it('fails a key that is not enabled, with a fix for its state', function (string $state, string $fix) {
    kmsDoctorUseKek();
    kmsDoctorAnswers([kmsDoctorKey('ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT', $state)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($state)
        ->and($result->fix)->toContain($fix);
})->with([
    ['Disabled', 'Enable the key'],
    ['PendingDeletion', 'Cancel the deletion'],
    ['Unavailable', 'custom key store'],
    ['PendingImport', 'Import its key material'],
    ['Updating', 'again in a few minutes'],
]);

it('fails a key that cannot be reached, with the AWS error code only', function () {
    kmsDoctorUseSigning();
    kmsDoctorUseKek();
    kmsDoctorAnswers([
        fn (CommandInterface $cmd) => new AwsException(
            'User: arn:aws:iam::111122223333:role/app is not authorized to perform: kms:DescribeKey',
            $cmd,
            ['code' => 'AccessDeniedException'],
        ),
        kmsDoctorKekKey(),
    ]);

    $results = kmsDoctor();

    expect($results[0]->status)->toBe(DoctorStatus::Failure)
        ->and($results[0]->message)->toContain('AccessDeniedException')->not->toContain('role/app')
        ->and($results[0]->fix)->toContain('kms:DescribeKey')
        ->and($results[1]->status)->toBe(DoctorStatus::Ok);
});

it('names a connection error when AWS sends no error code', function () {
    kmsDoctorUseKek();
    kmsDoctorAnswers([
        fn (CommandInterface $cmd) => new AwsException('cURL error 6: Could not resolve host', $cmd, ['connection_error' => true]),
    ]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain('connection error')->not->toContain('cURL');
});

it('fails cleanly when no AWS credentials are found', function () {
    kmsDoctorUseKek();
    kmsDoctorAnswers([
        fn () => new CredentialsException('Error retrieving credentials for arn:aws:iam::111122223333:role/app'),
    ]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain('no AWS credentials')->not->toContain('role/app');
});

it('does not check the KEK while encryption is off and no subject key is stored', function (bool $table) {
    if ($table) {
        kmsDoctorTable();
    }
    kmsDoctorUseKek(enabled: false);
    $asked = kmsDoctorAnswers([]);

    expect(kmsDoctor())->toBe([])
        ->and($asked->getArrayCopy())->toBe([]);
})->with(['empty table' => [true], 'no table' => [false]]);

it('checks the KEK while encryption is off and subject keys are stored', function () {
    kmsDoctorTable();
    kmsDoctorRow('1', 'bGVnYWN5');
    kmsDoctorUseKek(enabled: false);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    expect(kmsDoctorStatuses(kmsDoctor()))->toBe([DoctorStatus::Ok]);
});

it('skips the KEK while encryption is off and the database cannot be read', function () {
    config(['chronicle.connection' => 'missing']);
    kmsDoctorUseKek(enabled: false);
    kmsDoctorAnswers([]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Skipped);
});

it('warns about active subject keys not bound to their subject yet', function () {
    kmsDoctorTable();
    kmsDoctorRow('1', 'bGVnYWN5');
    kmsDoctorRow('2', 'bGVnYWN5Mg==');
    kmsDoctorRow('3', 'kms1:Ym91bmQ=');
    kmsDoctorRow('4', null, 'erased');
    // Not active, even with a value: not counted.
    kmsDoctorRow('5', 'bGVnYWN5Mw==', 'erased');
    kmsDoctorUseKek(['subject_context' => 'true']);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    $results = kmsDoctor();

    expect($results)->toHaveCount(2)
        ->and($results[1]->status)->toBe(DoctorStatus::Warning)
        ->and($results[1]->message)->toStartWith('2 ')
        ->and($results[1]->fix)->toContain('rotate-kek');
});

it('counts subject keys in the configured table', function () {
    config(['chronicle.tables.subject_keys' => 'custom_subject_keys']);
    kmsDoctorTable('custom_subject_keys');
    kmsDoctorRow('1', 'bGVnYWN5', table: 'custom_subject_keys');
    kmsDoctorUseKek(['subject_context' => true]);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    $results = kmsDoctor();

    expect($results[1]->status)->toBe(DoctorStatus::Warning)
        ->and($results[1]->message)->toStartWith('1 active subject key is');
});

it('passes when every active subject key is bound', function () {
    kmsDoctorTable();
    kmsDoctorRow('1', 'kms1:Ym91bmQ=');
    kmsDoctorRow('2', null, 'erased');
    kmsDoctorUseKek(['subject_context' => true]);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Ok, DoctorStatus::Ok]);
});

it('skips the count when the subject keys cannot be read', function (string $case) {
    if ($case === 'database down') {
        config(['chronicle.connection' => 'missing']);
    }
    kmsDoctorUseKek(['subject_context' => true]);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    $results = kmsDoctor();

    expect(kmsDoctorStatuses($results))->toBe([DoctorStatus::Ok, DoctorStatus::Skipped]);
})->with(['no table', 'database down']);

it('does not count subject keys when binding is off', function (mixed $flag) {
    kmsDoctorTable();
    kmsDoctorRow('1', 'bGVnYWN5');
    kmsDoctorUseKek(['subject_context' => $flag]);
    kmsDoctorAnswers([kmsDoctorKekKey()]);

    expect(kmsDoctor())->toHaveCount(1);
})->with(['off' => [false], 'absent' => [null], 'typo' => ['ture']]);

class KmsDoctorSigningSubclass extends AwsKmsSigningProvider {}
