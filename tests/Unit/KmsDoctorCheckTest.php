<?php

declare(strict_types=1);

use Aws\CommandInterface;
use Aws\Exception\AwsException;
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

const SIGNING_ARN = 'arn:aws:kms:us-east-1:111122223333:key/sign-1';
const KEK_ARN = 'arn:aws:kms:us-east-1:111122223333:key/kek-1';

/**
 * Binds a KmsClient that answers DescribeKey with the given responses, in order,
 * and records the KeyId of every call.
 *
 * @param  list<Result|callable>  $responses
 * @return ArrayObject<int, string>
 */
function describeKeyAnswers(array $responses): ArrayObject
{
    $asked = new ArrayObject;
    $mock = new MockHandler($responses, function () {}, function () {});
    $client = new KmsClient([
        'region' => 'us-east-1',
        'version' => 'latest',
        'credentials' => ['key' => 'AKIAIOSFODNN7EXAMPLE', 'secret' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
        'handler' => function (CommandInterface $cmd, $request) use ($mock, $asked) {
            $asked[] = $cmd->getName().':'.$cmd['KeyId'];

            return $mock($cmd, $request);
        },
    ]);
    app()->instance(KmsClient::class, $client);

    return $asked;
}

function keyMetadata(string $usage, string $spec, string $state = 'Enabled'): Result
{
    return new Result(['KeyMetadata' => [
        'KeyId' => 'k',
        'KeyState' => $state,
        'Enabled' => $state === 'Enabled',
        'KeyUsage' => $usage,
        'KeySpec' => $spec,
    ]]);
}

function signingKey(): Result
{
    return keyMetadata('SIGN_VERIFY', 'ECC_NIST_P256');
}

function kekKey(): Result
{
    return keyMetadata('ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT');
}

function useKmsSigning(): void
{
    config(['chronicle.signing.keys' => [
        'local' => ['provider' => 'Chronicle\\Signing\\Ed25519SigningProvider', 'algorithm' => 'ed25519'],
        'kms-1' => ['provider' => AwsKmsSigningProvider::class, 'key_arn' => SIGNING_ARN],
    ]]);
}

/**
 * @param  array<string, mixed>  $extra
 */
function useKmsKek(array $extra = []): void
{
    config(['chronicle.encryption.kek' => ['provider' => KmsKeyEncryptionProvider::class, 'key' => KEK_ARN, 'id' => 'kms-kek'] + $extra]);
}

/**
 * @return list<DoctorResult>
 */
function kmsDoctor(): array
{
    return iterator_to_array(app(KmsDoctorCheck::class)->run(), false);
}

function subjectKeysTable(): void
{
    Schema::create('chronicle_subject_keys', function (Blueprint $table) {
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

function subjectKeyRow(string $id, ?string $wrapped, string $status = 'active'): void
{
    DB::table('chronicle_subject_keys')->insert([
        'id' => strtolower((string) Str::ulid()),
        'subject_type' => 'App\\Models\\User',
        'subject_id' => $id,
        'wrapped_dek' => $wrapped,
        'kek_id' => 'kms-kek',
        'status' => $status,
        'created_at' => now(),
    ]);
}

it('is grouped under AWS KMS', function () {
    expect(app(KmsDoctorCheck::class)->group())->toBe('AWS KMS');
});

it('reports nothing when no KMS key is configured', function () {
    config(['chronicle.encryption.kek' => ['provider' => 'Chronicle\\Encryption\\LocalKeyEncryptionProvider', 'key' => 'x']]);
    $asked = describeKeyAnswers([]);

    expect(kmsDoctor())->toBe([])
        ->and($asked->getArrayCopy())->toBe([]);
});

it('passes a signing key and a KEK of the right kind', function () {
    useKmsSigning();
    useKmsKek();
    $asked = describeKeyAnswers([signingKey(), kekKey()]);

    $results = kmsDoctor();

    expect($asked->getArrayCopy())->toBe(['DescribeKey:'.SIGNING_ARN, 'DescribeKey:'.KEK_ARN])
        ->and(array_map(fn (DoctorResult $r) => $r->status, $results))->toBe([DoctorStatus::Ok, DoctorStatus::Ok])
        ->and($results[0]->message)->toContain('kms-1')->toContain(SIGNING_ARN)
        ->and($results[1]->message)->toContain(KEK_ARN);
});

it('fails a signing key of the wrong kind', function (string $usage, string $spec) {
    useKmsSigning();
    describeKeyAnswers([keyMetadata($usage, $spec)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($usage)->toContain($spec)
        ->and($result->fix)->toContain('SIGN_VERIFY')->toContain('ECC_NIST_P256');
})->with([
    'symmetric' => ['ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT'],
    'other curve' => ['SIGN_VERIFY', 'ECC_NIST_P384'],
]);

it('fails a KEK of the wrong kind', function (string $usage, string $spec) {
    useKmsKek();
    describeKeyAnswers([keyMetadata($usage, $spec)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($usage)->toContain($spec)
        ->and($result->fix)->toContain('SYMMETRIC_DEFAULT');
})->with([
    'signing key' => ['SIGN_VERIFY', 'ECC_NIST_P256'],
    'RSA encryption key' => ['ENCRYPT_DECRYPT', 'RSA_2048'],
]);

it('fails a key that is not enabled', function (string $state) {
    useKmsKek();
    describeKeyAnswers([keyMetadata('ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT', $state)]);

    [$result] = kmsDoctor();

    expect($result->status)->toBe(DoctorStatus::Failure)
        ->and($result->message)->toContain($state)
        ->and($result->fix)->not->toBeNull();
})->with(['Disabled', 'PendingDeletion']);

it('fails a key that cannot be reached, with the AWS error code only', function () {
    useKmsSigning();
    useKmsKek();
    describeKeyAnswers([
        fn (CommandInterface $cmd) => new AwsException(
            'User: arn:aws:iam::111122223333:role/app is not authorized to perform: kms:DescribeKey',
            $cmd,
            ['code' => 'AccessDeniedException'],
        ),
        kekKey(),
    ]);

    $results = kmsDoctor();

    expect($results[0]->status)->toBe(DoctorStatus::Failure)
        ->and($results[0]->message)->toContain('AccessDeniedException')->not->toContain('role/app')
        ->and($results[0]->fix)->toContain('kms:DescribeKey')
        ->and($results[1]->status)->toBe(DoctorStatus::Ok);
});

it('warns about active subject keys not bound to their subject yet', function () {
    subjectKeysTable();
    subjectKeyRow('1', 'bGVnYWN5');
    subjectKeyRow('2', 'bGVnYWN5Mg==');
    subjectKeyRow('3', 'kms1:Ym91bmQ=');
    subjectKeyRow('4', null, 'erased');
    useKmsKek(['subject_context' => 'true']);
    describeKeyAnswers([kekKey()]);

    $results = kmsDoctor();

    expect($results)->toHaveCount(2)
        ->and($results[1]->status)->toBe(DoctorStatus::Warning)
        ->and($results[1]->message)->toContain('2 ')
        ->and($results[1]->fix)->toContain('rotate-kek');
});

it('passes when every active subject key is bound', function () {
    subjectKeysTable();
    subjectKeyRow('1', 'kms1:Ym91bmQ=');
    subjectKeyRow('2', null, 'erased');
    useKmsKek(['subject_context' => true]);
    describeKeyAnswers([kekKey()]);

    $results = kmsDoctor();

    expect($results)->toHaveCount(2)
        ->and($results[1]->status)->toBe(DoctorStatus::Ok);
});

it('does not count subject keys when binding is off or the table is missing', function (bool $table, mixed $flag) {
    if ($table) {
        subjectKeysTable();
        subjectKeyRow('1', 'bGVnYWN5');
    }
    useKmsKek(['subject_context' => $flag]);
    describeKeyAnswers([kekKey()]);

    expect(kmsDoctor())->toHaveCount(1);
})->with([
    'flag off' => [true, false],
    'flag absent' => [true, null],
    'no table' => [false, true],
]);
