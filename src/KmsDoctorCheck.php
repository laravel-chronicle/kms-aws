<?php

declare(strict_types=1);

namespace Chronicle\KmsAws;

use Aws\Exception\AwsException;
use Aws\Kms\KmsClient;
use Chronicle\Contracts\DoctorCheck;
use Chronicle\Doctor\DoctorResult;
use Chronicle\Encryption\SubjectKey;
use Illuminate\Support\Facades\Config;

/**
 * The checks of `chronicle:doctor` for the KMS keys this package uses.
 *
 * For every signing key on AwsKmsSigningProvider and for a KEK on
 * KmsKeyEncryptionProvider, one DescribeKey call: the key can be reached with
 * the current credentials, it is enabled, and it is of the kind the provider
 * needs. With `subject_context` on, it also counts the active subject keys
 * that are not bound to their subject yet. It changes nothing.
 *
 * IAM: kms:DescribeKey on each key.
 */
final class KmsDoctorCheck implements DoctorCheck
{
    public function __construct(
        private readonly KmsClient $kms,
    ) {
        //
    }

    public function group(): string
    {
        return 'AWS KMS';
    }

    public function run(): iterable
    {
        /** @var mixed $keys */
        $keys = Config::get('chronicle.signing.keys', []);

        foreach (is_array($keys) ? $keys : [] as $id => $key) {
            if (! is_array($key) || ($key['provider'] ?? null) !== AwsKmsSigningProvider::class) {
                continue;
            }

            $arn = $key['key_arn'] ?? null;

            if (is_string($arn) && $arn !== '') {
                yield $this->describe("Signing key $id ($arn)", $arn, 'SIGN_VERIFY', 'ECC_NIST_P256');
            }
        }

        /** @var mixed $kek */
        $kek = Config::get('chronicle.encryption.kek');

        if (! is_array($kek) || ($kek['provider'] ?? null) !== KmsKeyEncryptionProvider::class) {
            return;
        }

        $key = $kek['key'] ?? null;

        if (! is_string($key) || $key === '') {
            return;
        }

        $result = $this->describe("KEK ($key)", $key, 'ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT');

        yield $result;

        if (filter_var($kek['subject_context'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            yield from $this->unbound();
        }
    }

    private function describe(string $label, string $key, string $usage, string $spec): DoctorResult
    {
        try {
            $result = $this->kms->describeKey(['KeyId' => $key]);
        } catch (AwsException $e) {
            // Only the error code: AWS messages can name the IAM principal.
            return DoctorResult::failure(
                "$label can't be reached (".($e->getAwsErrorCode() ?? 'unknown error').').',
                'Check the key ARN or id, the region, and that the IAM principal may call kms:DescribeKey on it.',
            );
        }

        /** @var array<string, mixed> $metadata */
        $metadata = is_array($result['KeyMetadata'] ?? null) ? $result['KeyMetadata'] : [];
        $state = is_string($metadata['KeyState'] ?? null) ? $metadata['KeyState'] : 'unknown';
        $keyUsage = is_string($metadata['KeyUsage'] ?? null) ? $metadata['KeyUsage'] : 'unknown';
        $keySpec = is_string($metadata['KeySpec'] ?? null) ? $metadata['KeySpec'] : 'unknown';

        if ($state !== 'Enabled') {
            return DoctorResult::failure(
                "$label is not enabled: its state is $state.",
                $state === 'PendingDeletion'
                    ? 'Cancel the deletion in KMS, then enable the key.'
                    : 'Enable the key in KMS, or point the config at an enabled key.',
            );
        }

        if ($keyUsage !== $usage || $keySpec !== $spec) {
            return DoctorResult::failure(
                "$label is a $keyUsage $keySpec key.",
                "Use a $usage key with key spec $spec.",
            );
        }

        return DoctorResult::ok("$label is enabled and is a $usage $spec key.");
    }

    /**
     * @return iterable<DoctorResult>
     */
    private function unbound(): iterable
    {
        $model = new SubjectKey;

        if (! $model->getConnection()->getSchemaBuilder()->hasTable($model->getTable())) {
            return;
        }

        $count = SubjectKey::query()
            ->where('status', 'active')
            ->whereNotNull('wrapped_dek')
            ->where('wrapped_dek', 'not like', 'kms1:%')
            ->count();

        if ($count === 0) {
            yield DoctorResult::ok('Every active subject key is bound to its subject.');

            return;
        }

        yield DoctorResult::warning(
            $count === 1
                ? '1 active subject key is not bound to its subject yet.'
                : "$count active subject keys are not bound to their subject yet.",
            'Restart the workers, then run chronicle:encryption:rotate-kek with a new KEK id, before you deny Decrypt without the encryption context.',
        );
    }
}
