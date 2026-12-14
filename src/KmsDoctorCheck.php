<?php

declare(strict_types=1);

namespace Chronicle\KmsAws;

use Aws\Exception\AwsException;
use Aws\Exception\CredentialsException;
use Aws\Kms\KmsClient;
use Chronicle\Contracts\DoctorCheck;
use Chronicle\Doctor\DoctorResult;
use Chronicle\Encryption\SubjectKey;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Config;
use Throwable;

/**
 * The checks of `chronicle:doctor` for the KMS keys this package uses.
 *
 * For the active signing key on AwsKmsSigningProvider and for a KEK on
 * KmsKeyEncryptionProvider, one DescribeKey call: the key can be reached with
 * the current credentials, it is enabled, and it is of the kind the provider
 * needs. With `subject_context` on, it also counts the active subject keys
 * that are not bound to their subject yet. It changes nothing.
 *
 * The KmsClient is built only once a KMS key is found, so a broken client
 * config does not stop the doctor of an application that does not use KMS.
 *
 * IAM: kms:DescribeKey on each key.
 */
final class KmsDoctorCheck implements DoctorCheck
{
    private ?KmsClient $kms = null;

    public function __construct(
        private readonly Container $container,
    ) {
        //
    }

    public function group(): string
    {
        return 'AWS KMS';
    }

    public function run(): iterable
    {
        yield from $this->signingKeys();
        yield from $this->kek();
    }

    /**
     * @return iterable<DoctorResult>
     */
    private function signingKeys(): iterable
    {
        /** @var mixed $keys */
        $keys = Config::get('chronicle.signing.keys', []);
        /** @var mixed $active */
        $active = Config::get('chronicle.signing.active');

        foreach (is_array($keys) ? $keys : [] as $id => $key) {
            if (! is_array($key) || ! self::uses($key, AwsKmsSigningProvider::class)) {
                continue;
            }

            $arn = $key['key_arn'] ?? null;

            if (! is_string($arn) || $arn === '') {
                continue;
            }

            if ((string) $id !== $active) {
                // It only verifies, from its cached public key: no KMS call.
                yield DoctorResult::skipped("Signing key $id ($arn): not active, it verifies with its cached public key");

                continue;
            }

            yield $this->describe("Signing key $id ($arn)", $arn, 'SIGN_VERIFY', 'ECC_NIST_P256');
        }
    }

    /**
     * @return iterable<DoctorResult>
     */
    private function kek(): iterable
    {
        /** @var mixed $kek */
        $kek = Config::get('chronicle.encryption.kek');

        if (! is_array($kek) || ! self::uses($kek, KmsKeyEncryptionProvider::class)) {
            return;
        }

        $key = $kek['key'] ?? null;

        if (! is_string($key) || $key === '') {
            return;
        }

        if (! Config::boolean('chronicle.encryption.enabled', false)) {
            // Off: the KEK matters only while subject keys are stored under it.
            try {
                $stored = $this->subjectKeys()?->exists() ?? false;
            } catch (Throwable) {
                yield DoctorResult::skipped("KEK ($key): not checked, because the subject keys could not be read");

                return;
            }

            if (! $stored) {
                return;
            }
        }

        yield $this->describe("KEK ($key)", $key, 'ENCRYPT_DECRYPT', 'SYMMETRIC_DEFAULT');

        if (filter_var($kek['subject_context'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            yield $this->unbound();
        }
    }

    private function describe(string $label, string $key, string $usage, string $spec): DoctorResult
    {
        try {
            $this->kms ??= $this->container->make(KmsClient::class);
        } catch (Throwable $e) {
            return DoctorResult::failure(
                "$label: the KMS client could not be built (".$e::class.')',
                'Check the chronicle-kms config: region (AWS_DEFAULT_REGION), version, endpoint, and the timeouts (CHRONICLE_KMS_CONNECT_TIMEOUT, CHRONICLE_KMS_TIMEOUT).',
            );
        }

        try {
            $result = $this->kms->describeKey(['KeyId' => $key]);
        } catch (CredentialsException) {
            // Its message can name a role: leave it out.
            return DoctorResult::failure(
                "$label can't be reached: no AWS credentials were found",
                'Give the application credentials through the AWS credential chain: environment, profile or IAM role.',
            );
        } catch (AwsException $e) {
            // Only the error code: AWS messages can name the IAM principal.
            $code = $e->getAwsErrorCode() ?? ($e->isConnectionError() ? 'connection error' : 'unknown error');

            return DoctorResult::failure(
                "$label can't be reached ($code)",
                'Check the key ARN or id, the region, and that the IAM principal may call kms:DescribeKey on it.',
            );
        }

        /** @var mixed $metadata */
        $metadata = $result['KeyMetadata'] ?? null;
        $metadata = is_array($metadata) ? $metadata : [];
        $state = self::text($metadata, 'KeyState');
        $keyUsage = self::text($metadata, 'KeyUsage');
        // KeySpec replaced CustomerMasterKeySpec; older SDKs only know the latter.
        $keySpec = self::text($metadata, 'KeySpec', self::text($metadata, 'CustomerMasterKeySpec'));

        if ($state !== 'Enabled') {
            return DoctorResult::failure("$label is not enabled: its state is $state", match ($state) {
                'PendingDeletion', 'PendingReplicaDeletion' => 'Cancel the deletion in KMS, then enable the key.',
                'Unavailable' => 'Connect its custom key store in KMS.',
                'PendingImport' => 'Import its key material in KMS.',
                'Creating', 'Updating' => 'KMS is still changing the key. Run the doctor again in a few minutes.',
                default => 'Enable the key in KMS, or point the config at an enabled key.',
            });
        }

        if ($keyUsage !== $usage || $keySpec !== $spec) {
            return DoctorResult::failure("$label is a $keyUsage $keySpec key", "Use a $usage key with key spec $spec.");
        }

        return DoctorResult::ok("$label is enabled and is a $usage $spec key");
    }

    private function unbound(): DoctorResult
    {
        try {
            $count = $this->subjectKeys()
                ?->where('status', 'active')
                ->whereNotNull('wrapped_dek')
                ->where('wrapped_dek', 'not like', 'kms1:%')
                ->count();
        } catch (Throwable) {
            return DoctorResult::skipped('Subject keys bound to their subject: not counted, because the database could not be read');
        }

        if ($count === null) {
            return DoctorResult::skipped('Subject keys bound to their subject: not counted, the subject keys table is missing');
        }

        if ($count === 0) {
            return DoctorResult::ok('Every active subject key is bound to its subject');
        }

        return DoctorResult::warning(
            $count === 1
                ? '1 active subject key is not bound to its subject yet'
                : "$count active subject keys are not bound to their subject yet",
            'Restart the workers, then run chronicle:encryption:rotate-kek with a new KEK id, before you deny Decrypt without the encryption context.',
        );
    }

    /**
     * A query on the subject keys, or null when their table is missing.
     *
     * @return Builder<SubjectKey>|null
     */
    private function subjectKeys(): ?Builder
    {
        $model = new SubjectKey;

        if (! $model->getConnection()->getSchemaBuilder()->hasTable($model->getTable())) {
            return null;
        }

        return SubjectKey::query();
    }

    /**
     * @param  array<mixed>  $config
     * @param  class-string  $provider
     */
    private static function uses(array $config, string $provider): bool
    {
        $class = $config['provider'] ?? null;

        return is_string($class) && is_a(ltrim($class, '\\'), $provider, true);
    }

    /**
     * @param  array<mixed>  $metadata
     */
    private static function text(array $metadata, string $key, string $default = 'unknown'): string
    {
        $value = $metadata[$key] ?? null;

        return is_string($value) && $value !== '' ? $value : $default;
    }
}
