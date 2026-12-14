<?php

declare(strict_types=1);

namespace Chronicle\KmsAws;

use Aws\Exception\AwsException;
use Aws\Exception\CredentialsException;
use Aws\Kms\KmsClient;
use Chronicle\Contracts\SubjectBoundKeyEncryptionProvider;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * KMS-backed KEK provider for Chronicle crypto-shredding. Wraps/unwraps per-subject
 * DEKs through AWS KMS Encrypt/Decrypt, so the KEK never leaves the HSM. Reads the
 * same config shape as the local provider (`key` = KMS key ARN/ID, `id` = kekId
 * recorded per subject key), and is resolved by KeyEncryptionManager::providerFor()
 * via the container's makeWith (the KmsClient is auto-injected).
 *
 * Config keys:
 *   key - KMS key ARN or id used for Encrypt/Decrypt (required)
 *   id  - Chronicle kekId stored in subject_keys.kek_id (optional, defaults to the key)
 *   subject_context - bool (or "1"/"true"/"on"/"yes"), default false. When true, wrapFor() binds each wrapped DEK
 *       to its subject via a KMS EncryptionContext and stores it as `kms1:` + base64.
 *       Unwrapping never reads this flag: `kms1:` values use the context, others do not.
 *
 * Required IAM actions on the KEK: kms:Encrypt, kms:Decrypt.
 */
final class KmsKeyEncryptionProvider implements SubjectBoundKeyEncryptionProvider
{
    private const BOUND_PREFIX = 'kms1:';

    protected string $keyId;

    protected bool $subjectContext;

    protected string $kekId;

    protected KmsClient $kms;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(array $config, KmsClient $client)
    {
        $key = $config['key'] ?? null;

        if (! is_string($key) || $key === '') {
            throw new InvalidArgumentException(
                'Missing key for KmsKeyEncryptionProvider - provide the KMS key ARN or id.'
            );
        }

        $this->keyId = $key;

        $id = $config['id'] ?? null;
        $this->kekId = is_string($id) && $id !== '' ? $id : $key;

        $this->subjectContext = filter_var($config['subject_context'] ?? false, FILTER_VALIDATE_BOOLEAN);

        $this->kms = $client;
    }

    public function wrap(#[\SensitiveParameter] string $dek): string
    {
        return base64_encode($this->encrypt($dek, null));
    }

    /**
     * Wrap a DEK bound to its subject. With `subject_context` on, KMS Encrypt gets an
     * EncryptionContext and the result is stored as `kms1:` + base64; with it off
     * this is identical to wrap().
     */
    public function wrapFor(#[\SensitiveParameter] string $dek, string $subjectType, string $subjectId): string
    {
        if (! $this->subjectContext) {
            return $this->wrap($dek);
        }

        $context = $this->context($subjectType, $subjectId);

        return self::BOUND_PREFIX.base64_encode($this->encrypt($dek, $context));
    }

    /**
     * Unwrap a wrapped DEK back to its plaintext bytes via KMS Decrypt.
     *
     * SECURITY - the returned string is live plaintext key material. Its lifetime
     * is the caller's responsibility: it cannot be scrubbed here because it is the
     * return value the caller needs. The caller MUST NOT log, persist, serialize,
     * var_dump, or otherwise copy it, and SHOULD zero it (e.g. sodium_memzero()
     * where available) as soon as the DEK has been used. Nothing inside this
     * method retains plaintext beyond return - the only sensitive intermediates
     * are the SDK Result (owned by the AWS SDK) and this return value.
     */
    public function unwrap(string $wrapped): string
    {
        if (str_starts_with($wrapped, self::BOUND_PREFIX)) {
            throw new InvalidArgumentException(
                'Wrapped DEK is bound to its subject (kms1:); use unwrapFor() to unwrap it.'
            );
        }

        return $this->decrypt($this->decode($wrapped), null);
    }

    /**
     * Unwrap a DEK for a subject. `kms1:` values are decrypted with the subject's
     * EncryptionContext, anything else is legacy and decrypted without one. The
     * `subject_context` flag is never read here. The same SECURITY note as
     * unwrap() applies to the returned plaintext.
     */
    public function unwrapFor(string $wrapped, string $subjectType, string $subjectId): string
    {
        if (! str_starts_with($wrapped, self::BOUND_PREFIX)) {
            return $this->decrypt($this->decode($wrapped), null);
        }

        $blob = $this->decode(substr($wrapped, strlen(self::BOUND_PREFIX)));

        return $this->decrypt($blob, $this->context($subjectType, $subjectId));
    }

    public function kekId(): string
    {
        return $this->kekId;
    }

    /**
     * @return array<string, string>
     */
    private function context(string $subjectType, string $subjectId): array
    {
        foreach (['type' => $subjectType, 'id' => $subjectId] as $name => $value) {
            if ($value === '' || ! mb_check_encoding($value, 'UTF-8')) {
                throw new InvalidArgumentException("Subject $name must be a non-empty valid UTF-8 string.");
            }
        }

        return [
            'chronicle:purpose' => 'subject-dek',
            'chronicle:subject_type' => $subjectType,
            'chronicle:subject_id' => $subjectId,
        ];
    }

    private function decode(string $base64): string
    {
        $blob = base64_decode($base64, true);

        if ($blob === false) {
            throw new InvalidArgumentException('Wrapped DEK is not valid base64.');
        }

        return $blob;
    }

    /**
     * @param  array<string, string>|null  $context
     */
    private function encrypt(#[\SensitiveParameter] string $dek, ?array $context): string
    {
        $params = ['KeyId' => $this->keyId, 'Plaintext' => $dek];

        if ($context !== null) {
            $params['EncryptionContext'] = $context;
        }

        try {
            $result = $this->kms->encrypt($params);
        } catch (AwsException $e) {
            throw $this->sanitizeKmsException('Encrypt', $e);
        } catch (Throwable $e) {
            throw $this->sanitizeClientFailure('Encrypt', $e);
        }

        $blob = $result->get('CiphertextBlob');

        if (! is_string($blob)) {
            throw new RuntimeException('KMS Encrypt did not return a CiphertextBlob.');
        }

        return $blob;
    }

    /**
     * @param  array<string, string>|null  $context
     */
    private function decrypt(string $blob, ?array $context): string
    {
        $params = ['KeyId' => $this->keyId, 'CiphertextBlob' => $blob];

        if ($context !== null) {
            $params['EncryptionContext'] = $context;
        }

        try {
            $result = $this->kms->decrypt($params);
        } catch (AwsException $e) {
            throw $this->sanitizeKmsException('Decrypt', $e);
        } catch (Throwable $e) {
            throw $this->sanitizeClientFailure('Decrypt', $e);
        }

        $plaintext = $result->get('Plaintext');

        if (! is_string($plaintext)) {
            throw new RuntimeException('KMS Decrypt did not return a Plaintext value.');
        }

        return $plaintext;
    }

    /**
     * Rethrow an AWS SDK failure as a sanitized RuntimeException.
     *
     * SECURITY - the original AwsException retains the KMS command via getCommand(),
     * which for Encrypt still holds the plaintext DEK. We therefore do NOT chain it
     * as $previous: that would keep the plaintext reachable through getPrevious().
     * Only the operation name and the AWS error code (safe, non-sensitive metadata)
     * are preserved.
     */
    protected function sanitizeKmsException(string $operation, #[\SensitiveParameter] AwsException $e): RuntimeException
    {
        $code = $e->getAwsErrorCode();
        $suffix = is_string($code) && $code !== '' ? " ($code)" : '';

        return new RuntimeException("KMS $operation failed$suffix.");
    }

    /**
     * Rethrow any other failure of the SDK call - missing credentials, an
     * endpoint that can't be resolved, a client-side validation error - as a
     * sanitized RuntimeException, with only its class name.
     *
     * SECURITY - such an exception is created inside the SDK, so its trace holds
     * the request params (for Encrypt, the plaintext DEK), and a
     * CredentialsException message can name the IAM role. It is not chained.
     */
    private function sanitizeClientFailure(string $operation, #[\SensitiveParameter] Throwable $e): RuntimeException
    {
        $reason = $e instanceof CredentialsException ? 'no AWS credentials' : (new \ReflectionClass($e))->getShortName();

        return new RuntimeException("KMS $operation failed ($reason).");
    }
}
