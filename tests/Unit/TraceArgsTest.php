<?php

declare(strict_types=1);

use Aws\CommandInterface;
use Aws\Exception\AwsException;
use Aws\Exception\CredentialsException;
use Aws\Kms\KmsClient;
use Aws\MockHandler;
use Aws\Result;
use Chronicle\KmsAws\AwsKmsSigningProvider;
use Chronicle\KmsAws\KmsKeyEncryptionProvider;
use GuzzleHttp\Promise\Create;

/*
 * PHP keeps function arguments in exception traces unless
 * zend.exception_ignore_args is on, and it is off by default when no php.ini
 * sets it. A plaintext DEK must not be reachable from an exception the
 * providers throw: logs and error trackers read traces (GHSA-3pv4-95w2-273g).
 */

const TRACE_TEST_KEY = 'arn:aws:kms:us-east-1:123456789012:key/abc';
const TRACE_TEST_ROLE = 'arn:aws:iam::123456789012:role/prod-app';

beforeEach(function () {
    $this->ignoreArgs = ini_get('zend.exception_ignore_args');
    ini_set('zend.exception_ignore_args', '0');
});

afterEach(function () {
    ini_set('zend.exception_ignore_args', (string) $this->ignoreArgs);
});

/**
 * Whether $needle can be reached from $e: its message, the arguments in its
 * trace (arrays, AWS commands, and exceptions passed as arguments, followed
 * recursively), and its previous exceptions.
 */
function exceptionReaches(Throwable $e, string $needle): bool
{
    $seen = [];

    $reaches = function (mixed $value, int $depth) use (&$reaches, &$seen, $needle): bool {
        if ($depth > 12) {
            return false;
        }

        if (is_string($value)) {
            return str_contains($value, $needle);
        }

        if (is_array($value)) {
            foreach ($value as $item) {
                if ($reaches($item, $depth + 1)) {
                    return true;
                }
            }

            return false;
        }

        if (! is_object($value) || isset($seen[spl_object_id($value)])) {
            return false;
        }

        $seen[spl_object_id($value)] = true;

        if ($value instanceof CommandInterface) {
            return $reaches($value->toArray(), $depth + 1);
        }

        if ($value instanceof Throwable) {
            if (str_contains($value->getMessage(), $needle)) {
                return true;
            }

            if ($value instanceof AwsException && $value->getCommand() !== null && $reaches($value->getCommand(), $depth + 1)) {
                return true;
            }

            foreach ($value->getTrace() as $frame) {
                if ($reaches($frame['args'] ?? [], $depth + 1)) {
                    return true;
                }
            }

            return $value->getPrevious() !== null && $reaches($value->getPrevious(), $depth + 1);
        }

        return false;
    };

    return $reaches($e, 0);
}

function caughtFrom(Closure $call): Throwable
{
    try {
        $call();
    } catch (Throwable $e) {
        return $e;
    }

    throw new RuntimeException('Expected the call to throw.');
}

function traceTestClient(array $responses, mixed $credentials = null): KmsClient
{
    return new KmsClient([
        'region' => 'us-east-1',
        'version' => 'latest',
        'credentials' => $credentials ?? ['key' => 'AKIAIOSFODNN7EXAMPLE', 'secret' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
        'handler' => new MockHandler($responses),
    ]);
}

function awsFailure(): Closure
{
    return fn (CommandInterface $cmd): AwsException => new AwsException('KMS operation failed', $cmd, ['code' => 'AccessDeniedException']);
}

function noCredentials(): Closure
{
    return fn () => Create::rejectionFor(new CredentialsException(
        'Error retrieving credentials from the instance profile metadata service ('.TRACE_TEST_ROLE.')'
    ));
}

function kek(KmsClient $client, bool $subjectContext = false): KmsKeyEncryptionProvider
{
    return new KmsKeyEncryptionProvider(['key' => TRACE_TEST_KEY, 'subject_context' => $subjectContext], $client);
}

it('keeps arguments in traces while this file runs, so the checks below can fail', function () {
    $e = caughtFrom(fn () => (function (string $value) {
        throw new RuntimeException('x');
    })('VISIBLE-ARGUMENT'));

    expect(exceptionReaches($e, 'VISIBLE-ARGUMENT'))->toBeTrue();
});

it('leaves the DEK unreachable when KMS Encrypt fails', function (bool $bound) {
    $dek = random_bytes(32);
    $provider = kek(traceTestClient([awsFailure()]), $bound);

    $e = caughtFrom(fn () => $bound ? $provider->wrapFor($dek, 'App\\User', '1') : $provider->wrap($dek));

    expect($e)->toBeInstanceOf(RuntimeException::class)
        ->and(exceptionReaches($e, $dek))->toBeFalse()
        ->and($e->getTraceAsString())->not->toContain(substr($dek, 0, 15));
})->with(['wrap' => false, 'wrapFor' => true]);

it('leaves the DEK unreachable when KMS Encrypt returns no CiphertextBlob', function () {
    $dek = random_bytes(32);

    $e = caughtFrom(fn () => kek(traceTestClient([new Result([])]))->wrap($dek));

    expect(exceptionReaches($e, $dek))->toBeFalse();
});

it('leaves the DEK unreachable and sanitizes the error when no AWS credentials are found', function () {
    $dek = random_bytes(32);

    $e = caughtFrom(fn () => kek(traceTestClient([new Result(['CiphertextBlob' => 'x'])], noCredentials()))->wrap($dek));

    expect($e)->toBeInstanceOf(RuntimeException::class)
        ->and($e)->not->toBeInstanceOf(CredentialsException::class)
        ->and($e->getMessage())->toBe('KMS Encrypt failed (no AWS credentials).')
        ->and($e->getPrevious())->toBeNull()
        ->and(exceptionReaches($e, $dek))->toBeFalse();
});

it('leaves the DEK unreachable when the SDK throws something other than an AwsException', function () {
    $dek = random_bytes(32);
    $client = traceTestClient([fn (CommandInterface $cmd) => throw new InvalidArgumentException('Endpoint could not be resolved.')]);

    $e = caughtFrom(fn () => kek($client)->wrap($dek));

    expect($e)->toBeInstanceOf(RuntimeException::class)
        ->and($e->getMessage())->toBe('KMS Encrypt failed (InvalidArgumentException).')
        ->and($e->getPrevious())->toBeNull()
        ->and(exceptionReaches($e, $dek))->toBeFalse();
});

it('sanitizes a missing-credentials error on every KMS call', function (Closure $call, string $operation) {
    $e = caughtFrom($call);

    expect($e)->not->toBeInstanceOf(CredentialsException::class)
        ->and($e->getMessage())->toBe("KMS $operation failed (no AWS credentials).")
        ->and(exceptionReaches($e, TRACE_TEST_ROLE))->toBeFalse();
})->with([
    'Decrypt' => [fn () => kek(traceTestClient([new Result(['Plaintext' => 'x'])], noCredentials()))->unwrap(base64_encode('blob')), 'Decrypt'],
    'Sign' => [fn () => (new AwsKmsSigningProvider(
        ['key_arn' => TRACE_TEST_KEY, 'public_key' => 'unused'],
        traceTestClient([new Result(['Signature' => 'x'])], noCredentials()),
    ))->sign('payload'), 'Sign'],
]);

it('marks every parameter that can hold the plaintext DEK as sensitive', function (string $class, string $method, string $parameter) {
    $param = collect((new ReflectionMethod($class, $method))->getParameters())
        ->firstOrFail(fn (ReflectionParameter $p) => $p->getName() === $parameter);

    expect($param->getAttributes(SensitiveParameter::class))->toHaveCount(1);
})->with([
    [KmsKeyEncryptionProvider::class, 'wrap', 'dek'],
    [KmsKeyEncryptionProvider::class, 'wrapFor', 'dek'],
    [KmsKeyEncryptionProvider::class, 'encrypt', 'dek'],
    // The AwsException of a failed Encrypt holds the plaintext in its command.
    [KmsKeyEncryptionProvider::class, 'sanitizeKmsException', 'e'],
    // Any other exception from the SDK call has the request params in its trace.
    [KmsKeyEncryptionProvider::class, 'sanitizeClientFailure', 'e'],
]);
