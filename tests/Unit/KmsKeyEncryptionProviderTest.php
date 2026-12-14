<?php

declare(strict_types=1);

use Aws\CommandInterface;
use Aws\Exception\AwsException;
use Aws\Kms\KmsClient;
use Aws\MockHandler;
use Aws\Result;
use Chronicle\KmsAws\KmsKeyEncryptionProvider;

function makeMockKmsClientForKek(array $responses): KmsClient
{
    $mock = new MockHandler($responses);

    return new KmsClient([
        'region' => 'us-east-1',
        'version' => 'latest',
        'credentials' => ['key' => 'AKIAIOSFODNN7EXAMPLE', 'secret' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
        'handler' => $mock,
    ]);
}

/**
 * A KmsClient whose next operation fails with a realistic AwsException bound to the
 * real command - the command still carries the request params (for Encrypt, the
 * plaintext DEK), exactly as the live SDK would surface them.
 */
function kmsClientRaisingAwsExceptionForKek(string $awsErrorCode = 'AccessDeniedException'): KmsClient
{
    return makeMockKmsClientForKek([
        fn (CommandInterface $cmd): AwsException => new AwsException(
            'KMS operation failed',
            $cmd,
            ['code' => $awsErrorCode],
        ),
    ]);
}

it('kekId() returns the configured id', function () {
    $kms = makeMockKmsClientForKek([]);
    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    expect($provider->kekId())->toBe('kms-prod');
});

it('wrap() sends the DEK to KMS Encrypt and returns base64 of the CiphertextBlob', function () {
    $dek = random_bytes(32);
    $blob = 'CIPHERTEXT-BLOB-BYTES';

    $kms = makeMockKmsClientForKek([
        new Result(['CiphertextBlob' => $blob]),
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    expect($provider->wrap($dek))->toBe(base64_encode($blob));
});

it('unwrap() sends the blob to KMS Decrypt and returns the Plaintext DEK', function () {
    $dek = random_bytes(32);

    $kms = makeMockKmsClientForKek([
        new Result(['Plaintext' => $dek]),
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    expect($provider->unwrap(base64_encode('CIPHERTEXT-BLOB-BYTES')))->toBe($dek);
});

it('wrap()->unwrap() round-trips the DEK via mock KMS', function () {
    $dek = random_bytes(32);
    $blob = 'ROUND-TRIP-BLOB';

    $kms = makeMockKmsClientForKek([
        new Result(['CiphertextBlob' => $blob]),  // encrypt
        new Result(['Plaintext' => $dek]),        // decrypt
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    $wrapped = $provider->wrap($dek);

    expect($provider->unwrap($wrapped))->toBe($dek);
});

it('kekId() defaults to the KMS key when id is not configured', function () {
    $kms = makeMockKmsClientForKek([]);
    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc'],
        client: $kms,
    );

    expect($provider->kekId())->toBe('arn:aws:kms:us-east-1:123:key/abc');
});

it('kekId() falls back to the KMS key when id is an empty string', function () {
    $kms = makeMockKmsClientForKek([]);
    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => ''],
        client: $kms,
    );

    expect($provider->kekId())->toBe('arn:aws:kms:us-east-1:123:key/abc');
});

it('wrap() throws when KMS Encrypt returns no CiphertextBlob', function () {
    $kms = makeMockKmsClientForKek([
        new Result([]), // Encrypt result without a 'CiphertextBlob' key
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    $provider->wrap(random_bytes(32));
})->throws(RuntimeException::class, 'CiphertextBlob');

it('unwrap() throws when KMS Decrypt returns no Plaintext', function () {
    $kms = makeMockKmsClientForKek([
        new Result([]), // Decrypt result without a 'Plaintext' key
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    $provider->unwrap(base64_encode('CIPHERTEXT-BLOB-BYTES'));
})->throws(RuntimeException::class, 'Plaintext');

it('throws when the KMS key is an empty string', function () {
    $kms = makeMockKmsClientForKek([]);
    new KmsKeyEncryptionProvider(config: ['key' => '', 'id' => 'kms-prod'], client: $kms);
})->throws(InvalidArgumentException::class, 'key');

it('throws when the KMS key is missing from config', function () {
    $kms = makeMockKmsClientForKek([]);
    new KmsKeyEncryptionProvider(config: ['id' => 'kms-prod'], client: $kms);
})->throws(InvalidArgumentException::class, 'key');

it('throws when unwrap() receives non-base64 input', function () {
    $kms = makeMockKmsClientForKek([]);
    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    $provider->unwrap('!!!not-base64!!!');
})->throws(InvalidArgumentException::class);

// ---------------------------------------------------------------------------
// Item 2 - a KMS failure must never carry the plaintext DEK into an exception
// ---------------------------------------------------------------------------

it('wrap() sanitizes KMS failures and never leaks the plaintext DEK', function () {
    // A recognisable stand-in for the 32-byte DEK, so we can grep the exception for it.
    $dek = 'SENSITIVE-DEK-MARKER-0123456789abcdef';

    $kms = kmsClientRaisingAwsExceptionForKek();

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    try {
        $provider->wrap($dek);
        $this->fail('wrap() should have thrown on KMS failure.');
    } catch (Throwable $e) {
        // Sanitized: a plain RuntimeException, not the raw AwsException, and not
        // chained as a previous (getPrevious() on the AwsException still reaches
        // the plaintext DEK via getCommand()).
        expect($e)->toBeInstanceOf(RuntimeException::class)
            ->and($e)->not->toBeInstanceOf(AwsException::class)
            ->and($e->getPrevious())->toBeNull()
            // The DEK must appear in none of the exception's string forms.
            ->and($e->getMessage())->not->toContain($dek)
            ->and($e->getTraceAsString())->not->toContain($dek)
            ->and((string) $e)->not->toContain($dek)
            // Safe metadata is preserved for debuggability.
            ->and($e->getMessage())->toContain('Encrypt')
            ->and($e->getMessage())->toContain('AccessDeniedException');
    }
});

it('unwrap() sanitizes KMS failures without propagating raw AWS context', function () {
    $wrapped = base64_encode('CIPHERTEXT-BLOB-BYTES');

    $kms = kmsClientRaisingAwsExceptionForKek('KMSInvalidStateException');

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    try {
        $provider->unwrap($wrapped);
        $this->fail('unwrap() should have thrown on KMS failure.');
    } catch (Throwable $e) {
        expect($e)->toBeInstanceOf(RuntimeException::class)
            ->and($e)->not->toBeInstanceOf(AwsException::class)
            ->and($e->getPrevious())->toBeNull()
            ->and($e->getMessage())->toContain('Decrypt')
            ->and($e->getMessage())->toContain('KMSInvalidStateException');
    }
});

// ---------------------------------------------------------------------------
// Item 4 - a corrupted wrapped DEK is rejected, never silently unwrapped
// ---------------------------------------------------------------------------

it('unwrap() rejects a corrupted wrapped DEK instead of passing garbage downstream', function () {
    $dek = random_bytes(32);
    $blob = 'ROUND-TRIP-BLOB';

    $kms = makeMockKmsClientForKek([
        new Result(['CiphertextBlob' => $blob]), // encrypt
    ]);

    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod'],
        client: $kms,
    );

    $wrapped = $provider->wrap($dek);

    // Corrupt one character with a byte outside the base64 alphabet.
    $corrupted = '@'.substr($wrapped, 1);

    // No Decrypt response is queued: a valid corrupted-but-decodable value would
    // reach KMS, but this one must be rejected by the base64 guard first.
    expect(fn () => $provider->unwrap($corrupted))
        ->toThrow(InvalidArgumentException::class);
});

// ---------------------------------------------------------------------------
// Subject-bound wrapping (EncryptionContext)
// ---------------------------------------------------------------------------

function subjectContextProvider(array $responses, bool $flag): KmsKeyEncryptionProvider
{
    return new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'id' => 'kms-prod', 'subject_context' => $flag],
        client: makeMockKmsClientForKek($responses),
    );
}

function expectedSubjectContext(): array
{
    return [
        'chronicle:purpose' => 'subject-dek',
        'chronicle:subject_type' => 'App\Models\User',
        'chronicle:subject_id' => '42',
    ];
}

it('wrapFor() with the flag on sends the EncryptionContext and prefixes kms1:', function () {
    $captured = null;
    $provider = subjectContextProvider([
        function (CommandInterface $cmd) use (&$captured): Result {
            $captured = $cmd['EncryptionContext'];

            return new Result(['CiphertextBlob' => 'BLOB']);
        },
    ], true);

    expect($provider->wrapFor(random_bytes(32), 'App\Models\User', '42'))->toBe('kms1:'.base64_encode('BLOB'))
        ->and($captured)->toBe(expectedSubjectContext());
});

it('wrapFor() with the flag off sends no EncryptionContext and returns plain base64', function () {
    $has = null;
    $provider = subjectContextProvider([
        function (CommandInterface $cmd) use (&$has): Result {
            $has = isset($cmd['EncryptionContext']);

            return new Result(['CiphertextBlob' => 'BLOB']);
        },
    ], false);

    expect($provider->wrapFor(random_bytes(32), 'App\Models\User', '42'))->toBe(base64_encode('BLOB'))
        ->and($has)->toBeFalse();
});

it('wrap() stays unbound even with the flag on', function () {
    $has = null;
    $provider = subjectContextProvider([
        function (CommandInterface $cmd) use (&$has): Result {
            $has = isset($cmd['EncryptionContext']);

            return new Result(['CiphertextBlob' => 'BLOB']);
        },
    ], true);

    expect($provider->wrap(random_bytes(32)))->toBe(base64_encode('BLOB'))
        ->and($has)->toBeFalse();
});

it('unwrapFor() decrypts kms1: values with the context and legacy values without, regardless of the flag', function (bool $flag) {
    $dek = random_bytes(32);
    $seen = [];
    $capture = function (CommandInterface $cmd) use (&$seen, $dek): Result {
        $seen[] = isset($cmd['EncryptionContext']) ? $cmd['EncryptionContext'] : null;

        return new Result(['Plaintext' => $dek]);
    };
    $provider = subjectContextProvider([$capture, $capture], $flag);

    expect($provider->unwrapFor('kms1:'.base64_encode('BLOB'), 'App\Models\User', '42'))->toBe($dek)
        ->and($provider->unwrapFor(base64_encode('BLOB'), 'App\Models\User', '42'))->toBe($dek)
        ->and($seen)->toBe([expectedSubjectContext(), null]);
})->with([true, false]);

it('unwrap() refuses a kms1: value and names unwrapFor() without calling KMS', function () {
    $provider = subjectContextProvider([], false);

    $provider->unwrap('kms1:'.base64_encode('BLOB'));
})->throws(InvalidArgumentException::class, 'unwrapFor()');

it('unwrapFor() rejects invalid base64 after the kms1: prefix without calling KMS', function () {
    $provider = subjectContextProvider([], true);

    $provider->unwrapFor('kms1:%%%', 'App\Models\User', '42');
})->throws(InvalidArgumentException::class, 'not valid base64');

it('wrapFor() rejects empty or invalid UTF-8 subjects before calling KMS', function (string $type, string $id) {
    $provider = subjectContextProvider([], true);

    $provider->wrapFor(random_bytes(32), $type, $id);
})->throws(InvalidArgumentException::class)->with([
    'empty type' => ['', '42'],
    'empty id' => ['App\Models\User', ''],
    'invalid utf-8 id' => ['App\Models\User', "4\xff"],
    'invalid utf-8 type' => ["App\xff", '42'],
]);

it('wrapFor() and unwrapFor() sanitize KMS failures', function () {
    $dek = 'SENSITIVE-DEK-MARKER-0123456789abcdef';

    foreach ([
        'Encrypt' => fn (KmsKeyEncryptionProvider $p) => $p->wrapFor($dek, 'App\Models\User', '42'),
        'Decrypt' => fn (KmsKeyEncryptionProvider $p) => $p->unwrapFor('kms1:'.base64_encode('BLOB'), 'App\Models\User', '42'),
    ] as $op => $call) {
        $provider = new KmsKeyEncryptionProvider(
            config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc', 'subject_context' => true],
            client: kmsClientRaisingAwsExceptionForKek(),
        );

        try {
            $call($provider);
            $this->fail("$op should have thrown.");
        } catch (Throwable $e) {
            expect($e)->toBeInstanceOf(RuntimeException::class)
                ->and($e)->not->toBeInstanceOf(AwsException::class)
                ->and($e->getPrevious())->toBeNull()
                ->and((string) $e)->not->toContain($dek)
                ->and($e->getMessage())->toContain($op)
                ->and($e->getMessage())->toContain('AccessDeniedException');
        }
    }
});

it('parses subject_context with the usual boolean strings', function (array $extra, bool $bound) {
    $has = null;
    $provider = new KmsKeyEncryptionProvider(
        config: ['key' => 'arn:aws:kms:us-east-1:123:key/abc'] + $extra,
        client: makeMockKmsClientForKek([
            function (CommandInterface $cmd) use (&$has): Result {
                $has = isset($cmd['EncryptionContext']);

                return new Result(['CiphertextBlob' => 'BLOB']);
            },
        ]),
    );

    $provider->wrapFor(random_bytes(32), 'App\Models\User', '42');

    expect($has)->toBe($bound);
})->with([
    'true' => [['subject_context' => true], true],
    '"1"' => [['subject_context' => '1'], true],
    '"true"' => [['subject_context' => 'true'], true],
    '"on"' => [['subject_context' => 'on'], true],
    '"yes"' => [['subject_context' => 'yes'], true],
    'false' => [['subject_context' => false], false],
    '"0"' => [['subject_context' => '0'], false],
    '"false"' => [['subject_context' => 'false'], false],
    'empty string' => [['subject_context' => ''], false],
    'null' => [['subject_context' => null], false],
    'absent' => [[], false],
]);
