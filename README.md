# laravel-chronicle/kms-aws

[![Tests](https://github.com/laravel-chronicle/kms-aws/actions/workflows/run-tests.yml/badge.svg)](https://github.com/laravel-chronicle/kms-aws/actions/workflows/run-tests.yml)
[![PHPStan](https://github.com/laravel-chronicle/kms-aws/actions/workflows/phpstan.yml/badge.svg)](https://github.com/laravel-chronicle/kms-aws/actions/workflows/phpstan.yml)
[![Latest Version](https://img.shields.io/packagist/v/laravel-chronicle/kms-aws.svg)](https://packagist.org/packages/laravel-chronicle/kms-aws)
[![Total Downloads](https://img.shields.io/packagist/dt/laravel-chronicle/kms-aws.svg)](https://packagist.org/packages/laravel-chronicle/kms-aws)
[![License](https://img.shields.io/packagist/l/laravel-chronicle/kms-aws.svg)](LICENSE)

AWS KMS custody for the [Chronicle audit ledger](https://github.com/laravel-chronicle/core).

Keeps Chronicle's cryptographic key material inside AWS KMS instead of on the
application server. The package provides two independent providers:

- **Signing** (`AwsKmsSigningProvider`) - signs checkpoints and exports via KMS (ECDSA P-256). Verification is always **offline**, using a cached public key, so no AWS call is needed to verify.
- **KEK custody** (`KmsKeyEncryptionProvider`) - holds the Key Encryption Key for Chronicle's crypto-shredding, wrapping and unwrapping per-subject DEKs through KMS `Encrypt`/`Decrypt` so the KEK never leaves the HSM.

Use either or both. The signing setup is covered first; KEK custody has its own section below.

---

## Installation

```bash
composer require laravel-chronicle/kms-aws
```

The package auto-discovers its service provider via Laravel's package discovery.

---

## Requirements

- PHP 8.2+
- `ext-openssl`
- `laravel-chronicle/core` ^1.19.1
- AWS SDK for PHP ^3.0

---

## AWS Setup

> This section sets up the **signing** provider. If you also want KEK custody for crypto-shredding, you'll need a separate **symmetric** key - see [KEK encryption provider](#kek-encryption-provider-crypto-shredding) below. The two providers use different key types and are configured independently.

### Create a KMS key (signing)

Create an asymmetric KMS key with:
- **Key type:** Asymmetric
- **Key spec:** ECC_NIST_P256
- **Key usage:** SIGN_VERIFY

### Required IAM actions

Attach the following IAM policy to the role that runs your application:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Sign",
        "kms:DescribeKey"
      ],
      "Resource": "arn:aws:kms:REGION:ACCOUNT_ID:key/KEY_ID"
    }
  ]
}
```

`kms:GetPublicKey` is **not** required at runtime - the public key is cached in your application config and never fetched from KMS during verification.

### Retrieve and cache the public key

Retrieve your KMS key's public key once and store it in your config:

```bash
aws kms get-public-key \
  --key-id arn:aws:kms:REGION:ACCOUNT_ID:key/KEY_ID \
  --query 'PublicKey' --output text | base64 -d | \
  openssl pkey -pubin -inform DER -outform PEM
```

This outputs a PEM string like:

```
-----BEGIN PUBLIC KEY-----
MFkwEwYH...
-----END PUBLIC KEY-----
```

Store this as the `public_key` in your Chronicle signing config (see below).

---

## Configuration

Register the KMS key in `config/chronicle.php` under `signing.keys`:

```php
use Chronicle\KmsAws\AwsKmsSigningProvider;

'signing' => [
    'active' => env('CHRONICLE_ACTIVE_KEY', 'kms-production'),

    'keys' => [
        'kms-production' => [
            'provider'   => AwsKmsSigningProvider::class,
            'algorithm'  => 'ecdsa-p256',
            'key_arn'    => env('CHRONICLE_KMS_KEY_ARN'),
            'public_key' => env('CHRONICLE_KMS_PUBLIC_KEY'),  // PEM string
        ],
    ],
],
```

Set the corresponding environment variables:

```dotenv
AWS_DEFAULT_REGION=eu-west-1
CHRONICLE_ACTIVE_KEY=kms-production
CHRONICLE_KMS_KEY_ARN=arn:aws:kms:eu-west-1:123456789012:key/your-key-id
CHRONICLE_KMS_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
-----END PUBLIC KEY-----
"
```

---

## How it works

| Operation  | Where it runs                                                  |
|------------|----------------------------------------------------------------|
| `sign()`   | **Remote** - calls KMS `Sign` API with `MessageType: DIGEST`   |
| `verify()` | **Local** - `openssl_verify` against the cached PEM public key |

The private key never leaves AWS KMS. Verification is offline and instant.

---

## Key rotation

Chronicle's key rotation works identically for KMS-backed keys. Retire the old key by
keeping only its `public_key` in the ring (omit `key_arn`), then add the new KMS key as
active. Historic checkpoints and exports continue to verify offline against the retained
public key.

Example two-key ring after rotation:

```php
'signing' => [
    'active' => 'kms-2026',
    'keys' => [
        // Retired - switch to EcdsaSigningProvider (from core) for verify-only mode.
        // AwsKmsSigningProvider requires key_arn and cannot be verify-only.
        'kms-2025' => [
            'provider'   => \Chronicle\Signing\EcdsaSigningProvider::class,
            'algorithm'  => 'ecdsa-p256',
            'public_key' => env('CHRONICLE_KMS_2025_PUBLIC_KEY'),
        ],
        // Active
        'kms-2026' => [
            'provider'   => AwsKmsSigningProvider::class,
            'algorithm'  => 'ecdsa-p256',
            'key_arn'    => env('CHRONICLE_KMS_KEY_ARN'),
            'public_key' => env('CHRONICLE_KMS_PUBLIC_KEY'),
        ],
    ],
],
```

> **Note:** `AwsKmsSigningProvider` requires `key_arn` at construction - it cannot be used as a verify-only provider. For retired KMS keys, switch the entry to `Chronicle\Signing\EcdsaSigningProvider` (from core) with only `public_key` set, as shown above. Core's `EcdsaSigningProvider` handles the local-verify-only case.

---

## KEK encryption provider (crypto-shredding)

Chronicle v1.12 can encrypt PII payload fields under a per-subject DEK, wrapping
those DEKs under a Key Encryption Key (KEK). This package can hold the KEK in
AWS KMS so wrapped DEKs are protected outside the application.

Point `chronicle.encryption.kek` at the KMS provider:

```php
// config/chronicle.php
use Chronicle\KmsAws\KmsKeyEncryptionProvider;

'encryption' => [
    'enabled' => true,
    'kek' => [
        'provider' => KmsKeyEncryptionProvider::class,
        'key' => env('CHRONICLE_KMS_KEK_ARN'),   // KMS key ARN for Encrypt/Decrypt, not an alias
        'id'  => env('CHRONICLE_KMS_KEK_ID'),     // kekId recorded per subject key
        'subject_context' => env('CHRONICLE_KMS_SUBJECT_CONTEXT', false), // optional, see below
    ],
],
```

Required IAM actions on the KEK: `kms:Encrypt`, `kms:Decrypt`, and `kms:DescribeKey` for `chronicle:doctor`. The `KmsClient` is
resolved from the container (region from `AWS_DEFAULT_REGION`), so no extra wiring
is needed beyond installing this package.

### Use the key ARN, not an alias

Set `key` (and a signing key's `key_arn`) to the key ARN or key id. An alias (`alias/...`, or an alias ARN) works, but:

- Every `Decrypt` names the configured key. Repoint the alias, and every wrapped DEK stops unwrapping until it points back.
- New DEKs are wrapped under whatever key the alias points to. Someone allowed `kms:UpdateAlias` can send new wraps to another key in the account.
- A signing alias that is repointed signs with a key the cached public key doesn't match.

To change the KEK, run `chronicle:encryption:rotate-kek`; don't repoint an alias. KMS automatic key rotation is fine: the key id stays the same and old ciphertext still decrypts.

To move off an alias, set `key` to the ARN it points to (`chronicle:doctor` shows it). The wrapped DEKs were made under that key, so they still unwrap. Also set the kek `id`, if you haven't, to the alias: otherwise the kek_id recorded for new subject keys changes from the alias to the ARN.

### Bind wrapped keys to their subject (optional)

By default a wrapped DEK carries no KMS encryption context. With subject binding on, every wrap and unwrap passes the subject as encryption context. CloudTrail then logs which subject's key each `Encrypt` and `Decrypt` touched.

Requires `laravel-chronicle/core` 1.19 or later. Turn it on in the KEK block:

```php
'kek' => [
    'provider' => KmsKeyEncryptionProvider::class,
    'key' => env('CHRONICLE_KMS_KEK_ARN'),
    'id'  => env('CHRONICLE_KMS_KEK_ID'),
    'subject_context' => env('CHRONICLE_KMS_SUBJECT_CONTEXT', false),
],
```

```dotenv
CHRONICLE_KMS_SUBJECT_CONTEXT=true
```

The flag accepts `true` and the strings `'1'`, `'true'`, `'on'` and `'yes'`. The default is off. Any other value, a typo included, means off.

- Setting `CHRONICLE_KMS_SUBJECT_CONTEXT` does nothing unless your published `config/chronicle.php` has the `'subject_context'` line above in `encryption.kek`. Core's default block does not have it.
- To confirm binding is on, create a subject key and check that its `wrapped_dek` starts with `kms1:`. Or check that the CloudTrail `Encrypt` event shows `chronicle:subject_id` in its encryption context.

- Encryption context: `chronicle:purpose` = `subject-dek`, `chronicle:subject_type`, `chronicle:subject_id`.
- A bound wrap is stored as `kms1:` followed by the base64 KMS ciphertext. A value without the prefix is a legacy, unbound wrap.
- The flag only affects new wraps. Unwrapping never reads it: a `kms1:` value unwraps with the context, a legacy value unwraps without.
- A wrap with an empty or invalid UTF-8 subject type or id is refused before any KMS call.
- Plain `unwrap()` of a `kms1:` value throws `InvalidArgumentException`. Core calls `unwrapFor()` with the subject instead.

What it gives you:

- A per-subject record in CloudTrail, outside the application.
- A wrapped DEK copied to another subject's row no longer unwraps.

What it does not protect against:

- Someone who holds a wrapped DEK and `kms:Decrypt` permission. The context is not secret.
- Crypto-shredding still rests on erasing the wrapped DEK and on who may call `Decrypt`.

#### Turn it on safely

- Deploy this version everywhere with the flag off first. Then turn the flag on.
- Do not downgrade kms-aws after turning it on. Older versions cannot read `kms1:` values.
- Never edit `subject_type` or `subject_id` in subject key rows after turning it on. Unwrapping needs the original values, and rotation cannot repair such a row.

#### Re-wrap existing rows

Rows wrapped before the flag stay unbound until they are re-wrapped. With the same KMS key:

1. Turn the flag on.
2. Restart long-running workers so they load the new config: `php artisan queue:restart`, `php artisan horizon:terminate`, or an Octane reload. A stale worker keeps writing unbound rows under the old id.
3. Set a new KEK `id`.
4. Run the rotation:

```bash
php artisan chronicle:encryption:rotate-kek --old-key=<same key ARN> --old-kek-id=<previous id>
```

- For KMS, `--old-key` is the key ARN or id, not a base64 key.
- Turn the flag on before this run. With the flag off, rotation re-wraps legacy rows into legacy rows and reports success.
- Rows already bound under the old id are re-wrapped with their own subject.
- If you never set `CHRONICLE_KMS_KEK_ID` (the kek `id`), the previous kek_id is the key ARN or id itself. Then `--old-kek-id` is that value.

#### CloudTrail and the doctor

- Subject types and ids appear in plain text in the CloudTrail log. They stay there after an erasure. The ledger keeps subject references after an erasure too.
- `chronicle:doctor` runs a round trip under the placeholder subject type `chronicle:doctor`, id `round-trip`. Each run shows in CloudTrail under that subject. With the flag off the round trip is unbound.
- The purpose stays `subject-dek`, so a key policy conditioned on the purpose still allows the doctor.

#### Key policy example

Deny `Decrypt` on the KEK for the app role unless the call carries the Chronicle purpose. Add it to the key policy:

```json
{
  "Effect": "Deny",
  "Principal": { "AWS": "arn:aws:iam::111122223333:role/chronicle-app" },
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringNotEquals": {
      "kms:EncryptionContext:chronicle:purpose": "subject-dek"
    }
  }
}
```

- An `Allow` with this condition would not help: the default key policy and IAM policies on the role still allow `Decrypt` without context. Use `Deny`.
- `StringNotEquals` also matches when the key is absent, so every `Decrypt` without the purpose is denied.
- Add it only after the flag is on and every row was re-wrapped. Legacy rows can no longer be unwrapped under it.
- Before adding it, confirm no unbound active rows remain. `php artisan chronicle:doctor` warns while any remain. Or run this query, which must return 0:

```sql
SELECT count(*) FROM chronicle_subject_keys
WHERE status = 'active' AND wrapped_dek IS NOT NULL AND wrapped_dek NOT LIKE 'kms1:%';
```

- The table name is `chronicle_subject_keys` unless you changed `chronicle.tables.subject_keys` (env `CHRONICLE_TABLE_SUBJECT_KEYS`).
- With the flag off, the doctor's round trip is unbound and is denied too.
- It covers `Decrypt` only. `Encrypt` calls (plain `wrap()`, wraps with the flag off) are not restricted by it.

### KmsClient options

The `KmsClient` singleton is shaped from `config/chronicle-kms.php`. All keys have sensible defaults - set nothing, and you get a standard region-derived client.

```dotenv
# Region the KMS client talks to (standard AWS variable)
AWS_DEFAULT_REGION=eu-west-1

# Optional: override the KMS endpoint. Leave unset for normal AWS use.
# Point at LocalStack for testing, or a KMS FIPS endpoint for regulated deployments.
CHRONICLE_KMS_ENDPOINT=http://localhost:4566
# CHRONICLE_KMS_ENDPOINT=https://kms-fips.eu-west-1.amazonaws.com

# Optional: pin the KMS API version (defaults to 'latest')
CHRONICLE_KMS_VERSION=latest

# Optional: seconds to wait for a connection, and for a whole request (defaults 2 and 5)
CHRONICLE_KMS_CONNECT_TIMEOUT=2
CHRONICLE_KMS_TIMEOUT=5
```

About the timeouts:

- Without them a KMS call that hangs blocks its caller with no limit. A checkpoint signs while it holds the stream's lock, so ledger writes to that stream wait too.
- The SDK retries a failed call, so one call can take a few times the timeout.
- Decimals are fine. `0` turns a timeout off. An empty value means the default. Anything else, a negative number included, stops the client from being built, and `chronicle:doctor` names the timeouts.

The env vars are enough. To change the config file itself, publish it:

```bash
php artisan vendor:publish --tag=chronicle-kms-config
```

Credentials are never read from this config - they flow through the standard AWS credential chain (env vars, IAM roles, etc.). For anything these keys don't cover - a custom credential provider, or a fully custom client - re-bind `Aws\Kms\KmsClient` in your application's `AppServiceProvider`; that binding wins over this provider's default.

---

## Doctor

`php artisan chronicle:doctor` also checks the KMS keys, under the heading "AWS KMS". For the active signing key on `AwsKmsSigningProvider`, and for a KEK on `KmsKeyEncryptionProvider` while encryption is on or subject keys are stored, it calls `DescribeKey` once and fails a key that:

- can't be reached with the current credentials, region and permissions (it shows the AWS error code, never the AWS message),
- is not enabled, for example disabled or pending deletion,
- is of the wrong kind: signing needs `SIGN_VERIFY` with `ECC_NIST_P256`, the KEK needs `ENCRYPT_DECRYPT` with `SYMMETRIC_DEFAULT`.

More:

- A signing key on `AwsKmsSigningProvider` that is not the active key is skipped: it verifies with its cached public key and needs no KMS access.
- With `subject_context` on, it warns while active subject keys are not bound to their subject yet.
- It warns when a key that passed is set as an alias, and names the key ARN the alias points to. See [Use the key ARN, not an alias](#use-the-key-arn-not-an-alias).
- Nothing is reported for a provider you don't use, and the KMS client is built only when a KMS key is found.
- The check needs `kms:DescribeKey` on each key checked and changes nothing.

## License

MIT
