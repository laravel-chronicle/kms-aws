# Changelog

All notable changes to `laravel-chronicle/kms-aws` are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

---

## [1.4.0] - 2026-12-14

### Security

- A plaintext DEK no longer ends up in exception traces ([GHSA-3pv4-95w2-273g](https://github.com/laravel-chronicle/core/security/advisories/GHSA-3pv4-95w2-273g), #29). With `zend.exception_ignore_args` off, PHP's default when no php.ini sets it, a failed KMS `Encrypt` left the DEK in the exception's trace: as an argument of `wrap()`, `wrapFor()` and `encrypt()`, and in the command of the `AwsException` passed to `sanitizeKmsException()`. These parameters are now `#[\SensitiveParameter]`. The advisory covers core too: upgrade both.

### Added

- `chronicle:doctor` warns when the KEK `key` or the active signing key's `key_arn` is an alias (`alias/...` or an alias ARN), and names the key ARN it points to (#24, #27). A repointed alias stops every wrapped DEK from unwrapping, or signs with a key the cached public key doesn't match. The README now says to use the key ARN and to rotate with `chronicle:encryption:rotate-kek`.

### Changed

- Requires `laravel-chronicle/core` ^1.19.1, which fixes the core side of GHSA-3pv4-95w2-273g (#29).
- The `KmsClient` now has timeouts: 2 seconds to connect, 5 seconds for a request (#23, #26). Before, it had the SDK defaults: no request timeout at all, so a KMS call that hung blocked its caller, and a checkpoint held the stream's lock meanwhile. Set them with `CHRONICLE_KMS_CONNECT_TIMEOUT` and `CHRONICLE_KMS_TIMEOUT` (`connect_timeout` and `timeout` in `config/chronicle-kms.php`); `0` turns one off. A value that is not a number of seconds stops the client from being built, and `chronicle:doctor` names the timeouts in its fix.

### Fixed

- Every failure of a KMS call is now rethrown as a sanitized `RuntimeException`, not only an `AwsException` (#22, #29). A `CredentialsException` came through unchanged, with a message that can name the IAM role and, for `Encrypt`, the plaintext DEK in the request params of its trace. The message is now `KMS <operation> failed (no AWS credentials).`, or names the exception class for any other failure.

### CI

- The real-AWS tier's `id-token: write` permission is written down as an accepted risk, in CONTRIBUTING.md and next to the permission: the role is limited to the two test keys (#25, #28).

---

## [1.3.0] - 2026-12-14

### Added

- The config file can be published with `php artisan vendor:publish --tag=chronicle-kms-config`. The 1.0.0 entry said the provider published it, but it never did (#7, #18).
- Tests that pin the `KmsClient` defaults: region `us-east-1`, no custom endpoint, API version `latest` (#7, #18).
- Opt-in subject binding for wrapped DEKs (#8, #19). `KmsKeyEncryptionProvider` implements core's `SubjectBoundKeyEncryptionProvider`. With `'subject_context' => env('CHRONICLE_KMS_SUBJECT_CONTEXT', false)` in the KEK config, wraps carry the KMS encryption context `chronicle:purpose` = `subject-dek`, `chronicle:subject_type`, `chronicle:subject_id`, and are stored as `kms1:` + base64. Values without the prefix unwrap without context, and the flag never affects unwrapping. Empty or invalid UTF-8 subject values are refused before any KMS call. See the README for turning it on, re-wrapping legacy rows, and CloudTrail.
- `chronicle:doctor` checks the KMS keys (#6, #20): for the active signing key and the KEK, one `DescribeKey` call fails a key that can't be reached, is not enabled, or is of the wrong kind. With `subject_context` on it warns while active subject keys are not bound yet. Needs `kms:DescribeKey`. Registered with the `chronicle.doctor` tag.

### Changed

- Requires `laravel-chronicle/core` ^1.19 (was ^1.12), for its `SubjectBoundKeyEncryptionProvider` interface. The README says so too (#19).

### CI

- The test jobs no longer install Pint. Composer refuses Pint before 1.32.2 (advisory PKSA-dsy9-9bhh-pkx6) and later versions need PHP 8.3, so the PHP 8.2 jobs could not install the dependencies. The lint job still runs Pint.
- Tests run on every pull request, with one `CI passed` check to require (#12).
- Dependabot PRs merge themselves only after `CI passed` (#13).
- The real-AWS tier authenticates with GitHub OIDC instead of stored AWS keys (#14).

---

## [1.2.0] - 2026-07-17

### Added

- Opt-in **real-AWS test tier** (`composer test:aws`): a tiny (~5 test) backstop that runs the mocked suite's blind spot against live KMS - most importantly, that a signature produced by real KMS verifies against our cached PEM. It is grouped `aws`, lives outside the default testsuites so `composer test` never touches it, skips cleanly when unconfigured, and fails loudly if opted in (`KMS_AWS_TESTS=1`) but misconfigured. The tests use pre-existing, operator-managed keys and never create or schedule deletion of any key. Added `.env.example` documenting the required env vars and a `aws-tests.yml` workflow that runs the tier on push to `main` and nightly only (never on `pull_request`). LocalStack is intentionally not used - see `CONTRIBUTING.md`.
- Configurable KMS client `endpoint` (optional; for LocalStack / KMS FIPS endpoints) and `version` (defaults to `latest`) via `config/chronicle-kms.php`, read from `CHRONICLE_KMS_ENDPOINT` / `CHRONICLE_KMS_VERSION`. When `endpoint` is unset the client is built without it, so the default resolved client is byte-for-byte unchanged. The re-bind escape hatch remains for anything the config keys do not cover.
- `declare(strict_types=1)` across all source and config files.
- Package metadata in `composer.json`: `homepage`, `support`, and `funding` entries.
- Expanded the test suite to 100% coverage, including error paths, default branches, and a Feature test for `KmsAwsServiceProvider`.
- Tests covering the failure and safety edges of both providers: KMS "returned no usable field" throws, the base64 guard and a corruption round-trip in `unwrap()`, and rejection of a valid signature made by the wrong keypair in `verify()`.
- Security docblock on `KmsKeyEncryptionProvider::unwrap()` documenting that the returned plaintext DEK is live key material whose lifetime the caller owns (must not be logged, persisted, or serialized).
- `CHANGELOG.md` and `CONTRIBUTING.md`.

### Changed

- `KmsKeyEncryptionProvider` properties (`keyId`, `kekId`, `kms`) changed from `private` to `protected` to allow subclassing.

### Security

- KMS SDK failures in `wrap()`, `unwrap()`, and `sign()` are now caught and rethrown as a sanitized `RuntimeException` carrying only the operation name and AWS error code. The original `AwsException` is deliberately **not** chained, because its `getCommand()` still holds the request material (for `Encrypt`, the plaintext DEK) - this prevents key material from leaking into logs or crash reporters via the exception chain. `AwsException` extends `RuntimeException`, so callers catching `RuntimeException` are unaffected.

### Fixed

- Corrected the provider name in the `public_key` validation exception message (was "AwsKmsSingingProvider").
- Fixed "KSM" typos in the `AwsKmsSigningProvider` docblock.

---

## [1.1.0] - 2026-06-18

### Added

- `KmsKeyEncryptionProvider`: a KMS-backed KEK provider for Chronicle crypto-shredding. Wraps and unwraps per-subject DEKs through the AWS KMS Encrypt/Decrypt APIs so the key-encryption key never leaves the HSM. Resolved by `KeyEncryptionManager::providerFor()` with the `KmsClient` auto-injected. Requires the `kms:Encrypt` and `kms:Decrypt` IAM actions.
- README documentation for configuring the KEK provider.

---

## [1.0.0] - 2026-06-04

### Added

- `AwsKmsSigningProvider`: signs `SHA256(payload)` through the AWS KMS Sign API (DIGEST mode, `ECDSA_SHA_256`) and verifies locally via `LocalVerifyProvider` using a cached PEM public key, requiring no network call for verification. Requires the `kms:Sign` and `kms:DescribeKey` IAM actions.
- `KmsAwsServiceProvider`: registers a `KmsClient` singleton resolved from the configured region / AWS environment variables, and publishes the `chronicle-kms` config.
- README with installation, IAM policy, and configuration examples.

[Unreleased]: https://github.com/laravel-chronicle/kms-aws/compare/1.2.0...HEAD
[1.2.0]: https://github.com/laravel-chronicle/kms-aws/compare/1.1.0...1.2.0
[1.1.0]: https://github.com/laravel-chronicle/kms-aws/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/laravel-chronicle/kms-aws/releases/tag/1.0.0
