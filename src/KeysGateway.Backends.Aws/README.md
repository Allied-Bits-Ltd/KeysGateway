# KeysGateway.Backends.Aws

AWS backends for KeysGateway, over the official AWS SDK for .NET.

- `AwsKmsKeyProtector`: wraps data-encryption keys with a KMS key. Unwrap accepts only the configured key, resolved to
  its ARN, plus `AllowedKeyArns`.
- `AwsSecretsManagerMaterialStore`: stores protected material records as Secrets Manager secrets.

The IAM permissions each backend needs are listed in the KeysGateway guide.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
