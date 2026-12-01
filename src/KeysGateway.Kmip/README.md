# KeysGateway.Kmip

The KMIP server of KeysGateway: TTLV codec, message model, operation handlers and a mutual-TLS listener.

- KMIP 1.0 to 1.4 and 2.0 over TTLV.
- `KmipTlsListener` (a hosted service) accepts TLS connections that present client certificates and maps each
  certificate to a principal with `KmipClientRule`s (`ClientCertificateAuthenticator`).
- `KmipServerOptions` holds the endpoint, certificates, trusted client CAs, revocation mode and limits.
- Unsupported operations and attributes are refused with a KMIP error, never ignored.

The main client so far is Percona pg_tde.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
