namespace KeysGateway.Kmip.Tests.Vectors;

/// <summary>
/// A name in a test case that is defined outside the KMIP specification (for example by PKCS#11), so it cannot be
/// resolved from the generated tables.
/// </summary>
public sealed class ExternalNameException : Exception
{
    public ExternalNameException()
    {
    }

    public ExternalNameException(string message)
        : base(message)
    {
    }

    public ExternalNameException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
