namespace KeysGateway.Server.Admin;

/// <summary>A command-line usage error of an admin command (exit code 2).</summary>
public sealed class AdminUsageException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="AdminUsageException"/> class.</summary>
    public AdminUsageException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AdminUsageException"/> class.</summary>
    /// <param name="message">The message shown to the operator.</param>
    public AdminUsageException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AdminUsageException"/> class.</summary>
    /// <param name="message">The message shown to the operator.</param>
    /// <param name="innerException">The cause.</param>
    public AdminUsageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
