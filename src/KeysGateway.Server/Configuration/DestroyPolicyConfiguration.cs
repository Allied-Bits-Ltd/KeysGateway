namespace KeysGateway.Server.Configuration;

/// <summary>The destroy policy of a namespace.</summary>
public sealed class DestroyPolicyConfiguration
{
    /// <summary>Gets or sets the mode: Grace (default), Immediate or Purge.</summary>
    public string Mode { get; set; } = "Grace";

    /// <summary>Gets or sets the days the gateway waits before requesting deletion, for Grace (default 30).</summary>
    public int Days { get; set; } = 30;

    /// <summary>Gets or sets the recovery window requested from the backend, for Grace and Immediate (default 7; clamped by the backend).</summary>
    public int BackendRecoveryDays { get; set; } = 7;
}
