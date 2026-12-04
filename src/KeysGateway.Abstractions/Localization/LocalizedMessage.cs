using System.Globalization;

namespace KeysGateway.Localization;

/// <summary>
/// A message that can be produced in any culture: in <see cref="MessageLanguages.Messages"/> for logs and in
/// <see cref="MessageLanguages.Protocol"/> when it is sent to a client. Created from a translation unit, for example
/// <c>new LocalizedMessage(c =&gt; CoreMessages.DuplicateName.Filled(c, name))</c>.
/// </summary>
public sealed class LocalizedMessage
{
    private readonly Func<CultureInfo, string> _render;

    /// <summary>Initializes a new instance of the <see cref="LocalizedMessage"/> class.</summary>
    /// <param name="render">Produces the text in the given culture.</param>
    public LocalizedMessage(Func<CultureInfo, string> render)
    {
        ArgumentNullException.ThrowIfNull(render);
        _render = render;
    }

    /// <summary>Gets the text for the operator (logs, errors).</summary>
    public string Text => _render(MessageLanguages.Messages);

    /// <summary>Gets the text to send to a client.</summary>
    public string ProtocolText => _render(MessageLanguages.Protocol);

    /// <summary>Produces the text in the given culture.</summary>
    /// <param name="culture">The culture.</param>
    /// <returns>The text.</returns>
    public string ToString(CultureInfo culture) => _render(culture);

    /// <inheritdoc/>
    public override string ToString() => Text;
}
