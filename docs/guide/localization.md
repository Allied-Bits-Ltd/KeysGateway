# Localization

The gateway's messages come from translation files. These messages are logs, error texts, health problems, configuration errors and the output of the command-line tools. English and German are built in; other languages can be added without changing code.

## Choosing the language

```json
{
  "KeysGateway": {
    "Localization": { "Culture": "de-AT", "LocalizeProtocolMessages": false }
  }
}
```

- **`Culture`** is a culture name such as `en`, `de` or `de-AT`. Empty or missing means English.
  - If a regional culture has no translation of its own, its language is used (`de-AT` falls back to `de`), then English.
  - An invalid name, or a language with no translation, is reported as a warning (event 5301), and the messages stay in English.
- **One language for the whole process.** It applies to the server and to the `admin`, `token`, `pepper` and `kmip-credential` commands, which read the same setting (the appsettings files in the content root, which is the current directory unless `--contentRoot` or `ASPNETCORE_CONTENTROOT`/`DOTNET_CONTENTROOT` sets it, `KeysGateway__Localization__Culture`, or `--KeysGateway:Localization:Culture`).
- **Restart to change it.** A configuration reload does not change the language.
- **`LocalizeProtocolMessages`** (default `false`) controls the descriptive texts sent to clients: KMIP Result Messages
  and the gateway's own Vault error descriptions (for example "The name is already in use in this namespace.").
  - Off: clients receive English, as in earlier versions.
  - On: clients receive these texts in `Culture` too.
  - Logs are always in `Culture`.

The gateway runs with .NET's invariant globalization: numbers and dates in messages are formatted the same way in every language.

### Available languages

| Language | `Culture` | Notes |
|---|---|---|
| English | empty, `en` or any `en-*` | Built in; the default. |
| German | `de`, or a regional culture such as `de-DE`, `de-AT` or `de-CH` | Every message, including the command-line output. KMIP field and enumeration names (`Unique Identifier`, `Pre-Active` …), Vault and SQL operation names and the other texts listed below stay in English. |

### What is never translated

These texts are part of a protocol or a machine format, so they stay as they are whatever the language:

- **Vault API error strings that clients match on:** `permission denied`, `unsupported path`, `unsupported operation`, the check-and-set errors, `No secret engine mount at …`, `rate limit quota exceeded`, and the other Vault-compatible errors.
- **KMIP result status and reason values.**
- **Fixed identifiers:**
  - the audit line (`KeysGateway.Audit`);
  - event IDs and event names;
  - consistency-check finding codes (`ROOT_KEY_UNUSABLE` …);
  - JSON property names;
  - health statuses (`Healthy`, `Unhealthy`, `Unknown`);
  - configuration paths quoted inside messages (`Namespaces:pg-a:RootKeyCheck`).

Log events also carry the English template as `{OriginalFormat}`, so a log system groups an event the same way whatever the language.

## Adding a language

Each project with messages keeps them in `src/<Project>/Translations/`:

- **`<Set>.cfg`:** the configuration of the translation set. The source generator reads it.
- **`<Set>.arb`:** the English texts, with metadata.
- **`<Set>_<culture>.arb`:** one file per translation.

To add, for example, French:

1. For every `src/*/Translations/<Set>.arb`, copy it to `<Set>_fr.arb` (`<Set>_fr-CA.arb` for a regional variant).
2. In the copy:
   - set `"@@locale": "fr"`;
   - translate the texts;
   - delete the `@key` metadata objects. Only the English file's metadata is read.

   Keep every placeholder (`{Namespace}`, `{Count}` …) with exactly the same name. You may move placeholders and use ICU plural or select forms, for example `{Count, plural, one{# objet} other{# objets}}`.
3. Add the file to the `[translations]` section of `<Set>.cfg`:

   ```ini
   [translations]
   fr=<Set>_fr.arb
   ```

4. Build and run the tests: `dotnet build KeysGateway.slnx` and `dotnet test`. The build and `LocalizationTests` report:
   - a key missing from the translation;
   - a key the English file does not have;
   - a placeholder added or dropped.

   A translation therefore cannot show a value the English text does not show.

The translation files are embedded in the assemblies; nothing else needs to be deployed.

## Installer translations

The Windows installer and the Linux scripts (`install.sh`, `uninstall.sh`) have their own message set, separate from the
gateway's. It is in `setup/Localization/`: `SetupMessages.arb` (English, the reference) and `SetupMessages_<lang>.arb`
for each language. The installers ship in English and German. The German texts have not been reviewed by a native
speaker yet.

- **Windows installer:** it uses the language of Windows when it has a translation and asks otherwise; `/LANG=<code>` sets it, for example for a silent installation.
- **Linux scripts:** `--lang <ll[_CC]>`, otherwise `LC_ALL`, `LC_MESSAGES` or `LANG` (`de_DE.UTF-8` is tried as `de_DE`,
  then `de`).
- **Fallback:** a language without a translation, or a key it lacks, is shown in English, key by key.
- The installers' choice of language does not set `Localization:Culture` of the gateway; that stays English unless you
  configure it.

To add a language, copy `SetupMessages_de.arb` to `SetupMessages_<lang>.arb`, set `@@locale`, translate the texts with
the same `{Name}` placeholders and, for the Windows installer, add the language to the `InnoLanguageFiles` table
in `SetupMessages.psm1` (the build fails for a language without an entry). The steps and the checks are described in
[`setup/README.md`](../../setup/README.md#installer-translations).

## Writing messages (for contributors)

`LocalizationTests.The_sources_have_no_hard_coded_messages` fails on message text in the C# sources. Every message goes into the `Translations/<Set>.arb` of its project:

- **Keys** are PascalCase and unique within the set. Log messages start with `Log` (`LogKmipHandshakeFailed`). The generated class is `<RootNamespace>.Translations.<Set>`.
- **Placeholders** are PascalCase names in braces. Declare their type in the `@key` metadata when it isn't a string (`"placeholders": { "Port": { "type": "int" } }`). Plurals need `int` or `num`.
- **Text with placeholders:** `CoreMessages.DuplicateName.Filled(name)`. **Text without:** `CoreMessages.Unavailable.CurrentValue`.
- **Text that may be sent to a client** (a `GatewayException` or `KmipException` message, a KMIP Result Message, a Vault error description) must be producible in either language.
  - Exceptions: pass a `LocalizedMessage`, for example `new GatewayException(GatewayError.DuplicateName, new LocalizedMessage(c => CoreMessages.DuplicateName.Filled(c, name)))`. The protocol layers send `ex.ProtocolMessage`.
  - Texts the protocol layers write themselves: pass `MessageLanguages.Protocol` as the culture (`KmipMessages.OperationFailed.GetValue(MessageLanguages.Protocol)`).
- **Log messages** carry their level and event ID in the metadata. The generator turns them into `ILogger` extension methods in `<Set>Logger`:

  ```json
  "LogKmipHandshakeFailed": "KMIP TLS handshake from {Remote} failed: {Reason}",
  "@LogKmipHandshakeFailed": {
    "x-log-level": "Warning",
    "x-log-event-id": 3003,
    "x-log-event-name": "LogHandshakeFailed",
    "placeholders": { "Remote": { "type": "String" }, "Reason": { "type": "String" } }
  }
  ```

  The call is `logger.LogKmipHandshakeFailed(remote, reason)`. Add `"x-log-exception": true` for an exception parameter. Take the event ID from your project's range in [operations.md](operations.md#logs-and-event-ids) and add the event to the table there. `LocalizationTests.Every_log_message_has_a_unique_event_id_in_the_range_of_its_project` checks the range and that the ID is unique.
- **Levels:** `Debug` messages tell an operator what the gateway decided and why. `Trace` messages are for developers and describe internal flow. See [Log levels](operations.md#log-levels). Durations are milliseconds in a `double` (`num`) placeholder. The generator has no `long` placeholder type, so use `num` for large counts and versions. When an argument is expensive to build, such as a joined list or a message summary, build it inside `if (logger.IsEnabled(LogLevel.Trace))`.
- **Never** put a secret value (key material, token, password, pepper) into a placeholder, at any level, Trace included. Not even a part or a hash of one. Log a length instead.
- **Protocol text that must not change** (a Vault-compatible error, for example) stays in code, marked `// fixed text: <reason>` on the same line or the line before. A file whose literals are not messages at all (SQL) starts with `// fixed-text file: <reason>`.
- **Configuration paths, codes and identifiers** go into placeholders, never into the translated text.
