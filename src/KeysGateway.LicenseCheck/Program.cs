// fixed-text file: the entry point only forwards to LicenseCheckTool
using System.Text;
using KeysGateway.Licensing;

Console.OutputEncoding = new UTF8Encoding(false);
using Stream stdin = Console.OpenStandardInput();
return LicenseCheckTool.Run(args, stdin, Console.Out, Console.Error, TimeProvider.System);
