using System.Text;
using SecretScanning;
using SecretScanning.Cli;

const string DefaultIgnoreFileName = ".secretscanignore";

// Exit codes: 0 = no secrets found, 1 = secrets found, 2 = usage or runtime error.
string? target = null;
string? ignoreFileArg = null;
var showHelp = false;
var badArgs = false;
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "-h" or "--help" or "/?":
            showHelp = true;
            break;
        case "-i" or "--ignore-file":
            if (i + 1 >= args.Length || ignoreFileArg is not null)
            {
                badArgs = true;
            }
            else
            {
                ignoreFileArg = args[++i];
            }

            break;
        default:
            if (target is not null || args[i].StartsWith('-'))
            {
                badArgs = true;
            }
            else
            {
                target = args[i];
            }

            break;
    }
}

if (showHelp || badArgs || target is null)
{
    Console.Error.WriteLine("Usage: secretscan <path> [--ignore-file <file>]");
    Console.Error.WriteLine();
    Console.Error.WriteLine("Recursively scans every file under <path> for secrets and reports each finding");
    Console.Error.WriteLine("with its file name and start/end line. Exit code is 1 when secrets are found.");
    Console.Error.WriteLine();
    Console.Error.WriteLine($"Ignore rules are read from <path>\\{DefaultIgnoreFileName} (or --ignore-file). Entries, one per line:");
    Console.Error.WriteLine("  path:<glob>                      ignore files/folders, e.g. path:tests/fixtures/**");
    Console.Error.WriteLine("  rule:<id> [@ <glob>]             ignore a rule, optionally only for matching paths");
    Console.Error.WriteLine("  secret:<value> [@ <glob>]        ignore findings with exactly this secret");
    Console.Error.WriteLine("  regex:<pattern> [@ <glob>]       ignore findings whose secret matches the pattern");
    Console.Error.WriteLine("  fingerprint:<file>:<rule>:<line> ignore one finding (the prefix is optional)");
    Console.Error.WriteLine("A line containing 'gitleaks:allow' is also never reported. '#' starts a comment.");
    return showHelp && !badArgs ? 0 : 2;
}

var singleFile = File.Exists(target) ? Path.GetFullPath(target) : null;
var root = singleFile is not null ? Path.GetDirectoryName(singleFile)! : Path.GetFullPath(target);
if (singleFile is null && !Directory.Exists(root))
{
    Console.Error.WriteLine($"Path not found: {target}");
    return 2;
}

var ignoreFile = ignoreFileArg is not null
    ? Path.GetFullPath(ignoreFileArg)
    : Path.Combine(root, DefaultIgnoreFileName);
IgnoreList ignore;
try
{
    if (File.Exists(ignoreFile))
    {
        ignore = IgnoreList.Load(ignoreFile);
    }
    else if (ignoreFileArg is not null)
    {
        Console.Error.WriteLine($"Ignore file not found: {ignoreFileArg}");
        return 2;
    }
    else
    {
        ignore = IgnoreList.Empty;
    }
}
catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Invalid ignore file: {ex.Message}");
    return 2;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

try
{
    var allFiles = singleFile is not null ? new List<string> { singleFile } : FileWalker.EnumerateFiles(root).ToList();

    // the ignore file itself may hold secret values, so it is never scanned
    var files = allFiles
        .Where(f => !string.Equals(f, ignoreFile, StringComparison.OrdinalIgnoreCase))
        .ToList();
    var ignoredFiles = files.RemoveAll(f => ignore.IsPathIgnored(Path.GetRelativePath(root, f)));

    // secrets are not redacted so that ignore entries can match them; they are never printed
    var scanner = new SecretScanner(null, new ScanOptions { RedactPercent = 0 });
    var progress = new ProgressBar(files.Count);

    var ignoredFindings = 0;
    var findingCount = 0;
    var filesWithFindings = 0;
    var binary = 0;
    var tooLarge = 0;
    var failed = 0;

    try
    {
        Parallel.ForEach(
            files,
            new ParallelOptions { CancellationToken = cts.Token, MaxDegreeOfParallelism = Environment.ProcessorCount },
            file =>
            {
                try
                {
                    var relative = Path.GetRelativePath(root, file);
                    var status = FileWalker.TryReadText(file, out var text, out var length);
                    if (status == ReadStatus.Binary)
                    {
                        Interlocked.Increment(ref binary);
                        return;
                    }

                    if (status == ReadStatus.TooLarge)
                    {
                        Interlocked.Increment(ref tooLarge);
                        progress.WriteAbove(() =>
                            WriteColored($"{relative}  skipped: too large ({length / (1024.0 * 1024.0):0.#} MB)", ConsoleColor.Yellow));
                        return;
                    }

                    var all = scanner.Scan(text!, new ScanContext { Path = relative }, cts.Token);
                    var findings = all.Where(f => !ignore.IsIgnored(f)).ToList();
                    Interlocked.Add(ref ignoredFindings, all.Count - findings.Count);
                    if (findings.Count > 0)
                    {
                        Interlocked.Increment(ref filesWithFindings);
                        Interlocked.Add(ref findingCount, findings.Count);
                        progress.WriteAbove(() => Report(relative, findings));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Interlocked.Increment(ref failed);
                }
                finally
                {
                    progress.Increment();
                }
            });
    }
    finally
    {
        progress.Finish();
    }

    Console.WriteLine();
    Console.WriteLine($"Scanned {files.Count - binary - tooLarge - failed} file(s).");
    Console.WriteLine($"Skipped {binary} binary file(s), unreadable {failed}.");
    if (ignoredFiles > 0 || ignoredFindings > 0)
    {
        Console.WriteLine($"Ignored {ignoredFiles} file(s) and {ignoredFindings} finding(s) via ignore rules.");
    }

    if (tooLarge > 0)
    {
        WriteColored($"Skipped {tooLarge} text file(s) that were too large (listed above).", ConsoleColor.Yellow);
    }

    if (findingCount == 0)
    {
        Console.WriteLine("No secrets found.");
        return 0;
    }

    WriteColored($"{findingCount} secret(s) found in {filesWithFindings} file(s).", ConsoleColor.Red);
    return 1;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Cancelled.");
    return 2;
}

static void Report(string file, IReadOnlyList<SecretFinding> findings)
{
    foreach (var f in findings.OrderBy(f => f.StartLine))
    {
        WriteColored($"{file}  lines {f.StartLine}-{f.EndLine}  [{f.RuleId}]  fingerprint: {f.Fingerprint}", ConsoleColor.Red);
    }
}

static void WriteColored(string message, ConsoleColor color)
{
    var previous = Console.ForegroundColor;
    Console.ForegroundColor = color;
    try
    {
        Console.WriteLine(message);
    }
    finally
    {
        Console.ForegroundColor = previous;
    }
}
