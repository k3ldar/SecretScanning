using System.Text;
using System.Text.RegularExpressions;

namespace SecretScanning.Cli;

/// <summary>
/// Ignore rules loaded from a <c>.secretscanignore</c> file. One entry per line; <c>#</c> starts a comment.
/// <code>
/// path:tests/fixtures/**                      ignore whole files/folders (glob)
/// rule:generic-api-key @ tests/**             ignore a rule, optionally only for matching paths
/// secret:abc123 @ tests/**                    ignore a finding whose secret is exactly this value
/// regex:^test_key_ @ **/*.json                ignore findings whose secret matches the regex
/// fingerprint:src/a.cs:aws-access-token:12    ignore one finding (also accepted without the prefix)
/// </code>
/// </summary>
internal sealed class IgnoreList
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private readonly List<Regex> _paths = [];
    private readonly List<Entry> _entries = [];
    private readonly HashSet<string> _fingerprints = new(StringComparer.OrdinalIgnoreCase);

    public static IgnoreList Empty { get; } = new();

    public int Count => _paths.Count + _entries.Count + _fingerprints.Count;

    /// <exception cref="FormatException">An entry is invalid; the message includes the line number.</exception>
    public static IgnoreList Load(string file)
    {
        var list = new IgnoreList();
        var lineNumber = 0;
        foreach (var raw in File.ReadLines(file))
        {
            lineNumber++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            try
            {
                list.Add(line);
            }
            catch (ArgumentException ex)
            {
                throw new FormatException($"{file}, line {lineNumber}: {ex.Message}", ex);
            }
        }

        return list;
    }

    public bool IsPathIgnored(string relativePath)
    {
        var path = relativePath.Replace('\\', '/');
        return _paths.Any(p => p.IsMatch(path));
    }

    public bool IsIgnored(SecretFinding finding)
    {
        if (_fingerprints.Contains(finding.Fingerprint))
        {
            return true;
        }

        var path = finding.File.Replace('\\', '/');
        foreach (var entry in _entries)
        {
            if (entry.Scope is not null && !entry.Scope.IsMatch(path))
            {
                continue;
            }

            if ((entry.RuleId is not null && string.Equals(entry.RuleId, finding.RuleId, StringComparison.OrdinalIgnoreCase))
                || (entry.Secret is not null && string.Equals(entry.Secret, finding.Secret, StringComparison.Ordinal))
                || (entry.Pattern is not null && entry.Pattern.IsMatch(finding.Secret)))
            {
                return true;
            }
        }

        return false;
    }

    private void Add(string line)
    {
        var colon = line.IndexOf(':');
        var kind = colon > 0 ? line[..colon].ToLowerInvariant() : "";
        var value = colon > 0 ? line[(colon + 1)..].Trim() : line;

        switch (kind)
        {
            case "path":
                _paths.Add(Glob(Required(value)));
                break;
            case "fingerprint":
                _fingerprints.Add(Required(value));
                break;
            case "rule":
            case "secret":
            case "regex":
                var scope = (Regex?)null;
                var at = value.LastIndexOf(" @ ", StringComparison.Ordinal);
                if (at >= 0)
                {
                    scope = Glob(Required(value[(at + 3)..].Trim()));
                    value = value[..at].Trim();
                }

                Required(value);
                _entries.Add(kind switch
                {
                    "rule" => new Entry(value, null, null, scope),
                    "secret" => new Entry(null, value, null, scope),
                    _ => new Entry(null, null, new Regex(value, RegexOptions.CultureInvariant, RegexTimeout), scope),
                });
                break;
            default:
                // gitleaks-style fingerprint: path:ruleId:line
                if (line.Count(c => c == ':') < 2)
                {
                    throw new ArgumentException(
                        $"unrecognised entry '{line}'. Use path:, rule:, secret:, regex: or fingerprint:.");
                }

                _fingerprints.Add(line);
                break;
        }
    }

    private static string Required(string value) =>
        value.Length > 0 ? value : throw new ArgumentException("the entry has no value.");

    // gitignore-like: '*' and '?' stay within a folder, '**' crosses folders, a pattern without '/' matches at
    // any depth, and a pattern that matches a folder also covers everything inside it.
    private static Regex Glob(string glob)
    {
        glob = glob.Replace('\\', '/');
        var anchored = glob.StartsWith('/');
        glob = glob.Trim('/');

        var sb = new StringBuilder("^");
        if (!anchored && !glob.Contains('/'))
        {
            sb.Append("(?:.*/)?");
        }

        for (var i = 0; i < glob.Length; i++)
        {
            switch (glob[i])
            {
                case '*' when i + 1 < glob.Length && glob[i + 1] == '*':
                    i++;
                    if (i + 1 < glob.Length && glob[i + 1] == '/')
                    {
                        i++;
                        sb.Append("(?:.*/)?");
                    }
                    else
                    {
                        sb.Append(".*");
                    }

                    break;
                case '*':
                    sb.Append("[^/]*");
                    break;
                case '?':
                    sb.Append("[^/]");
                    break;
                default:
                    sb.Append(Regex.Escape(glob[i].ToString()));
                    break;
            }
        }

        sb.Append("(?:/.*)?$");
        return new Regex(sb.ToString(), RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);
    }

    private sealed record Entry(string? RuleId, string? Secret, Regex? Pattern, Regex? Scope);
}
