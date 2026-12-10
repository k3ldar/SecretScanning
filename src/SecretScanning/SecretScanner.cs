// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Text.RegularExpressions;
using SecretScanning.Internal;
using SecretScanning.Internal.Decoding;
using SecretScanning.Rules;

namespace SecretScanning;

/// <summary>
/// Looks for secrets (API keys, tokens, private keys, passwords...) in blocks of text, using the
/// gitleaks detection rules. Instances are immutable and thread-safe, so a single instance can be shared.
/// </summary>
/// <example>
/// <code>
/// var scanner = new SecretScanner();
/// foreach (var finding in scanner.Scan(text))
/// {
///     Console.WriteLine($"{finding.RuleId} at line {finding.StartLine}");
/// }
/// </code>
/// </example>
public sealed class SecretScanner
{
    private const string AllowSignature = "gitleaks:allow";

    private readonly ScanOptions _options;
    private readonly CompiledRule[] _rules;
    private readonly Dictionary<string, CompiledRule> _rulesById;
    private readonly CompiledAllowlist[] _globalAllowlists;

    /// <summary>Creates a scanner with the default gitleaks rules and options.</summary>
    public SecretScanner()
        : this(null, null)
    {
    }

    /// <summary>Creates a scanner. A <see langword="null"/> <paramref name="rules"/> uses the default gitleaks rules.</summary>
    /// <exception cref="ArgumentException">A custom rule or allowlist is invalid.</exception>
    public SecretScanner(RuleSet? rules, ScanOptions? options = null)
    {
        _options = options ?? new ScanOptions();
        var customRules = rules is not null;
        rules ??= RuleSet.Default;

        _rules = rules.Rules.Select(r => new CompiledRule(r, _options.RegexMatchTimeout)).ToArray();
        _globalAllowlists = rules.GlobalAllowlists.Select(a => new CompiledAllowlist(a, _options.RegexMatchTimeout)).ToArray();

        _rulesById = new Dictionary<string, CompiledRule>(_rules.Length, StringComparer.Ordinal);
        foreach (var rule in _rules)
        {
            if (!_rulesById.TryAdd(rule.Id, rule))
            {
                throw new ArgumentException($"Duplicate rule id '{rule.Id}'.");
            }
        }

        foreach (var rule in _rules)
        {
            foreach (var required in rule.Source.RequiredRules)
            {
                if (!_rulesById.ContainsKey(required.RuleId))
                {
                    throw new ArgumentException($"{rule.Id}: required rule '{required.RuleId}' does not exist.");
                }
            }
        }

        // The default rules are covered by tests; custom ones are compiled now so mistakes surface immediately.
        if (customRules)
        {
            foreach (var rule in _rules)
            {
                rule.Compile();
            }

            foreach (var allowlist in _globalAllowlists)
            {
                allowlist.Compile();
            }
        }
    }

    /// <summary>The ids of the rules this scanner applies.</summary>
    public IEnumerable<string> RuleIds => _rules.Select(r => r.Id);

    /// <summary>Scans a block of text and returns the secrets found, if any.</summary>
    /// <param name="text">The text to scan.</param>
    /// <param name="context">Optional information about where the text came from.</param>
    /// <param name="cancellationToken">Cancels the scan; <see cref="OperationCanceledException"/> is thrown.</param>
    public IReadOnlyList<SecretFinding> Scan(string text, ScanContext? context = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);

        var path = context?.Path ?? "";
        var fragment = new Fragment
        {
            FilePath = path.Replace('\\', '/'),
            OriginalPath = path,
            StartLine = context?.StartLine ?? 1,
        };

        if (text.Length == 0 && path.Length == 0)
        {
            return [];
        }

        if (PathAllowed(fragment, _globalAllowlists))
        {
            return [];
        }

        var lines = new LineIndex(text);
        var findings = new List<SecretFinding>();
        var currentRaw = text;
        IReadOnlyList<EncodedSegment> segments = [];
        var decodeDepth = 0;
        var decoder = new Decoder();

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            foreach (var rule in _rules)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // rules with keywords only run when the text contains at least one of them
                if (rule.Keywords is null || currentRaw.AsSpan().ContainsAny(rule.Keywords))
                {
                    findings.AddRange(DetectRule(fragment, currentRaw, rule, segments, lines, cancellationToken));
                }
            }

            decodeDepth++;
            if (decodeDepth > _options.MaxDecodeDepth)
            {
                break;
            }

            // decode the text for the next pass; stop when there is nothing left to decode
            (currentRaw, var decoded) = decoder.Decode(currentRaw, segments);
            segments = decoded;
            if (segments.Count == 0)
            {
                break;
            }
        }

        return Filter(findings);
    }

    private List<SecretFinding> DetectRule(
        Fragment fragment,
        string currentRaw,
        CompiledRule rule,
        IReadOnlyList<EncodedSegment> segments,
        LineIndex lines,
        CancellationToken ct)
    {
        var findings = new List<SecretFinding>();
        var source = rule.Source;

        if (source.SkipReport && !fragment.InheritedFromFinding)
        {
            return findings;
        }

        if (PathAllowed(fragment, rule.Allowlists))
        {
            return findings;
        }

        var regex = rule.Regex;
        if (rule.Path is { } pathRegex)
        {
            var pathMatches = PathMatches(pathRegex, fragment);
            if (regex is null && segments.Count == 0)
            {
                // a rule that only looks at the path
                if (pathMatches)
                {
                    findings.Add(new SecretFinding
                    {
                        RuleId = source.Id,
                        Description = source.Description,
                        File = fragment.FilePath,
                        Match = "file detected: " + fragment.FilePath,
                        Tags = source.Tags,
                        Fingerprint = Fingerprint(fragment, source.Id, 0),
                    });
                }

                return findings;
            }

            // both a path and a regex are set, so both must match
            if (!pathMatches)
            {
                return findings;
            }
        }

        if (regex is null)
        {
            return findings;
        }

        if (_options.MaxTargetMegaBytes > 0 && currentRaw.Length / 1_000_000 > _options.MaxTargetMegaBytes)
        {
            return findings;
        }

        for (var match = regex.Match(currentRaw); match.Success; match = match.NextMatch())
        {
            ct.ThrowIfCancellationRequested();

            var secret = match.Value.Trim('\n');
            if (secret.Length == 0)
            {
                continue;
            }

            var start = match.Index;
            var end = match.Index + match.Length;
            List<string> metaTags = [];
            var currentLine = "";

            if (segments.Count > 0)
            {
                // a match that doesn't overlap a decoded portion was already found in an earlier pass
                var overlapping = EncodedSegment.WithDecodedOverlap(segments, start, end);
                if (overlapping.Count == 0)
                {
                    continue;
                }

                var adjusted = EncodedSegment.AdjustMatchIndex(overlapping, new StartEnd(start, end));
                start = adjusted.Start;
                end = adjusted.End;
                metaTags = EncodedSegment.Tags(overlapping);
                currentLine = EncodedSegment.CurrentLine(overlapping, currentRaw);
            }
            else
            {
                // surrounding newlines are not part of the secret
                start += match.Value.Length - match.Value.TrimStart('\n').Length;
                end = start + secret.Length;
            }

            // the location is that of the match in the original text, not of the secret within it
            var location = lines.Locate(start, end);

            if (!_options.IgnoreAllowComment && location.Line.Contains(AllowSignature, StringComparison.Ordinal))
            {
                continue;
            }

            if (currentLine.Length == 0)
            {
                currentLine = location.Line;
            }

            // Pick the secret from the capture groups of the match
            var secretValue = secret;
            var groups = regex.Match(secret);
            if (groups.Success && groups.Groups.Count >= 2)
            {
                if (source.SecretGroup > 0)
                {
                    if (groups.Groups.Count <= source.SecretGroup)
                    {
                        continue;
                    }

                    secretValue = groups.Groups[source.SecretGroup].Value;
                }
                else
                {
                    // without a configured secret group, use the first non-empty capture group
                    for (var g = 1; g < groups.Groups.Count; g++)
                    {
                        if (groups.Groups[g].Length > 0)
                        {
                            secretValue = groups.Groups[g].Value;
                            break;
                        }
                    }
                }
            }

            var entropy = Entropy.Shannon(secretValue);
            if (source.Entropy != 0.0 && entropy <= source.Entropy)
            {
                continue;
            }

            if (FindingAllowed(secretValue, secret, currentLine, fragment, _globalAllowlists)
                || FindingAllowed(secretValue, secret, currentLine, fragment, rule.Allowlists))
            {
                continue;
            }

            var startLine = fragment.StartLine + location.StartLine;
            findings.Add(new SecretFinding
            {
                RuleId = source.Id,
                Description = source.Description,
                StartLine = startLine,
                EndLine = fragment.StartLine + location.EndLine,
                StartColumn = location.StartColumn,
                EndColumn = location.EndColumn,
                Line = location.Line,
                Match = secret,
                Secret = secretValue,
                File = fragment.FilePath,
                Entropy = (float)entropy,
                Tags = metaTags.Count == 0 ? source.Tags : [.. source.Tags, .. metaTags],
                Fingerprint = Fingerprint(fragment, source.Id, startLine),
            });
        }

        if (fragment.InheritedFromFinding || source.RequiredRules.Count == 0)
        {
            return findings;
        }

        return ProcessRequiredRules(fragment, currentRaw, rule, segments, lines, findings, ct);
    }

    // Composite rules: a primary finding only counts when findings of every required rule are nearby.
    private List<SecretFinding> ProcessRequiredRules(
        Fragment fragment,
        string currentRaw,
        CompiledRule rule,
        IReadOnlyList<EncodedSegment> segments,
        LineIndex lines,
        List<SecretFinding> primaryFindings,
        CancellationToken ct)
    {
        if (primaryFindings.Count == 0)
        {
            return primaryFindings;
        }

        // Required rules run once, marked as inherited to prevent infinite recursion
        var inherited = fragment with { InheritedFromFinding = true };
        var requiredFindingsByRule = new Dictionary<string, List<SecretFinding>>(StringComparer.Ordinal);
        foreach (var required in rule.Source.RequiredRules)
        {
            if (!requiredFindingsByRule.ContainsKey(required.RuleId))
            {
                requiredFindingsByRule[required.RuleId] =
                    DetectRule(inherited, currentRaw, _rulesById[required.RuleId], segments, lines, ct);
            }
        }

        var result = new List<SecretFinding>();
        foreach (var primary in primaryFindings)
        {
            var requiredFindings = new List<RequiredFinding>();
            foreach (var required in rule.Source.RequiredRules)
            {
                foreach (var candidate in requiredFindingsByRule[required.RuleId])
                {
                    if (WithinProximity(primary, candidate, required))
                    {
                        requiredFindings.Add(new RequiredFinding
                        {
                            RuleId = candidate.RuleId,
                            StartLine = candidate.StartLine,
                            EndLine = candidate.EndLine,
                            StartColumn = candidate.StartColumn,
                            EndColumn = candidate.EndColumn,
                            Line = candidate.Line,
                            Match = candidate.Match,
                            Secret = candidate.Secret,
                        });
                    }
                }
            }

            // at least one finding is needed for each required rule
            var found = requiredFindings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
            if (requiredFindings.Count > 0 && rule.Source.RequiredRules.All(r => found.Contains(r.RuleId)))
            {
                result.Add(primary with { RequiredFindings = requiredFindings });
            }
        }

        return result;
    }

    private static bool WithinProximity(SecretFinding primary, SecretFinding required, RequiredRule rule)
    {
        if (rule.WithinLines is { } lines && Math.Abs(primary.StartLine - required.StartLine) > lines)
        {
            return false;
        }

        return rule.WithinColumns is not { } columns || Math.Abs(primary.StartColumn - required.StartColumn) <= columns;
    }

    private static string Fingerprint(Fragment fragment, string ruleId, int startLine) =>
        $"{fragment.FilePath}:{ruleId}:{startLine}";

    private static bool PathMatches(Regex regex, Fragment fragment) =>
        regex.IsMatch(fragment.FilePath) || (fragment.OriginalPath != fragment.FilePath && regex.IsMatch(fragment.OriginalPath));

    private static bool PathAllowed(CompiledAllowlist allowlist, Fragment fragment) =>
        allowlist.PathAllowed(fragment.FilePath)
        || (fragment.OriginalPath != fragment.FilePath && allowlist.PathAllowed(fragment.OriginalPath));

    // For "OR" allowlists only the path is checked here. For "AND" allowlists the path is checked here only
    // when there's nothing else to check; allowlists with regexes or stopwords are decided per finding.
    private static bool PathAllowed(Fragment fragment, IReadOnlyList<CompiledAllowlist> allowlists)
    {
        if (fragment.FilePath.Length == 0)
        {
            return false;
        }

        foreach (var a in allowlists)
        {
            if (a.IsAnd)
            {
                if (a.HasRegexes || a.HasStopWords)
                {
                    continue;
                }

                if (!a.HasPaths || PathAllowed(a, fragment))
                {
                    return true;
                }
            }
            else if (PathAllowed(a, fragment))
            {
                return true;
            }
        }

        return false;
    }

    // For "OR" allowlists only regexes and stopwords are checked (paths are handled separately).
    // For "AND" allowlists every configured check must pass.
    private static bool FindingAllowed(
        string secret,
        string match,
        string line,
        Fragment fragment,
        IReadOnlyList<CompiledAllowlist> allowlists)
    {
        foreach (var a in allowlists)
        {
            var target = a.Source.RegexTarget switch
            {
                AllowlistRegexTarget.Match => match,
                AllowlistRegexTarget.Line => line,
                _ => secret,
            };

            if (a.IsAnd)
            {
                if ((!a.HasPaths || PathAllowed(a, fragment))
                    && (!a.HasRegexes || a.RegexAllowed(target))
                    && (!a.HasStopWords || a.ContainsStopWord(secret)))
                {
                    return true;
                }
            }
            else if (a.RegexAllowed(target) || a.ContainsStopWord(secret))
            {
                return true;
            }
        }

        return false;
    }

    // Drops generic findings that a more specific rule already reported, then redacts.
    private List<SecretFinding> Filter(List<SecretFinding> findings)
    {
        var result = new List<SecretFinding>(findings.Count);
        foreach (var f in findings)
        {
            if (IsGeneric(f.RuleId) && findings.Any(other =>
                    f.StartLine == other.StartLine
                    && f.RuleId != other.RuleId
                    && other.Secret.Contains(f.Secret, StringComparison.Ordinal)
                    && !IsGeneric(other.RuleId)))
            {
                continue;
            }

            result.Add(_options.RedactPercent > 0 ? Redact(f, _options.RedactPercent) : f);
        }

        return result;
    }

    private static bool IsGeneric(string ruleId) => ruleId.Contains("generic", StringComparison.OrdinalIgnoreCase);

    private static SecretFinding Redact(SecretFinding f, uint percent)
    {
        var secret = Redactor.Mask(f.Secret, percent);
        return f with
        {
            Line = Redactor.Replace(f.Line, f.Secret, secret),
            Match = Redactor.Replace(f.Match, f.Secret, secret),
            Secret = secret,
            RequiredFindings = f.RequiredFindings.Select(r =>
            {
                var requiredSecret = Redactor.Mask(r.Secret, percent);
                return r with
                {
                    Line = Redactor.Replace(r.Line, r.Secret, requiredSecret),
                    Match = Redactor.Replace(r.Match, r.Secret, requiredSecret),
                    Secret = requiredSecret,
                };
            }).ToArray(),
        };
    }

    private sealed record Fragment
    {
        /// <summary>The path with <c>/</c> separators.</summary>
        public required string FilePath { get; init; }

        /// <summary>The path as supplied by the caller.</summary>
        public required string OriginalPath { get; init; }

        public int StartLine { get; init; }

        public bool InheritedFromFinding { get; init; }
    }
}
