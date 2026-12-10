// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Buffers;
using System.Text.RegularExpressions;
using SecretScanning.Rules;

namespace SecretScanning.Internal;

/// <summary>An <see cref="Allowlist"/> with its expressions compiled on first use.</summary>
internal sealed class CompiledAllowlist
{
    private readonly Lazy<Regex[]> _paths;
    private readonly Lazy<Regex[]> _regexes;
    private readonly Lazy<SearchValues<string>?> _stopWords;

    public CompiledAllowlist(Allowlist source, TimeSpan timeout)
    {
        source.Validate();
        Source = source;
        _paths = new Lazy<Regex[]>(() => source.Paths.Select(p => GoRegex.Create(p, timeout)).ToArray());
        _regexes = new Lazy<Regex[]>(() => source.Regexes.Select(p => GoRegex.Create(p, timeout)).ToArray());
        _stopWords = new Lazy<SearchValues<string>?>(() => source.StopWords.Count == 0
            ? null
            : SearchValues.Create(source.StopWords.Where(w => w.Length > 0).ToArray(), StringComparison.OrdinalIgnoreCase));
    }

    public Allowlist Source { get; }

    public bool IsAnd => Source.Condition == AllowlistCondition.And;

    public bool HasPaths => Source.Paths.Count > 0;

    public bool HasRegexes => Source.Regexes.Count > 0;

    public bool HasStopWords => Source.StopWords.Count > 0;

    /// <summary>Compiles everything now so invalid patterns fail fast.</summary>
    public void Compile()
    {
        _ = _paths.Value;
        _ = _regexes.Value;
        _ = _stopWords.Value;
    }

    public bool PathAllowed(string path) => path.Length > 0 && _paths.Value.Any(r => r.IsMatch(path));

    public bool RegexAllowed(string target) => target.Length > 0 && _regexes.Value.Any(r => r.IsMatch(target));

    public bool ContainsStopWord(string secret) =>
        secret.Length > 0 && _stopWords.Value is { } words && secret.AsSpan().ContainsAny(words);
}

/// <summary>A <see cref="Rule"/> with its expressions compiled on first use.</summary>
internal sealed class CompiledRule
{
    private readonly Lazy<Regex?> _regex;
    private readonly Lazy<Regex?> _path;

    public CompiledRule(Rule source, TimeSpan timeout)
    {
        if (string.IsNullOrWhiteSpace(source.Id))
        {
            throw new ArgumentException("A rule id is missing or empty.");
        }

        if (source.Regex is null && source.Path is null)
        {
            throw new ArgumentException($"{source.Id}: both Regex and Path are empty, this rule would have no effect.");
        }

        Source = source;
        _regex = new Lazy<Regex?>(() => source.Regex is null ? null : GoRegex.Create(source.Regex, timeout));
        _path = new Lazy<Regex?>(() => source.Path is null ? null : GoRegex.Create(source.Path, timeout));
        Allowlists = source.Allowlists.Select(a => new CompiledAllowlist(a, timeout)).ToArray();

        var keywords = source.Keywords.Where(k => k.Length > 0).ToArray();
        Keywords = keywords.Length == 0 ? null : SearchValues.Create(keywords, StringComparison.OrdinalIgnoreCase);
    }

    public Rule Source { get; }

    public string Id => Source.Id;

    public Regex? Regex => _regex.Value;

    public Regex? Path => _path.Value;

    /// <summary>Null when the rule has no keywords and so always runs.</summary>
    public SearchValues<string>? Keywords { get; }

    public IReadOnlyList<CompiledAllowlist> Allowlists { get; }

    /// <summary>Compiles everything now and validates the secret group.</summary>
    public void Compile()
    {
        _ = Path;
        if (Regex is { } regex && Source.SecretGroup > GoRegex.GroupCount(regex))
        {
            throw new ArgumentException(
                $"{Id}: invalid regex secret group {Source.SecretGroup}, max regex secret group {GoRegex.GroupCount(regex)}.");
        }

        foreach (var allowlist in Allowlists)
        {
            allowlist.Compile();
        }
    }
}
