// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning.Rules;

/// <summary>How the conditions of an <see cref="Allowlist"/> are combined.</summary>
public enum AllowlistCondition
{
    /// <summary>Any single matching check allows the finding.</summary>
    Or,

    /// <summary>All of the configured checks must match.</summary>
    And,
}

/// <summary>What an allowlist's <see cref="Allowlist.Regexes"/> are tested against.</summary>
public enum AllowlistRegexTarget
{
    /// <summary>The captured secret.</summary>
    Secret,

    /// <summary>The whole regex match (the rule's regex match, not just the secret group).</summary>
    Match,

    /// <summary>The whole line containing the match.</summary>
    Line,
}

/// <summary>Describes content that is allowed to be ignored, either globally or for a single rule.</summary>
public sealed class Allowlist
{
    public string Description { get; init; } = "";

    public AllowlistCondition Condition { get; init; } = AllowlistCondition.Or;

    /// <summary>Go (RE2) regular expressions tested against <see cref="ScanContext.Path"/>.</summary>
    public IReadOnlyList<string> Paths { get; init; } = [];

    public AllowlistRegexTarget RegexTarget { get; init; } = AllowlistRegexTarget.Secret;

    /// <summary>Go (RE2) regular expressions tested against the <see cref="RegexTarget"/>.</summary>
    public IReadOnlyList<string> Regexes { get; init; } = [];

    /// <summary>Case-insensitive words; a secret containing any of them is allowed.</summary>
    public IReadOnlyList<string> StopWords { get; init; } = [];

    internal void Validate()
    {
        if (Paths.Count == 0 && Regexes.Count == 0 && StopWords.Count == 0)
        {
            throw new ArgumentException("An allowlist must contain at least one check for: paths, regexes, or stopwords.");
        }
    }
}

/// <summary>Makes a rule dependent on findings of another rule (a composite rule).</summary>
public sealed class RequiredRule
{
    public required string RuleId { get; init; }

    /// <summary>The required finding must be within this many lines of the primary finding.</summary>
    public int? WithinLines { get; init; }

    /// <summary>The required finding must start within this many columns of the primary finding.</summary>
    public int? WithinColumns { get; init; }
}

/// <summary>Defines how to detect a kind of secret.</summary>
public sealed class Rule
{
    public required string Id { get; init; }

    public string Description { get; init; } = "";

    /// <summary>Go (RE2) regular expression used to find the secret.</summary>
    public string? Regex { get; init; }

    /// <summary>Go (RE2) regular expression a <see cref="ScanContext.Path"/> must match for the rule to apply.</summary>
    public string? Path { get; init; }

    /// <summary>Minimum Shannon entropy the secret must exceed. Zero disables the check.</summary>
    public double Entropy { get; init; }

    /// <summary>The capture group that holds the secret. Zero picks the first non-empty group.</summary>
    public int SecretGroup { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    /// <summary>
    /// Cheap pre-filter: the rule only runs when the text contains one of these (case-insensitive).
    /// A rule without keywords always runs.
    /// </summary>
    public IReadOnlyList<string> Keywords { get; init; } = [];

    public IReadOnlyList<Allowlist> Allowlists { get; init; } = [];

    public IReadOnlyList<RequiredRule> RequiredRules { get; init; } = [];

    /// <summary>When set the rule only reports as part of a composite rule that requires it.</summary>
    public bool SkipReport { get; init; }
}
