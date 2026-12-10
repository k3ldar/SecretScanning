// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning;

/// <summary>A secret found in a block of text.</summary>
public sealed record SecretFinding
{
    /// <summary>The id of the rule that matched.</summary>
    public required string RuleId { get; init; }

    public string Description { get; init; } = "";

    /// <summary>1-based line (see <see cref="ScanContext.StartLine"/>) where the match starts.</summary>
    public int StartLine { get; init; }

    public int EndLine { get; init; }

    /// <summary>1-based column of the first character of the match, in UTF-16 code units.</summary>
    public int StartColumn { get; init; }

    /// <summary>1-based column of the last character of the match, in UTF-16 code units.</summary>
    public int EndColumn { get; init; }

    /// <summary>The line(s) containing the match.</summary>
    public string Line { get; init; } = "";

    /// <summary>The text matched by the rule's regular expression.</summary>
    public string Match { get; init; } = "";

    /// <summary>The captured secret.</summary>
    public string Secret { get; init; } = "";

    /// <summary>The path supplied in <see cref="ScanContext.Path"/>, if any.</summary>
    public string File { get; init; } = "";

    /// <summary>Shannon entropy of the secret (calculated before redaction).</summary>
    public float Entropy { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    /// <summary><c>path:ruleId:startLine</c>, the same format gitleaks uses.</summary>
    public string Fingerprint { get; init; } = "";

    /// <summary>For composite rules, the findings of the required rules that satisfied this finding.</summary>
    public IReadOnlyList<RequiredFinding> RequiredFindings { get; init; } = [];
}

/// <summary>A finding of a rule required by a composite rule.</summary>
public sealed record RequiredFinding
{
    public required string RuleId { get; init; }

    public int StartLine { get; init; }

    public int EndLine { get; init; }

    public int StartColumn { get; init; }

    public int EndColumn { get; init; }

    public string Line { get; init; } = "";

    public string Match { get; init; } = "";

    public string Secret { get; init; } = "";
}
