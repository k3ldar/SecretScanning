// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning;

/// <summary>Optional information about the text being scanned.</summary>
public sealed class ScanContext
{
    /// <summary>
    /// The file or resource the text came from. Used by path-based rules and path allowlists
    /// (for example, a rule that only applies to <c>.yaml</c> files). Either path separator is accepted.
    /// </summary>
    public string? Path { get; init; }

    /// <summary>The line number of the first line of the text. Defaults to 1.</summary>
    public int StartLine { get; init; } = 1;
}

/// <summary>Settings for a <see cref="SecretScanner"/>.</summary>
public sealed class ScanOptions
{
    /// <summary>
    /// How many recursive decoding passes (base64, hex, percent-encoding and unicode escapes) are made
    /// to find encoded secrets. Zero disables decoding. Default 5.
    /// </summary>
    public int MaxDecodeDepth { get; init; } = 5;

    /// <summary>
    /// Percentage (0-100) of each secret to redact in <see cref="SecretFinding.Secret"/>,
    /// <see cref="SecretFinding.Match"/> and <see cref="SecretFinding.Line"/>. At 100 (the default) the secret is
    /// replaced with <c>REDACTED</c>; below 100 only the leading part of the secret is kept, followed by <c>...</c>.
    /// Zero returns secrets as found.
    /// </summary>
    public uint RedactPercent { get; init; } = 100;

    /// <summary>When true, lines containing <c>gitleaks:allow</c> are still reported.</summary>
    public bool IgnoreAllowComment { get; init; }

    /// <summary>Content larger than this many megabytes is not scanned by content rules. Zero means no limit.</summary>
    public int MaxTargetMegaBytes { get; init; }

    /// <summary>
    /// Time limit for a single regular expression match. Default 5 seconds. Only applies to patterns that cannot
    /// use the linear-time engine (which needs no limit); use the <see cref="CancellationToken"/> to bound a scan.
    /// </summary>
    public TimeSpan RegexMatchTimeout { get; init; } = TimeSpan.FromSeconds(5);
}
