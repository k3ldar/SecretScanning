// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Text;

namespace SecretScanning.Internal;

internal static class Entropy
{
    /// <summary>
    /// Shannon entropy of the data: the average number of bits needed to encode each character.
    /// The more random the data, the higher the entropy.
    /// </summary>
    public static double Shannon(string data)
    {
        if (data.Length == 0)
        {
            return 0;
        }

        Span<int> ascii = stackalloc int[128];
        Dictionary<int, int>? other = null;
        var total = 0;
        foreach (var rune in data.EnumerateRunes())
        {
            var v = rune.Value;
            if (v < ascii.Length)
            {
                ascii[v]++;
            }
            else
            {
                other ??= [];
                other[v] = other.GetValueOrDefault(v) + 1;
            }

            total++;
        }

        var invLength = 1.0 / total;
        var entropy = 0.0;
        foreach (var count in ascii)
        {
            if (count > 0)
            {
                var freq = count * invLength;
                entropy -= freq * Math.Log2(freq);
            }
        }

        if (other is not null)
        {
            foreach (var count in other.Values)
            {
                var freq = count * invLength;
                entropy -= freq * Math.Log2(freq);
            }
        }

        return entropy;
    }
}

/// <summary>Maps character offsets in a text to lines and columns.</summary>
internal sealed class LineIndex(string text)
{
    private int[]? _lineStarts;

    public readonly record struct Location(int StartLine, int EndLine, int StartColumn, int EndColumn, string Line);

    private int[] LineStarts => _lineStarts ??= ComputeLineStarts();

    private int[] ComputeLineStarts()
    {
        var starts = new List<int> { 0 };
        var span = text.AsSpan();
        for (var i = 0; ; )
        {
            var n = span[i..].IndexOf('\n');
            if (n < 0)
            {
                break;
            }

            i += n + 1;
            starts.Add(i);
        }

        return starts.ToArray();
    }

    private int LineOf(int position)
    {
        var index = Array.BinarySearch(LineStarts, position);
        return index >= 0 ? index : ~index - 1;
    }

    /// <summary>
    /// Locates the range <c>[start, end)</c>. Lines are zero-based, columns one-based, and the end column is
    /// the column of the last character of the range.
    /// </summary>
    public Location Locate(int start, int end)
    {
        start = Math.Clamp(start, 0, text.Length);
        end = Math.Clamp(end, start, text.Length);

        var starts = LineStarts;
        var startLine = LineOf(start);
        var endLine = LineOf(end > start ? end - 1 : start);

        var lineStart = starts[startLine];
        var lineEnd = endLine + 1 < starts.Length ? starts[endLine + 1] - 1 : text.Length;
        if (lineEnd > lineStart && lineEnd > end && text[lineEnd - 1] == '\r')
        {
            lineEnd--;
        }

        lineEnd = Math.Max(lineEnd, end);

        return new Location(
            startLine,
            endLine,
            start - lineStart + 1,
            end - starts[endLine],
            text[lineStart..lineEnd]);
    }
}

internal static class Redactor
{
    public const string Redacted = "REDACTED";

    /// <summary>Hides <paramref name="percent"/> percent of a secret, keeping its leading part.</summary>
    public static string Mask(string secret, uint percent)
    {
        if (percent >= 100)
        {
            return Redacted;
        }

        if (secret.Length == 0)
        {
            return secret;
        }

        var keep = (int)Math.Round(secret.Length * (100 - percent) / 100.0, MidpointRounding.ToEven);
        return new StringBuilder(secret, 0, Math.Min(keep, secret.Length), keep + 3).Append("...").ToString();
    }

    public static string Replace(string text, string secret, string replacement) =>
        secret.Length == 0 ? text : text.Replace(secret, replacement, StringComparison.Ordinal);
}
