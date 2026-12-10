// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Text;
using System.Text.RegularExpressions;

namespace SecretScanning.Internal;

/// <summary>
/// Gitleaks rules are written for Go's RE2 engine. This translates the handful of constructs whose meaning
/// differs in .NET and builds a <see cref="Regex"/> that behaves like RE2 as closely as possible.
/// </summary>
internal static class GoRegex
{
    private const string AsciiWord = "0-9A-Za-z_";
    private const string AsciiSpace = @"\t\n\f\r ";

    private static readonly Regex MultilineFlag = new(@"\(\?[a-zA-Z]*m[a-zA-Z]*(?:-[a-zA-Z]*)?[:)]", RegexOptions.CultureInvariant);

    /// <summary>
    /// Creates a regex from a Go (RE2) pattern. The non-backtracking engine is used when possible so scanning
    /// untrusted text is not exposed to catastrophic backtracking, like RE2. The timeout only applies to the
    /// backtracking fallback: a match timeout on a non-backtracking regex makes .NET silently return no matches
    /// on larger inputs, and that engine is linear time anyway.
    /// </summary>
    public static Regex Create(string goPattern, TimeSpan timeout)
    {
        var pattern = Translate(goPattern);
        const RegexOptions options = RegexOptions.CultureInvariant;
        try
        {
            return new Regex(pattern, options | RegexOptions.NonBacktracking, Regex.InfiniteMatchTimeout);
        }
        catch (NotSupportedException)
        {
            // e.g. the automaton for a very large counted repetition would be too big
            return new Regex(pattern, options, timeout);
        }
    }

    public static int GroupCount(Regex regex) => regex.GetGroupNumbers().Length - 1;

    /// <summary>Translates a Go regular expression into an equivalent .NET pattern.</summary>
    public static string Translate(string pattern)
    {
        // In Go (without the m flag) '$' only matches at the very end of the text. In .NET it also matches
        // before a final '\n'.
        var translateDollar = !MultilineFlag.IsMatch(pattern);
        var sb = new StringBuilder(pattern.Length + 16);

        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            switch (c)
            {
                case '\\':
                    i = TranslateEscape(pattern, i, sb, inClass: false);
                    break;
                case '[':
                    i = TranslateClass(pattern, i, sb);
                    break;
                case '(':
                    i = TranslateGroupStart(pattern, i, sb);
                    break;
                case '$' when translateDollar:
                    sb.Append(@"\z");
                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }

        return sb.ToString();
    }

    // Named groups are renumbered by .NET (after all unnamed ones) while Go numbers every group left to right.
    // Gitleaks only ever refers to groups by index, so names are dropped to keep the numbering identical.
    private static int TranslateGroupStart(string p, int i, StringBuilder sb)
    {
        if (i + 2 < p.Length && p[i + 1] == '?')
        {
            var nameStart = -1;
            if (p[i + 2] == 'P' && i + 3 < p.Length && p[i + 3] == '<')
            {
                nameStart = i + 4;
            }
            else if (p[i + 2] == '<' && i + 3 < p.Length && p[i + 3] != '=' && p[i + 3] != '!')
            {
                nameStart = i + 3;
            }

            if (nameStart >= 0)
            {
                var end = p.IndexOf('>', nameStart);
                if (end < 0)
                {
                    throw new ArgumentException("Unterminated group name in pattern: " + p);
                }

                sb.Append('(');
                return end;
            }
        }

        sb.Append('(');
        return i;
    }

    private static int TranslateEscape(string p, int i, StringBuilder sb, bool inClass)
    {
        if (i + 1 >= p.Length)
        {
            throw new ArgumentException("Trailing backslash in pattern: " + p);
        }

        var n = p[i + 1];
        switch (n)
        {
            case 'd':
                sb.Append(inClass ? "0-9" : "[0-9]");
                break;
            case 'D' when !inClass:
                sb.Append("[^0-9]");
                break;
            case 'w':
                sb.Append(inClass ? AsciiWord : "[" + AsciiWord + "]");
                break;
            case 'W' when !inClass:
                sb.Append("[^" + AsciiWord + "]");
                break;
            case 's':
                sb.Append(inClass ? AsciiSpace : "[" + AsciiSpace + "]");
                break;
            case 'S' when !inClass:
                sb.Append("[^" + AsciiSpace + "]");
                break;
            case 'p' or 'P' when i + 2 < p.Length && p[i + 2] != '{':
                // \pL is shorthand for \p{L}
                sb.Append('\\').Append(n).Append('{').Append(p[i + 2]).Append('}');
                return i + 2;
            case '_':
                sb.Append('_');
                break;
            default:
                sb.Append('\\').Append(n);
                break;
        }

        return i + 1;
    }

    private static int TranslateClass(string p, int i, StringBuilder sb)
    {
        sb.Append('[');
        i++;
        if (i < p.Length && p[i] == '^')
        {
            sb.Append('^');
            i++;
        }

        // a leading ']' is a literal
        if (i < p.Length && p[i] == ']')
        {
            sb.Append(@"\]");
            i++;
        }

        for (; i < p.Length; i++)
        {
            var c = p[i];
            if (c == ']')
            {
                sb.Append(']');
                return i;
            }

            if (c == '\\')
            {
                i = TranslateEscape(p, i, sb, inClass: true);
            }
            else if (c == '[')
            {
                if (i + 1 < p.Length && p[i + 1] == ':')
                {
                    var end = p.IndexOf(":]", i + 2, StringComparison.Ordinal);
                    if (end > 0)
                    {
                        sb.Append(PosixClass(p.Substring(i + 2, end - i - 2)));
                        i = end + 1;
                        continue;
                    }
                }

                // a literal '[' (an unescaped one would start a class subtraction in .NET)
                sb.Append(@"\[");
            }
            else
            {
                sb.Append(c);
            }
        }

        throw new ArgumentException("Unterminated character class in pattern: " + p);
    }

    private static string PosixClass(string name) => name switch
    {
        "alnum" => "a-zA-Z0-9",
        "alpha" => "a-zA-Z",
        "ascii" => @"\x00-\x7F",
        "blank" => @"\t ",
        "cntrl" => @"\x00-\x1F\x7F",
        "digit" => "0-9",
        "graph" => "!-~",
        "lower" => "a-z",
        "print" => " -~",
        "punct" => @"!-/:-@\[-`{-~",
        "space" => @"\t\n\v\f\r ",
        "upper" => "A-Z",
        "word" => AsciiWord,
        "xdigit" => "0-9A-Fa-f",
        _ => throw new NotSupportedException($"Unsupported POSIX class [:{name}:]"),
    };
}
