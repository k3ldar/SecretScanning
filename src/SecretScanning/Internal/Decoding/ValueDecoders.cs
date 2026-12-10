// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Buffers.Text;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace SecretScanning.Internal.Decoding;

/// <summary>Decoders for the individual encodings. Each returns an empty string when the value can't be decoded.</summary>
internal static class ValueDecoders
{
    private static readonly Regex CodePointPattern = GoRegex.Create(@"U\+([a-fA-F0-9]{4}).?", Regex.InfiniteMatchTimeout);
    private static readonly Regex MultiCodePointPattern = GoRegex.Create(@"(?:U\+[a-fA-F0-9]{4}(?:\s|$))+", Regex.InfiniteMatchTimeout);
    private static readonly Regex EscapePattern = GoRegex.Create(@"(?i)\\{1,2}u([a-fA-F0-9]{4})", Regex.InfiniteMatchTimeout);
    private static readonly Regex MultiEscapePattern = GoRegex.Create(@"(?i)(?:\\{1,2}u[a-fA-F0-9]{4})+", Regex.InfiniteMatchTimeout);

    /// <summary>True for the bytes in <c>(0x08, 0x7f)</c>, which are what a decoded secret is expected to consist of.</summary>
    public static bool IsPrintableAscii(int b) => b > 0x08 && b < 0x7f;

    private static bool IsPrintableAscii(ReadOnlySpan<byte> bytes)
    {
        foreach (var b in bytes)
        {
            if (!IsPrintableAscii(b))
            {
                return false;
            }
        }

        return true;
    }

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    /// <summary>Decodes base64 (standard, then URL-safe without padding) encoded printable ASCII.</summary>
    public static string DecodeBase64(string encoded)
    {
        // Exit early if it doesn't seem like base64. This risks missing about 1% of base64 encoded data but
        // avoids trying to decode lots of long symbols in code.
        if (encoded.AsSpan().IndexOfAny("0123456789+/-_") < 0)
        {
            return "";
        }

        var src = new byte[encoded.Length];
        for (var i = 0; i < encoded.Length; i++)
        {
            if (encoded[i] > 0x7f)
            {
                return "";
            }

            src[i] = (byte)encoded[i];
        }

        var dest = new byte[Base64.GetMaxDecodedFromUtf8Length(src.Length)];
        if (Base64.DecodeFromUtf8(src, dest, out _, out var written) == System.Buffers.OperationStatus.Done
            && IsPrintableAscii(dest.AsSpan(0, written)))
        {
            return Encoding.ASCII.GetString(dest, 0, written);
        }

        dest = new byte[Base64Url.GetMaxDecodedLength(src.Length)];
        if (Base64Url.DecodeFromUtf8(src, dest, out _, out written) == System.Buffers.OperationStatus.Done
            && IsPrintableAscii(dest.AsSpan(0, written)))
        {
            return Encoding.ASCII.GetString(dest, 0, written);
        }

        return "";
    }

    /// <summary>Decodes hex encoded printable ASCII.</summary>
    public static string DecodeHex(string encoded)
    {
        var size = encoded.Length;
        if (size % 2 != 0 || encoded.AsSpan().IndexOfAnyInRange('0', '9') < 0)
        {
            return "";
        }

        var result = new char[size / 2];
        for (var i = 0; i < size; i += 2)
        {
            var n1 = HexValue(encoded[i]);
            var n2 = HexValue(encoded[i + 1]);
            if (n1 < 0 || n2 < 0)
            {
                return "";
            }

            var b = (n1 << 4) | n2;
            if (!IsPrintableAscii(b))
            {
                return "";
            }

            result[i / 2] = (char)b;
        }

        return new string(result);
    }

    /// <summary>Decodes percent encoded strings.</summary>
    public static string DecodePercent(string encoded)
    {
        var sb = new StringBuilder(encoded.Length);
        var i = 0;
        while (i < encoded.Length)
        {
            if (encoded[i] == '%' && i + 2 < encoded.Length)
            {
                var n1 = HexValue(encoded[i + 1]);
                var n2 = HexValue(encoded[i + 2]);
                if (n1 >= 0 && n2 >= 0)
                {
                    var b = (n1 << 4) | n2;
                    if (!IsPrintableAscii(b))
                    {
                        return "";
                    }

                    sb.Append((char)b);
                    i += 3;
                    continue;
                }
            }

            sb.Append(encoded[i]);
            i++;
        }

        return sb.ToString();
    }

    /// <summary>Decodes unicode escape sequences (<c>U+1234</c> and <c>\u1234</c>).</summary>
    public static string DecodeUnicode(string encoded)
    {
        // A continuous sequence of code points (U+0074 U+006F ...)
        var multi = MultiCodePointPattern.Matches(encoded);
        if (multi.Count > 0)
        {
            foreach (Match match in multi)
            {
                var decodedSequence = DecodeMultiCodePoint(match.Value);
                if (decodedSequence != "" && decodedSequence != match.Value)
                {
                    encoded = ReplaceFirst(encoded, match.Value, decodedSequence);
                }
            }

            return encoded;
        }

        // A continuous sequence of escape sequences (\u0074\u006F ...)
        multi = MultiEscapePattern.Matches(encoded);
        if (multi.Count > 0)
        {
            foreach (Match match in multi)
            {
                var decodedSequence = DecodeMultiEscape(match.Value);
                if (decodedSequence != "" && decodedSequence != match.Value)
                {
                    encoded = ReplaceFirst(encoded, match.Value, decodedSequence);
                }
            }

            return encoded;
        }

        // Individual code points and escape sequences
        var data = encoded;
        var result = "";
        if (CodePointPattern.IsMatch(data))
        {
            result = DecodeIndividualCodePoints(data);
        }

        // If there were no code points or there's a mix of formats, also decode the escape sequences
        if (result.Length == 0 || EscapePattern.IsMatch(data))
        {
            result = DecodeIndividualEscapes(result.Length > 0 ? result : data);
        }

        return result.Length == 0 || result == data ? encoded : result;
    }

    private static string ReplaceFirst(string text, string search, string replacement)
    {
        var index = text.IndexOf(search, StringComparison.Ordinal);
        return index < 0 ? text : string.Concat(text.AsSpan(0, index), replacement, text.AsSpan(index + search.Length));
    }

    // Code points that aren't valid UTF-16 scalars (lone surrogates) become U+FFFD, as in Go
    private static char ToChar(int codePoint) => codePoint is >= 0xD800 and <= 0xDFFF ? '\uFFFD' : (char)codePoint;

    private static bool TryParseHex(string hex, out int value) =>
        int.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);

    private static string DecodeMultiCodePoint(string sequence)
    {
        if (sequence.Length == 0)
        {
            return "";
        }

        var codePoints = sequence.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (codePoints.Length == 0)
        {
            return sequence;
        }

        var decoded = new StringBuilder();
        foreach (var cp in codePoints)
        {
            if (!cp.StartsWith("U+", StringComparison.Ordinal) || cp.Length < 6 || !TryParseHex(cp[2..], out var value))
            {
                continue;
            }

            decoded.Append(ToChar(value));
        }

        return decoded.Length == 0 ? sequence : decoded.ToString();
    }

    private static string DecodeMultiEscape(string sequence)
    {
        if (sequence.Length == 0)
        {
            return "";
        }

        var escapes = EscapePattern.Matches(sequence);
        if (escapes.Count == 0)
        {
            return sequence;
        }

        var decoded = new StringBuilder();
        foreach (Match esc in escapes)
        {
            if (TryParseHex(esc.Groups[1].Value, out var value))
            {
                decoded.Append(ToChar(value));
            }
        }

        return decoded.Length == 0 ? sequence : decoded.ToString();
    }

    private static string DecodeIndividualCodePoints(string input)
    {
        var matches = CodePointPattern.Matches(input);
        if (matches.Count == 0)
        {
            return input;
        }

        // Go in reverse so replacing doesn't shift the indices of the remaining matches
        for (var i = matches.Count - 1; i >= 0; i--)
        {
            var m = matches[i];
            var start = m.Index;
            var end = m.Index + m.Length;
            var hex = m.Groups[1];
            var hexEnd = hex.Index + hex.Length;

            // For `U+1234 U+5678` replace `U+1234 `, otherwise only `U+1234`
            if (end != hexEnd && end < input.Length && input[end - 1] == ' ')
            {
                end--;
            }

            if (!TryParseHex(hex.Value, out var value))
            {
                continue;
            }

            input = string.Concat(input.AsSpan(0, start), ToChar(value).ToString(), input.AsSpan(end));
        }

        return input;
    }

    private static string DecodeIndividualEscapes(string input)
    {
        var matches = EscapePattern.Matches(input);
        if (matches.Count == 0)
        {
            return input;
        }

        for (var i = matches.Count - 1; i >= 0; i--)
        {
            var m = matches[i];
            var hex = m.Groups[1];
            if (!TryParseHex(hex.Value, out var value))
            {
                continue;
            }

            input = string.Concat(input.AsSpan(0, m.Index), ToChar(value).ToString(), input.AsSpan(hex.Index + hex.Length));
        }

        return input;
    }
}
