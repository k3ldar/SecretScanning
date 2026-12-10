// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

using System.Text;
using System.Text.RegularExpressions;

namespace SecretScanning.Internal.Decoding;

/// <summary>Decodes various types of data in place.</summary>
internal sealed class Decoder
{
    // The precedence is important. More specific encodings, or encodings that only partially encode a value
    // (e.g. percent), must come before those that fully encode a string (e.g. base64). When two encoding
    // matches overlap, this order determines which one waits until the next pass.
    private static readonly EncodingDefinition[] Definitions =
    [
        new(EncodingKind.Percent, @"%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?", ValueDecoders.DecodePercent),
        new(EncodingKind.Unicode, @"(?:(?:U\+[a-fA-F0-9]{4}(?:\s|$))+|(?i)(?:\\{1,2}u[a-fA-F0-9]{4})+)", ValueDecoders.DecodeUnicode),
        new(EncodingKind.Hex, @"[0-9A-Fa-f]{32,}", ValueDecoders.DecodeHex),
        new(EncodingKind.Base64, @"[\w\/+-]{16,}={0,2}", ValueDecoders.DecodeBase64),
    ];

    // One regex finds every kind of encoding in a single pass. Group N+1 belongs to Definitions[N].
    private static readonly Regex EncodingsRegex = GoRegex.Create(
        string.Join("|", Definitions.Select(d => $"(?P<{d.Kind.Name()}>{d.Pattern})")),
        Regex.InfiniteMatchTimeout);

    private readonly Dictionary<string, string> _decodedMap = new(StringComparer.Ordinal);

    private sealed record EncodingDefinition(EncodingKind Kind, string Pattern, Func<string, string> Decode);

    private readonly record struct EncodingMatch(int DefinitionIndex, StartEnd Range)
    {
        // earlier definitions have a higher precedence
        public int Precedence => Definitions.Length - DefinitionIndex;
    }

    /// <summary>
    /// Returns the data with the encoded values decoded in place, along with the encoded segment
    /// metadata for the next pass of decoding.
    /// </summary>
    public (string Data, List<EncodedSegment> Segments) Decode(string data, IReadOnlyList<EncodedSegment> predecessors)
    {
        var segments = FindEncodedSegments(data, predecessors);
        if (segments.Count == 0)
        {
            return (data, segments);
        }

        var result = new StringBuilder(data.Length);
        var encodedStart = 0;
        foreach (var segment in segments)
        {
            result.Append(data, encodedStart, segment.Encoded.Start - encodedStart);
            result.Append(segment.DecodedValue);
            encodedStart = segment.Encoded.End;
        }

        result.Append(data, encodedStart, data.Length - encodedStart);
        return (result.ToString(), segments);
    }

    private List<EncodedSegment> FindEncodedSegments(string data, IReadOnlyList<EncodedSegment> predecessors)
    {
        var segments = new List<EncodedSegment>();
        if (data.Length == 0)
        {
            return segments;
        }

        var decodedShift = 0;
        foreach (var m in FindEncodingMatches(data))
        {
            var definition = Definitions[m.DefinitionIndex];
            var encodedValue = data.Substring(m.Range.Start, m.Range.End - m.Range.Start);
            if (!_decodedMap.TryGetValue(encodedValue, out var decodedValue))
            {
                decodedValue = definition.Decode(encodedValue);
                _decodedMap[encodedValue] = decodedValue;
            }

            if (decodedValue.Length == 0)
            {
                continue;
            }

            var segment = new EncodedSegment
            {
                Predecessors = predecessors,
                Original = EncodedSegment.ToOriginal(predecessors, m.Range),
                Encoded = m.Range,
                Decoded = new StartEnd(m.Range.Start + decodedShift, m.Range.Start + decodedShift + decodedValue.Length),
                DecodedValue = decodedValue,
                Encodings = definition.Kind,
            };

            // Shift decoded start and ends based on size changes
            decodedShift += decodedValue.Length - encodedValue.Length;

            if (predecessors.Count != 0)
            {
                segment.Depth = 1 + predecessors[0].Depth;
                foreach (var p in predecessors)
                {
                    if (segment.Encoded.Overlaps(p.Decoded))
                    {
                        segment.Encodings |= p.Encodings;
                    }
                }
            }

            segments.Add(segment);
        }

        return segments;
    }

    private static List<EncodingMatch> FindEncodingMatches(string data)
    {
        var all = new List<EncodingMatch>();
        foreach (Match match in EncodingsRegex.Matches(data))
        {
            for (var j = 0; j < Definitions.Length; j++)
            {
                var group = match.Groups[j + 1];
                if (group.Success)
                {
                    all.Add(new EncodingMatch(j, new StartEnd(group.Index, group.Index + group.Length)));
                }
            }
        }

        if (all.Count == 1)
        {
            return all;
        }

        // filter out lower precedence ones that overlap their neighbours
        var filtered = new List<EncodingMatch>(all.Count);
        for (var i = 0; i < all.Count; i++)
        {
            var m = all[i];
            if (i > 0)
            {
                var prev = all[i - 1];
                if (m.Range.Overlaps(prev.Range) && prev.Precedence > m.Precedence)
                {
                    continue;
                }
            }

            if (i + 1 < all.Count)
            {
                var next = all[i + 1];
                if (m.Range.Overlaps(next.Range) && next.Precedence > m.Precedence)
                {
                    continue;
                }
            }

            filtered.Add(m);
        }

        return filtered;
    }
}
