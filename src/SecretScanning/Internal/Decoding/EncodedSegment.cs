// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning.Internal.Decoding;

/// <summary>A portion of text that is encoded in some way.</summary>
internal sealed class EncodedSegment
{
    /// <summary>All of the segments from the previous decoding pass.</summary>
    public required IReadOnlyList<EncodedSegment> Predecessors { get; init; }

    /// <summary>Start/end indices before any decoding.</summary>
    public required StartEnd Original { get; init; }

    /// <summary>Start/end indices relative to the previous decoding pass. For a top level segment, the same as <see cref="Original"/>.</summary>
    public required StartEnd Encoded { get; init; }

    /// <summary>Start/end indices in this pass after decoding.</summary>
    public required StartEnd Decoded { get; init; }

    public required string DecodedValue { get; init; }

    /// <summary>The encodings that make up this segment (several can be or'd together).</summary>
    public required EncodingKind Encodings { get; set; }

    /// <summary>How many decoding passes it took to decode this segment.</summary>
    public int Depth { get; set; } = 1;

    /// <summary>Additional metadata tags describing the encodings of the segments.</summary>
    public static List<string> Tags(IReadOnlyList<EncodedSegment> segments)
    {
        if (segments.Count == 0)
        {
            return [];
        }

        // Decoding is done in passes so the depth of all the segments is the same
        var depth = segments[0].Depth;
        var encodings = segments[0].Encodings;
        for (var i = 1; i < segments.Count; i++)
        {
            encodings |= segments[i].Encodings;
        }

        var tags = encodings.Kinds().Select(k => "decoded:" + k.Name()).ToList();
        tags.Add($"decode-depth:{depth}");
        return tags;
    }

    /// <summary>From the start of the line containing the segments to the end of the line where the segments end.</summary>
    public static string CurrentLine(IReadOnlyList<EncodedSegment> segments, string currentRaw)
    {
        if (segments.Count == 0 || currentRaw.Length == 0)
        {
            return currentRaw;
        }

        var start = 0;
        var end = currentRaw.Length;

        var decoded = segments[0].Decoded;
        for (var i = 1; i < segments.Count; i++)
        {
            decoded = decoded.Merge(segments[i].Decoded);
        }

        for (var i = Math.Min(decoded.Start, currentRaw.Length - 1); i > -1; i--)
        {
            if (currentRaw[i] == '\n')
            {
                start = i;
                break;
            }
        }

        for (var i = Math.Max(decoded.End, 0); i < end; i++)
        {
            if (currentRaw[i] == '\n')
            {
                end = i;
                break;
            }
        }

        return start < end ? currentRaw[start..end] : "";
    }

    /// <summary>Maps a match range in the current decode pass back to its location in the original text.</summary>
    public static StartEnd AdjustMatchIndex(IReadOnlyList<EncodedSegment> segments, StartEnd match) =>
        segments.Count == 0 ? match : ToOriginal(segments, match);

    /// <summary>The segments whose decoded range overlaps the given range.</summary>
    public static List<EncodedSegment> WithDecodedOverlap(IReadOnlyList<EncodedSegment> segments, int start, int end)
    {
        var range = new StartEnd(start, end);
        var overlaps = new List<EncodedSegment>();
        foreach (var segment in segments)
        {
            if (segment.Decoded.Overlaps(range))
            {
                overlaps.Add(segment);
            }
        }

        return overlaps;
    }

    /// <summary>
    /// Maps a range to its range in the original text. The provided range should be relative to the
    /// decoded values of <paramref name="predecessors"/>.
    /// </summary>
    public static StartEnd ToOriginal(IReadOnlyList<EncodedSegment> predecessors, StartEnd decoded)
    {
        if (predecessors.Count == 0)
        {
            return decoded;
        }

        // Map the decoded value one level up where it was encoded
        var encoded = default(StartEnd);
        foreach (var p in predecessors)
        {
            if (!p.Decoded.Overlaps(decoded))
            {
                continue;
            }

            if (p.Decoded.Contains(decoded))
            {
                return p.Original;
            }

            var mapped = p.Encoded.Add(p.Decoded.Overflow(decoded));
            encoded = encoded.End == 0 ? mapped : encoded.Merge(mapped);
        }

        // Only reachable when the range wasn't within a decoded value
        if (encoded.End == 0)
        {
            return decoded;
        }

        // Climb up another level (each segment references all the predecessors)
        return ToOriginal(predecessors[0].Predecessors, encoded);
    }
}
