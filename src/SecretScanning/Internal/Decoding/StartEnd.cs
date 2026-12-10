// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning.Internal.Decoding;

/// <summary>A start/end range. Mainly a helper when mapping positions between decoding passes.</summary>
internal readonly record struct StartEnd(int Start, int End)
{
    public StartEnd Sub(StartEnd o) => new(Start - o.Start, End - o.End);

    public StartEnd Add(StartEnd o) => new(Start + o.Start, End + o.End);

    public bool Overlaps(StartEnd o) => o.Start <= End && o.End >= Start;

    public bool Contains(StartEnd o) => Start <= o.Start && o.End <= End;

    /// <summary>How much the other range goes outside the bounds of this one.</summary>
    public StartEnd Overflow(StartEnd o) => Merge(o).Sub(this);

    public StartEnd Merge(StartEnd o) => new(Math.Min(Start, o.Start), Math.Max(End, o.End));

    public override string ToString() => $"[{Start},{End}]";
}

[Flags]
internal enum EncodingKind
{
    None = 0,
    Percent = 1,
    Unicode = 2,
    Hex = 4,
    Base64 = 8,
}

internal static class EncodingKindExtensions
{
    private static readonly string[] Names = ["percent", "unicode", "hex", "base64"];

    public static string Name(this EncodingKind kind)
    {
        var i = (int)Math.Log2((int)kind);
        return i >= 0 && i < Names.Length ? Names[i] : "";
    }

    /// <summary>The individual kinds combined in this value, lowest bit first.</summary>
    public static IEnumerable<EncodingKind> Kinds(this EncodingKind kind)
    {
        for (var i = 0; i < Names.Length; i++)
        {
            var k = (EncodingKind)(1 << i);
            if ((kind & k) != 0)
            {
                yield return k;
            }
        }
    }
}
