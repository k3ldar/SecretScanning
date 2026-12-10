using System.Diagnostics.CodeAnalysis;
using System.Text;
using SecretScanning.Internal.Decoding;
using Decoder = SecretScanning.Internal.Decoding.Decoder;

namespace SecretScanning.Tests;

// Ported from detect/codec/decoder_test.go in gitleaks (MIT License, Copyright (c) 2019 Zachary Rice).
[ExcludeFromCodeCoverage]
public class DecoderTests
{
    private static readonly (string Name, string Chunk, string Expected)[] Cases =
    [
        ("only b64 chunk", "bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q=", "longer-encoded-secret-test"),
        ("mixed content", "token: bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q=", "token: longer-encoded-secret-test"),
        ("no chunk", "", ""),
        ("env var", "some-encoded-secret=dGVzdC1zZWNyZXQtdmFsdWU=", "some-encoded-secret=test-secret-value"),
        ("has longer b64 inside", "some-encoded-secret=\"bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q=\"", "some-encoded-secret=\"longer-encoded-secret-test\""),
        (
            "many possible substrings",
            "Many substrings in this slack message could be base64 decoded\n\t\t\t\tbut only dGhpcyBlbmNhcHN1bGF0ZWQgc2VjcmV0 should be decoded.",
            "Many substrings in this slack message could be base64 decoded\n\t\t\t\tbut only this encapsulated secret should be decoded."),
        ("b64-url-safe: only b64 chunk", "bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q", "longer-encoded-secret-test"),
        ("b64-url-safe: mixed content", "token: bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q", "token: longer-encoded-secret-test"),
        ("b64-url-safe: has longer b64 inside", "some-encoded-secret=\"bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q\"", "some-encoded-secret=\"longer-encoded-secret-test\""),
        ("b64-url-safe: hyphen", "Z2l0bGVha3M-PmZpbmRzLXNlY3JldHM", "gitleaks>>finds-secrets"),
        ("b64-url-safe: underscore", "YjY0dXJsc2FmZS10ZXN0LXNlY3JldC11bmRlcnNjb3Jlcz8_", "b64urlsafe-test-secret-underscores??"),
        ("invalid base64 string", "a3d3fa7c2bb99e469ba55e5834ce79ee4853a8a3", "a3d3fa7c2bb99e469ba55e5834ce79ee4853a8a3"),
        ("url encoded value", "secret%3D%22q%24%21%40%23%24%25%5E%26%2A%28%20asdf%22", "secret=\"q$!@#$%^&*( asdf\""),
        ("hex encoded value", "secret=\"466973684D617048756E6B79212121363334\"", "secret=\"FishMapHunky!!!634\""),
        ("unicode encoded value", "secret=U+0061 U+0062 U+0063 U+0064 U+0065 U+0066", "secret=abcdef"),
        (
            "unicode encoded value backslashed",
            @"secret=\\u0068\\u0065\\u006c\\u006c\\u006f\\u0020\\u0077\\u006f\\u0072\\u006c\\u0064\\u0020\\u0064\\u0075\\u0064\\u0065",
            "secret=hello world dude"),
        (
            "unicode encoded value backslashed mixed w/ hex",
            @"secret=\u0068\u0065\u006c\u006c\u006f\u0020\u0077\u006f\u0072\u006c\u0064 6C6F76656C792070656F706C65206F66206561727468",
            "secret=hello world lovely people of earth"),
    ];

    public static TheoryData<string, string, string, string> AllCases()
    {
        var data = new TheoryData<string, string, string, string>();
        foreach (var (name, chunk, expected) in Cases)
        {
            data.Add("plain", name, chunk, expected);
            data.Add("percent", name, PathEscape(chunk), expected);
            data.Add("hex", name, Convert.ToHexString(Encoding.UTF8.GetBytes(chunk)).ToLowerInvariant(), expected);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AllCases))]
    public void DecodesFully(string mode, string name, string chunk, string expected)
    {
        _ = mode;
        _ = name;
        var decoder = new Decoder();
        var data = chunk;
        IReadOnlyList<EncodedSegment> segments = [];
        for (var i = 0; i < 20; i++)
        {
            (data, var next) = decoder.Decode(data, segments);
            segments = next;
            if (segments.Count == 0)
            {
                break;
            }
        }

        Assert.Equal(expected, data);
    }

    // Equivalent of Go's url.PathEscape.
    private static string PathEscape(string s)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(s))
        {
            var c = (char)b;
            if (b < 0x80 && (char.IsAsciiLetterOrDigit(c) || "-_.~$&+=:@".Contains(c)))
            {
                sb.Append(c);
            }
            else
            {
                sb.Append('%').Append(b.ToString("X2"));
            }
        }

        return sb.ToString();
    }
}
