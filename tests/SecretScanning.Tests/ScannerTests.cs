using System.Diagnostics.CodeAnalysis;
using System.Text;
using SecretScanning.Rules;

namespace SecretScanning.Tests;

[ExcludeFromCodeCoverage]
public class ScannerTests
{
    private const string AwsKey = "AKIAXYZ4ABCD7QRS2TUV";
    private const string GithubPat = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1eF3hI5";

    private static readonly ScanOptions Raw = new() { RedactPercent = 0 };

    private static Rule Simple(string id, string regex, Action<RuleBuilder>? configure = null)
    {
        var b = new RuleBuilder { Id = id, Regex = regex };
        configure?.Invoke(b);
        return b.Build();
    }

    private sealed class RuleBuilder
    {
        public required string Id;
        public string? Regex;
        public string? Path;
        public double Entropy;
        public int SecretGroup;
        public string[] Keywords = [];
        public Allowlist[] Allowlists = [];
        public RequiredRule[] Required = [];
        public bool SkipReport;

        public Rule Build() => new()
        {
            Id = Id,
            Regex = Regex,
            Path = Path,
            Entropy = Entropy,
            SecretGroup = SecretGroup,
            Keywords = Keywords,
            Allowlists = Allowlists,
            RequiredRules = Required,
            SkipReport = SkipReport,
        };
    }

    [Fact]
    public void FindsAwsAccessKeyWithPosition()
    {
        var findings = new SecretScanner(null, Raw).Scan($"first line\nkey = {AwsKey}\n");
        var f = Assert.Single(findings, x => x.RuleId == "aws-access-token");
        Assert.Equal(AwsKey, f.Secret);
        Assert.Equal(2, f.StartLine);
        Assert.Equal(2, f.EndLine);
        Assert.Equal(7, f.StartColumn);
        Assert.Equal(7 + AwsKey.Length - 1, f.EndColumn);
        Assert.Equal($"key = {AwsKey}", f.Line);
    }

    [Fact]
    public void FindsGithubPat()
    {
        var findings = new SecretScanner(null, Raw).Scan($"token: {GithubPat}");
        var f = Assert.Single(findings);
        Assert.Equal("github-pat", f.RuleId);
        Assert.Equal(GithubPat, f.Secret);
    }

    [Fact]
    public void FindsMultiLinePrivateKey()
    {
        var body = string.Join("\n", Enumerable.Repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u", 3));
        var text = $"x\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\ny";
        var f = Assert.Single(new SecretScanner(null, Raw).Scan(text));
        Assert.Equal("private-key", f.RuleId);
        Assert.Equal(2, f.StartLine);
        Assert.Equal(6, f.EndLine);
    }

    [Fact]
    public void StartLineOffsetsReportedLines()
    {
        var f = Assert.Single(new SecretScanner(null, Raw).Scan($"a\n{AwsKey}", new ScanContext { StartLine = 10 }));
        Assert.Equal(11, f.StartLine);
    }

    [Fact]
    public void ReportsFileAndFingerprint()
    {
        var f = Assert.Single(new SecretScanner(null, Raw).Scan(AwsKey, new ScanContext { Path = "src/a.txt" }));
        Assert.Equal("src/a.txt", f.File);
        Assert.Equal("src/a.txt:aws-access-token:1", f.Fingerprint);
    }

    [Fact]
    public void NoFindingsInPlainText()
    {
        Assert.Empty(new SecretScanner().Scan("The quick brown fox jumps over the lazy dog.\nNothing to see here."));
        Assert.Empty(new SecretScanner().Scan(""));
    }

    [Fact]
    public void RedactsByDefault()
    {
        var f = Assert.Single(new SecretScanner().Scan($"key = {AwsKey}"));
        Assert.Equal("REDACTED", f.Secret);
        Assert.DoesNotContain(AwsKey, f.Match);
        Assert.DoesNotContain(AwsKey, f.Line);
        Assert.True(f.Entropy > 3);
    }

    [Fact]
    public void PartialRedactionKeepsLeadingCharacters()
    {
        var f = Assert.Single(new SecretScanner(null, new ScanOptions { RedactPercent = 50 }).Scan(AwsKey));
        Assert.Equal(AwsKey[..10] + "...", f.Secret);
    }

    [Fact]
    public void EntropyThresholdFiltersLowEntropyMatches()
    {
        var rules = new RuleSet([Simple("r", @"tok_[a-z]{10}", b => b.Entropy = 3.5)]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("tok_aaaaaaaaaa"));
        Assert.Single(scanner.Scan("tok_abcdefghij"));
    }

    [Fact]
    public void SecretGroupIsExtracted()
    {
        var rules = new RuleSet([Simple("r", @"(user)=(\w+)", b => b.SecretGroup = 2)]);
        var f = Assert.Single(new SecretScanner(rules, Raw).Scan("user=bob"));
        Assert.Equal("bob", f.Secret);
        Assert.Equal("user=bob", f.Match);
    }

    [Fact]
    public void InvalidSecretGroupIsRejected()
    {
        var rules = new RuleSet([Simple("r", @"(user)=(\w+)", b => b.SecretGroup = 5)]);
        Assert.ThrowsAny<Exception>(() => new SecretScanner(rules));
    }

    [Fact]
    public void InvalidRegexIsRejected()
    {
        var rules = new RuleSet([Simple("r", @"(unclosed")]);
        Assert.ThrowsAny<Exception>(() => new SecretScanner(rules));
    }

    [Fact]
    public void KeywordsGateRules()
    {
        var rules = new RuleSet([Simple("r", @"[a-z]{8}", b => b.Keywords = ["needle"])]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("abcdefgh"));
        Assert.NotEmpty(scanner.Scan("NEEDLE abcdefgh"));
    }

    [Fact]
    public void GitleaksAllowCommentSuppressesUnlessIgnored()
    {
        var text = $"key = {AwsKey} # gitleaks:allow";
        Assert.Empty(new SecretScanner(null, Raw).Scan(text));
        var ignoring = new SecretScanner(null, new ScanOptions { RedactPercent = 0, IgnoreAllowComment = true });
        Assert.Single(ignoring.Scan(text));
    }

    [Fact]
    public void RulePathRestrictsApplicability()
    {
        var rules = new RuleSet([Simple("r", @"secret_[a-z]{6}", b => b.Path = @"\.yaml$")]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("secret_abcdef", new ScanContext { Path = "a.txt" }));
        Assert.Single(scanner.Scan("secret_abcdef", new ScanContext { Path = "a.yaml" }));
    }

    [Fact]
    public void PathOnlyRuleReportsFile()
    {
        var rules = new RuleSet([new Rule { Id = "keyfile", Path = @"\.p12$" }]);
        var f = Assert.Single(new SecretScanner(rules, Raw).Scan("anything", new ScanContext { Path = "x/cert.p12" }));
        Assert.Equal("keyfile", f.RuleId);
        Assert.Empty(new SecretScanner(rules, Raw).Scan("anything", new ScanContext { Path = "x/cert.txt" }));
    }

    [Fact]
    public void RuleStopwordAllowlist()
    {
        var allow = new Allowlist { StopWords = ["example"] };
        var rules = new RuleSet([Simple("r", @"key_[a-z]{12}", b => b.Allowlists = [allow])]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("key_exampleabcde"));
        Assert.Single(scanner.Scan("key_abcdefghijkl"));
    }

    [Theory]
    [InlineData(AllowlistRegexTarget.Secret, "key_abcdefghijkl", true)]
    [InlineData(AllowlistRegexTarget.Match, "key_abcdefghijkl", true)]
    [InlineData(AllowlistRegexTarget.Line, "test: key_abcdefghijkl", true)]
    [InlineData(AllowlistRegexTarget.Line, "prod: key_abcdefghijkl", false)]
    public void RegexAllowlistTargets(AllowlistRegexTarget target, string text, bool allowed)
    {
        var pattern = target == AllowlistRegexTarget.Line ? "^test:" : "abcdef";
        var allow = new Allowlist { Regexes = [pattern], RegexTarget = target };
        var rules = new RuleSet([Simple("r", @"key_[a-z]{12}", b => b.Allowlists = [allow])]);
        var findings = new SecretScanner(rules, Raw).Scan(text);
        Assert.Equal(allowed, findings.Count == 0);
    }

    [Fact]
    public void AndAllowlistRequiresAllChecks()
    {
        var allow = new Allowlist
        {
            Condition = AllowlistCondition.And,
            Paths = [@"^test/"],
            Regexes = ["abcdef"],
        };
        var rules = new RuleSet([Simple("r", @"key_[a-z]{12}", b => b.Allowlists = [allow])]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("key_abcdefghijkl", new ScanContext { Path = "test/a.txt" }));
        Assert.Single(scanner.Scan("key_abcdefghijkl", new ScanContext { Path = "src/a.txt" }));
        Assert.Single(scanner.Scan("key_zzzzzzzzzzzz", new ScanContext { Path = "test/a.txt" }));
    }

    [Fact]
    public void GlobalAllowlistApplies()
    {
        var rules = new RuleSet([Simple("r", @"key_[a-z]{12}")], [new Allowlist { Paths = [@"vendor/"] }]);
        var scanner = new SecretScanner(rules, Raw);
        Assert.Empty(scanner.Scan("key_abcdefghijkl", new ScanContext { Path = "vendor/x.txt" }));
        Assert.Single(scanner.Scan("key_abcdefghijkl", new ScanContext { Path = "src/x.txt" }));
    }

    [Fact]
    public void EmptyAllowlistIsRejected()
    {
        var rules = new RuleSet([Simple("r", @"x+", b => b.Allowlists = [new Allowlist()])]);
        Assert.Throws<ArgumentException>(() => new SecretScanner(rules));
    }

    [Fact]
    public void RequiredRuleMustBeNearby()
    {
        var rules = new RuleSet(
        [
            Simple("id", @"id_[a-z]{6}", b => b.Required = [new RequiredRule { RuleId = "pw", WithinLines = 2 }]),
            Simple("pw", @"pw_[a-z]{6}", b => b.SkipReport = true),
        ]);
        var scanner = new SecretScanner(rules, Raw);

        var close = Assert.Single(scanner.Scan("id_abcdef\nx\npw_ghijkl"));
        Assert.Equal("id", close.RuleId);
        var required = Assert.Single(close.RequiredFindings!);
        Assert.Equal("pw", required.RuleId);

        Assert.Empty(scanner.Scan("id_abcdef\nx\nx\nx\npw_ghijkl"));
        Assert.Empty(scanner.Scan("id_abcdef"));
        Assert.Empty(scanner.Scan("pw_ghijkl"));
    }

    [Fact]
    public void GenericRuleIsDroppedWhenSpecificRuleFoundSameSecret()
    {
        var findings = new SecretScanner(null, Raw).Scan($"api_key = \"{GithubPat}\"");
        Assert.DoesNotContain(findings, f => f.RuleId == "generic-api-key");
        Assert.Contains(findings, f => f.RuleId == "github-pat");
    }

    [Fact]
    public void FindsGenericApiKey()
    {
        var findings = new SecretScanner(null, Raw).Scan("api_key = \"xK9mQ2vL8nR4tY7wZ3bC6dF1gH5jP0sA\"");
        Assert.Contains(findings, f => f.RuleId == "generic-api-key");
    }

    [Fact]
    public void DetectsBase64EncodedSecret()
    {
        var encoded = Convert.ToBase64String(Encoding.ASCII.GetBytes($"token={GithubPat}"));
        var text = $"first\nblob: {encoded}\n";
        var f = Assert.Single(new SecretScanner(null, Raw).Scan(text), x => x.RuleId == "github-pat");
        Assert.Equal(GithubPat, f.Secret);
        Assert.Contains("decoded:base64", f.Tags);
        Assert.Contains("decode-depth:1", f.Tags);
        Assert.Equal(2, f.StartLine);
    }

    [Fact]
    public void DetectsHexEncodedSecret()
    {
        var encoded = Convert.ToHexString(Encoding.ASCII.GetBytes($"token={GithubPat}")).ToLowerInvariant();
        var f = Assert.Single(new SecretScanner(null, Raw).Scan($"v = {encoded}"), x => x.RuleId == "github-pat");
        Assert.Contains("decoded:hex", f.Tags);
    }

    [Fact]
    public void DetectsPercentEncodedSecret()
    {
        var encoded = string.Concat(Encoding.ASCII.GetBytes($"token={GithubPat}").Select(b => $"%{b:X2}"));
        var f = Assert.Single(new SecretScanner(null, Raw).Scan($"v={encoded}"), x => x.RuleId == "github-pat");
        Assert.Contains("decoded:percent", f.Tags);
    }

    [Fact]
    public void DetectsDoubleEncodedSecret()
    {
        var once = Convert.ToBase64String(Encoding.ASCII.GetBytes($"token={GithubPat}"));
        var twice = Convert.ToBase64String(Encoding.ASCII.GetBytes(once));
        var f = Assert.Single(new SecretScanner(null, Raw).Scan($"v = {twice}"), x => x.RuleId == "github-pat");
        Assert.Contains("decode-depth:2", f.Tags);
    }

    [Fact]
    public void MaxDecodeDepthZeroDisablesDecoding()
    {
        var encoded = Convert.ToBase64String(Encoding.ASCII.GetBytes($"token={GithubPat}"));
        var scanner = new SecretScanner(null, new ScanOptions { RedactPercent = 0, MaxDecodeDepth = 0 });
        Assert.DoesNotContain(scanner.Scan($"v = {encoded}"), f => f.RuleId == "github-pat");
    }

    [Fact]
    public void CancellationIsObserved()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => new SecretScanner().Scan($"key = {AwsKey}", null, cts.Token));
    }

    [Fact]
    public void OversizedInputIsSkipped()
    {
        var scanner = new SecretScanner(null, new ScanOptions { MaxTargetMegaBytes = 1 });
        var big = new string('a', 2 * 1024 * 1024) + "\n" + AwsKey;
        Assert.Empty(scanner.Scan(big));
    }

    [Fact]
    public void ScannerIsThreadSafe()
    {
        var scanner = new SecretScanner(null, Raw);
        var results = new int[32];
        Parallel.For(0, results.Length, i =>
        {
            results[i] = scanner.Scan($"line {i}\nkey = {AwsKey}\n{GithubPat}").Count;
        });
        Assert.All(results, c => Assert.Equal(2, c));
    }

    [Fact]
    public void WithoutRulesRemovesRules()
    {
        var set = RuleSet.Default.WithoutRules("aws-access-token");
        Assert.DoesNotContain(new SecretScanner(set, Raw).Scan(AwsKey), f => f.RuleId == "aws-access-token");
    }

    [Fact]
    public void HandlesCrLfLineEndings()
    {
        var f = Assert.Single(new SecretScanner(null, Raw).Scan($"a\r\nkey = {AwsKey}\r\nb"));
        Assert.Equal(2, f.StartLine);
        Assert.Equal(7, f.StartColumn);
        Assert.Equal($"key = {AwsKey}", f.Line);
    }

    [Fact]
    public void LargeTextScansQuickly()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < 20000; i++)
        {
            sb.Append("var value").Append(i).AppendLine(" = Compute(items, 42); // nothing secret here");
        }

        sb.AppendLine($"key = {AwsKey}");
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var findings = new SecretScanner(null, Raw).Scan(sb.ToString());
        timer.Stop();
        Assert.Contains(findings, f => f.RuleId == "aws-access-token");
        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(20), $"took {timer.Elapsed}");
    }
}
