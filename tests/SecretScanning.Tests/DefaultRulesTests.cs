using System.Diagnostics.CodeAnalysis;
using System.Diagnostics;
using System.Text.RegularExpressions;
using SecretScanning.Internal;
using SecretScanning.Rules;
using Xunit.Abstractions;

namespace SecretScanning.Tests;

[ExcludeFromCodeCoverage]
public class DefaultRulesTests(ITestOutputHelper output)
{
    [Fact]
    public void DefaultRuleSetHasAllGitleaksRules()
    {
        var set = RuleSet.Default;
        Assert.Equal(222, set.Rules.Count);
        Assert.Equal(set.Rules.Count, set.Rules.Select(r => r.Id).Distinct().Count());
        Assert.Single(set.GlobalAllowlists);
    }

    [Fact]
    public void EveryDefaultRuleCompilesAndHasAValidSecretGroup()
    {
        var timer = Stopwatch.StartNew();
        foreach (var rule in RuleSet.Default.Rules)
        {
            var compiled = new CompiledRule(rule, TimeSpan.FromSeconds(5));
            var ex = Record.Exception(compiled.Compile);
            Assert.True(ex is null, $"{rule.Id}: {ex}");
        }

        output.WriteLine($"compiled {RuleSet.Default.Rules.Count} rules in {timer.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void EveryDefaultRuleUsesTheLinearTimeEngine()
    {
        foreach (var rule in RuleSet.Default.Rules.Where(r => r.Regex is not null))
        {
            var regex = GoRegex.Create(rule.Regex!, TimeSpan.FromSeconds(5));
            Assert.True((regex.Options & RegexOptions.NonBacktracking) != 0, rule.Id);
        }
    }

    [Fact]
    public void ScannerRunsEveryDefaultRuleWithoutErrors()
    {
        // keywords from every rule force all of them to run against the text
        var text = string.Join("\n", RuleSet.Default.Rules.SelectMany(r => r.Keywords).Distinct());
        var scanner = new SecretScanner();
        var ex = Record.Exception(() => scanner.Scan(text, new ScanContext { Path = "a/b.yaml" }));
        Assert.Null(ex);
    }
}
