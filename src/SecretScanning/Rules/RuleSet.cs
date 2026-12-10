// Ported from gitleaks (https://github.com/gitleaks/gitleaks), MIT License, Copyright (c) 2019 Zachary Rice.
// See LICENSE and NOTICE.md.

namespace SecretScanning.Rules;

/// <summary>A set of rules and the allowlists that apply to every rule.</summary>
public sealed class RuleSet
{
    private static readonly Lazy<RuleSet> DefaultSet = new(DefaultRules.Create);

    public RuleSet(IEnumerable<Rule> rules, IEnumerable<Allowlist>? globalAllowlists = null)
    {
        Rules = rules.ToArray();
        GlobalAllowlists = globalAllowlists?.ToArray() ?? [];
    }

    /// <summary>The gitleaks default configuration (see <c>tools/generate_rules.py</c>).</summary>
    public static RuleSet Default => DefaultSet.Value;

    public IReadOnlyList<Rule> Rules { get; }

    /// <summary>Allowlists applied to every rule.</summary>
    public IReadOnlyList<Allowlist> GlobalAllowlists { get; }

    /// <summary>Returns a copy of this set without the given rules.</summary>
    public RuleSet WithoutRules(params string[] ruleIds)
    {
        var excluded = new HashSet<string>(ruleIds, StringComparer.Ordinal);
        return new RuleSet(Rules.Where(r => !excluded.Contains(r.Id)), GlobalAllowlists);
    }

    /// <summary>Returns a copy of this set with additional rules.</summary>
    public RuleSet WithRules(params Rule[] rules) => new(Rules.Concat(rules), GlobalAllowlists);
}
