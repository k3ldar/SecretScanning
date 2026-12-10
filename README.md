# SecretScanning

A native .NET 10 library that scans a block of text for secrets (API keys, tokens, private keys, ...).
It is a port of the detection engine of [gitleaks](https://github.com/gitleaks/gitleaks) and ships with the
gitleaks default rule set (222 rules), generated from `config/gitleaks.toml`.

It has no runtime dependencies: you give it a string, it returns findings.

## Usage

```csharp
using SecretScanning;

var scanner = new SecretScanner();          // create once, reuse; thread-safe

IReadOnlyList<SecretFinding> findings = scanner.Scan(text, new ScanContext { Path = "config/app.yaml" });

foreach (var f in findings)
{
	Console.WriteLine($"{f.RuleId} at {f.StartLine}:{f.StartColumn} - {f.Description}");
	// f.Secret / f.Match / f.Line are redacted by default
}
```

`ScanContext` is optional. `Path` enables path-based rules and allowlists; `StartLine` (default 1) is the line
number of the first line of the text, useful when scanning a chunk of a larger document.

### Options

```csharp
var scanner = new SecretScanner(rules: null, new ScanOptions
{
	RedactPercent = 100,          // 100 (default) = "REDACTED"; 0 = show the raw secret; 1-99 = keep the leading characters
	MaxDecodeDepth = 5,           // how many times encoded content is decoded and rescanned; 0 disables decoding
	IgnoreAllowComment = false,   // true: report lines even if they contain "gitleaks:allow"
	MaxTargetMegaBytes = 0,       // skip content rules for text larger than this; 0 = no limit
});
```

`Scan` accepts a `CancellationToken` and throws `OperationCanceledException` when it is cancelled.

### Findings

`SecretFinding` is an immutable record: `RuleId`, `Description`, `StartLine`, `EndLine`, `StartColumn`, `EndColumn`,
`Line`, `Match`, `Secret`, `File`, `Entropy`, `Tags`, `Fingerprint` and `RequiredFindings`.
Entropy is calculated before redaction. Secrets found inside encoded content are tagged `decoded:base64`,
`decoded:hex`, `decoded:percent` or `decoded:unicode`, plus `decode-depth:N`, and are located in the original text.

### Custom rules

```csharp
var rules = RuleSet.Default
	.WithoutRules("generic-api-key")
	.WithRules(new Rule
	{
		Id = "acme-token",
		Description = "ACME API token",
		Regex = @"acme_[a-z0-9]{32}",       // Go (RE2) syntax
		Keywords = ["acme_"],               // cheap pre-filter
		Entropy = 3.0,
	});

var scanner = new SecretScanner(rules);     // custom rule sets are compiled and validated immediately
```

A `Rule` supports everything a gitleaks rule does: `Path`, `Entropy`, `SecretGroup`, `Keywords`, `Tags`,
`Allowlists` (paths, regexes against the secret/match/line, stopwords, `Or`/`And` conditions), composite
`RequiredRules` (`WithinLines`/`WithinColumns`) and `SkipReport`. `RuleSet` also takes global allowlists.

## Differences from gitleaks

- Lines are 1-based and columns are 1-based UTF-16 positions on the line. gitleaks columns are byte based and
  off by one after the first line.
- `Line` has no leading newline and the trailing `\r` is trimmed.
- Entropy is calculated over characters, not bytes (only differs for non-ASCII secrets).
- Findings are redacted by default (including the `Match` and `Line` text, and required findings).
- Commit/git based allowlists and git concepts (author, commit, ...) are dropped.
- Regexes run on .NET's `NonBacktracking` engine, which like Go's RE2 is linear time. Go syntax is translated
  (`$`, `\d \w \s`, named groups, POSIX classes). Remaining known deviation: `\b` is Unicode aware.
  Backtracking is only a fallback (none of the default rules need it) and uses `ScanOptions.RegexMatchTimeout`.
  .NET returns no matches for a non-backtracking regex that has a timeout on larger inputs, so none is set on it.

## Regenerating the default rules

`src/SecretScanning/Rules/DefaultRules.g.cs` is generated; do not edit it by hand.

```
python tools/generate_rules.py     # run from this directory, needs Python 3.11+
```

## Build and test

```
dotnet test
```

## License

MIT. This is a derivative work of gitleaks, Copyright (c) 2019 Zachary Rice. The C# port is Copyright (c) 2026 Si Carter.
See [LICENSE](LICENSE) and
[NOTICE.md](NOTICE.md); both must be kept with any redistribution.
