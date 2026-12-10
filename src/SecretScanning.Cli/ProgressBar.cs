using System.Text;

namespace SecretScanning.Cli;

/// <summary>A single-line progress bar written to stderr. Thread-safe; does nothing when stderr is redirected.</summary>
internal sealed class ProgressBar
{
    private readonly int _total;
    private readonly bool _enabled;
    private readonly object _gate = new();
    private int _completed;
    private int _lastLength;

    public ProgressBar(int total)
    {
        _total = total;
        _enabled = !Console.IsErrorRedirected;
    }

    public void Increment()
    {
        lock (_gate)
        {
            _completed++;
            Draw();
        }
    }

    /// <summary>Runs <paramref name="write"/> (which writes to the console) without corrupting the bar.</summary>
    public void WriteAbove(Action write)
    {
        lock (_gate)
        {
            Clear();
            write();
            Draw();
        }
    }

    public void Finish()
    {
        lock (_gate)
        {
            Clear();
        }
    }

    private void Clear()
    {
        if (_enabled && _lastLength > 0)
        {
            Console.Error.Write("\r" + new string(' ', _lastLength) + "\r");
            _lastLength = 0;
        }
    }

    private void Draw()
    {
        if (!_enabled)
        {
            return;
        }

        var width = 30;
        var fraction = _total == 0 ? 1.0 : (double)_completed / _total;
        var filled = (int)(fraction * width);

        var line = new StringBuilder()
            .Append('[')
            .Append('#', filled)
            .Append('-', width - filled)
            .Append($"] {fraction * 100,3:0}% ({_completed}/{_total} files)")
            .ToString();

        Console.Error.Write("\r" + line.PadRight(_lastLength));
        _lastLength = line.Length;
    }
}
