using System.Text;

namespace SecretScanning.Cli;

internal static class FileWalker
{
    private const long MaxFileBytes = 10 * 1024 * 1024;
    private const int BinaryProbeBytes = 8000;

    private static readonly HashSet<string> ExcludedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".hg", ".vs", "node_modules", "bin", "obj",
    };

    /// <summary>Lists all files under <paramref name="root"/>, skipping VCS/build folders and reparse points.</summary>
    public static IEnumerable<string> EnumerateFiles(string root)
    {
        var pending = new Stack<string>();
        pending.Push(root);

        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            string[] files;
            string[] subdirectories;
            try
            {
                files = Directory.GetFiles(directory);
                subdirectories = Directory.GetDirectories(directory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var file in files)
            {
                yield return file;
            }

            foreach (var subdirectory in subdirectories)
            {
                if (ExcludedDirectories.Contains(Path.GetFileName(subdirectory)))
                {
                    continue;
                }

                if ((File.GetAttributes(subdirectory) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                pending.Push(subdirectory);
            }
        }
    }

    /// <summary>
    /// Reads the file as text. Binary files are detected first (from their first 8 KB), so an oversized
    /// binary file is reported as <see cref="ReadStatus.Binary"/> and only oversized text files as
    /// <see cref="ReadStatus.TooLarge"/>.
    /// </summary>
    public static ReadStatus TryReadText(string path, out string? text, out long length)
    {
        text = null;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        length = stream.Length;

        var header = new byte[(int)Math.Min(length, BinaryProbeBytes)];
        stream.ReadExactly(header);
        if (Array.IndexOf(header, (byte)0) >= 0)
        {
            return ReadStatus.Binary;
        }

        if (length > MaxFileBytes)
        {
            return ReadStatus.TooLarge;
        }

        var bytes = new byte[length];
        header.CopyTo(bytes, 0);
        stream.ReadExactly(bytes.AsSpan(header.Length));
        text = Encoding.UTF8.GetString(bytes);
        return ReadStatus.Ok;
    }
}

internal enum ReadStatus
{
    Ok,
    Binary,
    TooLarge,
}
