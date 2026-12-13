namespace AuthCenter.Providers.StorageProvider;

public static class StoragePaths
{
    public static string NormalizePrefix(string? prefix)
    {
        var parts = (prefix ?? "").Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Any(p => p is "." or ".." || p.Any(c => !char.IsLetterOrDigit(c) && c is not ('-' or '_' or '.'))))
            throw new ArgumentException("存储前缀必须是相对路径，不能包含路径跳转或特殊字符", nameof(prefix));
        return string.Join('/', parts);
    }

    public static string ObjectKey(string prefix, string filename)
    {
        if (string.IsNullOrWhiteSpace(filename) || filename is "." or ".."
            || filename.Any(c => !char.IsLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            throw new ArgumentException("文件名错误", nameof(filename));
        var normalized = NormalizePrefix(prefix);
        return normalized.Length == 0 ? filename : normalized + "/" + filename;
    }

    public static string NewFilename(string extension)
    {
        if (string.IsNullOrWhiteSpace(extension) || !extension.All(char.IsLetterOrDigit))
            throw new ArgumentException("扩展名错误", nameof(extension));
        return $"{Guid.NewGuid():N}-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}.{extension}";
    }
}
