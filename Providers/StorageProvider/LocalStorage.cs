namespace AuthCenter.Providers.StorageProvider;

public class LocalStorage(string prefix, string baseDir) : IStorageProvider
{
    private readonly string _prefix = StoragePaths.NormalizePrefix(prefix);
    private readonly string _baseDir = Path.GetFullPath(baseDir);

    public async Task<StorageFileInfo> AddFile(Stream fileStream, string filename, string extension)
    {
        var newFilename = StoragePaths.NewFilename(extension);
        var key = StoragePaths.ObjectKey(_prefix, newFilename);
        var storagePath = ResolvePath(newFilename);
        Directory.CreateDirectory(Path.GetDirectoryName(storagePath)!);
        await using (var fs = new FileStream(storagePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            await fileStream.CopyToAsync(fs);
        return new StorageFileInfo { Name = newFilename, Path = "/api/static/" + key };
    }

    public Task<bool> RemoveFile(string filename)
    {
        string path;
        try { path = ResolvePath(filename); }
        catch (ArgumentException) { return Task.FromResult(false); }
        if (!File.Exists(path)) return Task.FromResult(false);
        File.Delete(path);
        return Task.FromResult(true);
    }

    private string ResolvePath(string filename)
    {
        var key = StoragePaths.ObjectKey(_prefix, filename);
        var fullPath = Path.GetFullPath(Path.Combine(_baseDir, key.Replace('/', Path.DirectorySeparatorChar)));
        var root = Path.TrimEndingDirectorySeparator(_baseDir) + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(root, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new ArgumentException("文件路径超出存储根目录", nameof(filename));
        return fullPath;
    }
}
