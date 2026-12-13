using Amazon;
using Amazon.S3;
using Amazon.S3.Model;

namespace AuthCenter.Providers.StorageProvider;

public class S3(string accessKey, string accessSecret, string endpoint, string bucket, string region,
    string prefix, string urlStyle, IAmazonS3? client = null) : IStorageProvider
{
    private readonly string _prefix = StoragePaths.NormalizePrefix(prefix);
    private readonly IAmazonS3 _client = client ?? new AmazonS3Client(accessKey, accessSecret, new AmazonS3Config
    {
        RegionEndpoint = RegionEndpoint.GetBySystemName(region),
        ServiceURL = endpoint,
        ForcePathStyle = urlStyle != "Virtual-Host",
        RequestChecksumCalculation = Amazon.Runtime.RequestChecksumCalculation.WHEN_REQUIRED,
    });

    public async Task<StorageFileInfo> AddFile(Stream fileStream, string filename, string extension)
    {
        var newFilename = StoragePaths.NewFilename(extension);
        var key = StoragePaths.ObjectKey(_prefix, newFilename);
        var request = new PutObjectRequest
        {
            BucketName = bucket,
            Key = key,
            InputStream = fileStream,
            // Public access is a bucket-policy decision; do not send incompatible object ACLs.
        };
        await _client.PutObjectAsync(request);
        return new StorageFileInfo { Name = newFilename, Path = BuildPublicUrl(endpoint, bucket, key, urlStyle) };
    }

    public async Task<bool> RemoveFile(string filename)
    {
        string key;
        try { key = StoragePaths.ObjectKey(_prefix, filename); }
        catch (ArgumentException) { return false; }
        await _client.DeleteObjectAsync(new DeleteObjectRequest { BucketName = bucket, Key = key });
        return true;
    }

    public static string BuildPublicUrl(string endpoint, string bucket, string key, string urlStyle)
    {
        var builder = new UriBuilder(endpoint);
        if (builder.Scheme is not ("http" or "https") || builder.UserName.Length > 0 || builder.Password.Length > 0)
            throw new ArgumentException("S3 endpoint必须是HTTP(S)地址", nameof(endpoint));
        var basePath = builder.Path.TrimEnd('/');
        if (urlStyle == "Virtual-Host")
        {
            builder.Host = bucket + "." + builder.Host;
            builder.Path = basePath + "/" + key;
        }
        else builder.Path = basePath + "/" + bucket + "/" + key;
        builder.Query = "";
        builder.Fragment = "";
        return builder.Uri.AbsoluteUri;
    }
}
