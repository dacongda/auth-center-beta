using AuthCenter.Services;
using Xunit;

namespace AuthCenter.Tests;

public class SshPublicKeyParserTests
{
    private const string Ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    private const string Ec = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=";
    private const string Rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCmM9TgdcCy7qgy6zEzN7vCzoIsh3N8/JEQcBGY4K5+6uehYNFzzYBnubsBlb7Q/f5gc4qKdLRaWgHjK7sL/72g4K1MJWzZ+P9Sollm5zizh4385n4iUQcG3vr+vfYmZzs4SWgwii0e6bm4upb9nKlSZK5CqdRc62umotMJAOBR8w==";

    // Expected values from OpenSSH ssh-keygen -lf, not from the parser under test.
    [Theory]
    [InlineData(Ed, "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8")]
    [InlineData(Ec, "SHA256:SFMVDOrhOSBssOVH9hIcK/Z2XVf1oSVMjNCL8u2aICY")]
    [InlineData(Rsa, "SHA256:976X0Tq/wIgk6CMNnWyzRNBQ3oxjpuO3ne6ooGW4RK4")]
    public void FingerprintIdentifiesKeyNotComment(string key, string expected)
    {
        foreach (var comment in new[] { "", "工作 laptop", "备用  key" })
        {
            Assert.True(SshPublicKeyParser.TryParse(key.Replace(" ", "\t") + "   " + comment + "\r\n", out var normalized, out var fingerprint));
            Assert.Equal((key + " " + comment).TrimEnd(), normalized);
            Assert.Equal(expected, fingerprint);
        }
    }

    [Fact]
    public void RejectsNonKeyInputAndMalformedWireFields()
    {
        var edBlob = Ed.Split(' ')[1];
        foreach (var input in new[] { null, "", "-----BEGIN OPENSSH PRIVATE KEY-----", "restrict " + Ed,
            Ed + "\r\n" + Ed, Ed + "\0comment", Ed + new string(' ', 16384), "ssh-ed25519 !",
            "ssh-rsa " + edBlob, "ssh-ed25519 /////w==", Ed[..^4], Ed + "AAAA" })
        {
            Assert.False(SshPublicKeyParser.TryParse(input, out var key, out var fingerprint));
            Assert.Empty(key);
            Assert.Empty(fingerprint);
        }
    }
}
