using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Services;

public static class SshPublicKeyParser
{
    public static bool TryParse(string? input, out string publicKey, out string fingerprint)
    {
        publicKey = fingerprint = string.Empty;
        if (input is null || input.Length > 16384) return false;

        // A .pub file normally ends in one LF or CRLF; embedded line breaks are not allowed.
        var line = input.EndsWith("\r\n", StringComparison.Ordinal) ? input[..^2]
            : input.EndsWith('\n') ? input[..^1] : input;
        if (line.Any(c => c != '\t' && (char.IsControl(c) || c is '\u2028' or '\u2029'))) return false;
        var parts = line.Trim(' ', '\t').Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return false;
        var type = parts[0];
        if (type is not ("ssh-ed25519" or "ssh-rsa" or "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384" or "ecdsa-sha2-nistp521")) return false;

        var buffer = new byte[parts[1].Length];
        if (!Convert.TryFromBase64String(parts[1], buffer, out var length)) return false;
        var blob = buffer.AsSpan(0, length);
        ReadOnlySpan<byte> remaining = blob;
        if (!ReadField(ref remaining, out var name) || !name.SequenceEqual(Encoding.ASCII.GetBytes(type))
            || !ReadField(ref remaining, out var first)) return false;
        if (type == "ssh-ed25519")
        {
            if (first.Length != 32) return false;
        }
        else
        {
            if (!ReadField(ref remaining, out var second)) return false;
            if (type == "ssh-rsa")
            {
                // RFC 4253: e and n are positive SSH mpints (signed, big endian).
                if (!IsPositiveOddMpInt(first) || !IsPositiveOddMpInt(second)) return false;
            }
            else if (!IsCurvePoint(type, first, second)) return false;
        }
        if (!remaining.IsEmpty) return false;

        publicKey = type + " " + Convert.ToBase64String(blob) + (parts.Length == 3 ? " " + parts[2] : "");
        fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');
        return true;
    }

    private static bool ReadField(ref ReadOnlySpan<byte> data, out ReadOnlySpan<byte> field)
    {
        field = default;
        if (data.Length < 4) return false;
        var length = BinaryPrimitives.ReadUInt32BigEndian(data);
        if (length > data.Length - 4) return false;
        field = data.Slice(4, (int)length);
        data = data[(4 + (int)length)..];
        return true;
    }

    private static bool IsPositiveOddMpInt(ReadOnlySpan<byte> value) => !value.IsEmpty
        && value[0] < 128 && (value[0] != 0 || (value.Length > 1 && value[1] >= 128))
        && (value[^1] & 1) != 0 && (value.Length != 1 || value[0] > 1);

    private static bool IsCurvePoint(string type, ReadOnlySpan<byte> name, ReadOnlySpan<byte> point)
    {
        if (!name.SequenceEqual(Encoding.ASCII.GetBytes(type["ecdsa-sha2-".Length..]))) return false;
        var (size, curve) = type switch
        {
            "ecdsa-sha2-nistp256" => (32, ECCurve.NamedCurves.nistP256),
            "ecdsa-sha2-nistp384" => (48, ECCurve.NamedCurves.nistP384),
            _ => (66, ECCurve.NamedCurves.nistP521)
        };
        if (point.Length != 1 + 2 * size || point[0] != 4) return false;
        try
        {
            using var key = ECDsa.Create(new ECParameters
            {
                Curve = curve, Q = new ECPoint { X = point.Slice(1, size).ToArray(), Y = point[(1 + size)..].ToArray() }
            });
            return true;
        }
        catch (CryptographicException) { return false; }
    }
}
