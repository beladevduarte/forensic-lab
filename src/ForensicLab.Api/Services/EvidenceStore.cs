using System.Security.Cryptography;

namespace ForensicLab.Api.Services;

/// <summary>O arquivo já guardado sob este hash foi alterado no disco.</summary>
public class StoredCopyAlteredException(string sha256)
    : Exception($"a cópia já guardada com o SHA-256 {sha256} foi alterada no armazenamento");

public record StoredFile(string Path, long Size, string Md5, string Sha1, string Sha256);

/// <summary>
/// Armazenamento endereçado por conteúdo: o arquivo vive em store/ab/cd/&lt;sha256&gt;. O nome é o
/// próprio hash, então duas cópias iguais ocupam o espaço de uma e um arquivo trocado não
/// consegue se passar pelo original.
/// </summary>
public class EvidenceStore(string root)
{
    public string Root { get; } = Directory.CreateDirectory(root).FullName;

    /// <summary>Grava o fluxo calculando MD5, SHA-1 e SHA-256 numa única leitura.</summary>
    public async Task<StoredFile> SaveAsync(Stream input, CancellationToken ct = default)
    {
        var temp = Path.Combine(Root, $".recebendo-{Guid.NewGuid():N}");
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long size = 0;
        try
        {
            await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            {
                var buffer = new byte[1 << 16];
                int read;
                while ((read = await input.ReadAsync(buffer, ct)) > 0)
                {
                    var chunk = buffer.AsSpan(0, read);
                    md5.AppendData(chunk);
                    sha1.AppendData(chunk);
                    sha256.AppendData(chunk);
                    await output.WriteAsync(buffer.AsMemory(0, read), ct);
                    size += read;
                }
            }
            var hash = Convert.ToHexStringLower(sha256.GetHashAndReset());
            var relative = RelativePath(hash);
            var final = Path.Combine(Root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(final)!);
            if (File.Exists(final))
            {
                // A cópia guardada só serve para a evidência nova se ainda for o mesmo conteúdo.
                if (await RehashAsync(relative, ct) != hash) throw new StoredCopyAlteredException(hash);
                File.Delete(temp);
            }
            else
            {
                File.Move(temp, final);
                File.SetAttributes(final, FileAttributes.ReadOnly);
            }
            return new(relative, size, Convert.ToHexStringLower(md5.GetHashAndReset()),
                Convert.ToHexStringLower(sha1.GetHashAndReset()), hash);
        }
        catch
        {
            if (File.Exists(temp)) File.Delete(temp);
            throw;
        }
    }

    public static string RelativePath(string sha256) => Path.Combine(sha256[..2], sha256[2..4], sha256);

    public string FullPath(string relative) => Path.Combine(Root, relative);

    /// <summary>SHA-256 atual do arquivo guardado, ou null se ele sumiu.</summary>
    public async Task<string?> RehashAsync(string relative, CancellationToken ct = default)
    {
        var path = FullPath(relative);
        if (!File.Exists(path)) return null;
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, ct));
    }
}
