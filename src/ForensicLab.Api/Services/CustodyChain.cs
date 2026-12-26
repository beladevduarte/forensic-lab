using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ForensicLab.Api.Data;
using ForensicLab.Api.Domain;
using Microsoft.EntityFrameworkCore;

namespace ForensicLab.Api.Services;

public record ChainCheck(bool Valid, int Events, int? BrokenAtSeq, string Reason, string? HeadHash);

/// <summary>Cadeia de custódia encadeada por SHA-256, uma por caso.</summary>
public class CustodyChain(LabDb db, TimeProvider clock)
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    // Um escritor por vez: duas inclusões simultâneas pegariam o mesmo "anterior".
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static string ComputeHash(CustodyEvent e)
    {
        var canonical = string.Join('\u001f',
            e.Seq.ToString(CultureInfo.InvariantCulture),
            e.CaseId.ToString(CultureInfo.InvariantCulture),
            e.EvidenceId?.ToString(CultureInfo.InvariantCulture) ?? "",
            e.Action, e.Actor,
            e.At.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture),
            e.Details, e.PrevHash);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>
    /// Executa uma mudança e o registro de custódia dela na mesma transação: ou os dois ficam
    /// gravados, ou nenhum. Também é aqui que a numeração de casos e rótulos fica livre de corrida.
    /// </summary>
    public async Task<T> InTransactionAsync<T>(Func<Task<T>> work, CancellationToken ct = default)
    {
        await Gate.WaitAsync(ct);
        try
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var result = await work();
            await tx.CommitAsync(ct);
            return result;
        }
        finally
        {
            Gate.Release();
        }
    }

    public Task<CustodyEvent> AppendAsync(int caseId, int? evidenceId, string action, string actor, string details,
        CancellationToken ct = default) =>
        db.Database.CurrentTransaction is null
            ? InTransactionAsync(() => InsertAsync(caseId, evidenceId, action, actor, details, ct), ct)
            : InsertAsync(caseId, evidenceId, action, actor, details, ct);

    private async Task<CustodyEvent> InsertAsync(int caseId, int? evidenceId, string action, string actor, string details, CancellationToken ct)
    {
        var last = await db.Custody.Where(c => c.CaseId == caseId).OrderByDescending(c => c.Seq).FirstOrDefaultAsync(ct);
        var e = new CustodyEvent
        {
            CaseId = caseId,
            EvidenceId = evidenceId,
            Seq = (last?.Seq ?? 0) + 1,
            Action = action,
            Actor = actor,
            // Precisão de microssegundo para o valor gravado e o hasheado serem idênticos.
            At = TruncateToMicroseconds(clock.GetUtcNow().UtcDateTime),
            Details = details,
            PrevHash = last?.Hash ?? Genesis,
        };
        e.Hash = ComputeHash(e);
        db.Custody.Add(e);
        await db.SaveChangesAsync(ct);
        return e;
    }

    public async Task<ChainCheck> VerifyAsync(int caseId, CancellationToken ct = default)
    {
        var events = await db.Custody.AsNoTracking().Where(c => c.CaseId == caseId).OrderBy(c => c.Seq).ToListAsync(ct);
        // Todo caso nasce com o registro de abertura. Nenhum registro quer dizer que a cadeia foi apagada.
        return events.Count == 0 ? new(false, 0, 1, "nenhum registro: a cadeia foi apagada", null) : Verify(events);
    }

    public static ChainCheck Verify(IReadOnlyList<CustodyEvent> events)
    {
        var prev = Genesis;
        for (var i = 0; i < events.Count; i++)
        {
            var e = events[i];
            if (e.Seq != i + 1)
                return new(false, events.Count, e.Seq, $"sequência pulou de {i} para {e.Seq}: evento removido", null);
            if (e.PrevHash != prev)
                return new(false, events.Count, e.Seq, "o elo com o evento anterior não confere", null);
            if (ComputeHash(e) != e.Hash)
                return new(false, events.Count, e.Seq, "o conteúdo do evento foi alterado depois de gravado", null);
            prev = e.Hash;
        }
        return new(true, events.Count, null, "", events.Count > 0 ? prev : null);
    }

    private static DateTime TruncateToMicroseconds(DateTime t) => new(t.Ticks - t.Ticks % 10, DateTimeKind.Utc);
}
