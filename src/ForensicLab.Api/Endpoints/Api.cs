using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForensicLab.Api.Data;
using ForensicLab.Api.Domain;
using ForensicLab.Api.Reports;
using ForensicLab.Api.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace ForensicLab.Api.Endpoints;

public static class Api
{
    private static readonly string[] Severities = ["critical", "high", "medium", "low", "info"];

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api/v1").AddEndpointFilter<AccessFilter>();
        app.MapGet("/health", async (LabDb db) => await db.Database.CanConnectAsync()
            ? Results.Ok(new { status = "ok" })
            : Results.Json(new { status = "banco indisponível" }, statusCode: 503));

        // Casos ---------------------------------------------------------------------------

        api.MapGet("/cases", async (LabDb db) =>
        {
            var cases = await db.Cases.AsNoTracking().Include(c => c.Evidence).OrderByDescending(c => c.CreatedAt).ToListAsync();
            var events = await db.Timeline.GroupBy(t => t.CaseId).Select(g => new { g.Key, N = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.N);
            var findings = await db.Findings.GroupBy(f => f.CaseId).Select(g => new { g.Key, N = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.N);
            return cases.Select(c => CaseOut.From(c, events.GetValueOrDefault(c.Id), findings.GetValueOrDefault(c.Id)));
        });

        api.MapPost("/cases", async (CaseIn body, LabDb db, CustodyChain chain, TimeProvider clock, HttpContext http) =>
        {
            if (string.IsNullOrWhiteSpace(body.Title) || body.Title.Trim().Length < 3)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["title"] = ["informe um título"] });
            var now = clock.GetUtcNow().UtcDateTime;
            var year = now.Year.ToString();
            return await chain.InTransactionAsync(async () =>
            {
                var seq = await db.Cases.CountAsync(c => c.Number.StartsWith(year + "-")) + 1;
                var c = new Case
                {
                    Number = $"{year}-{seq:0000}",
                    Title = body.Title.Trim(),
                    Description = body.Description?.Trim() ?? "",
                    LeadInvestigator = string.IsNullOrWhiteSpace(body.LeadInvestigator) ? Actor(http) : body.LeadInvestigator.Trim(),
                    CreatedAt = now,
                };
                db.Cases.Add(c);
                await db.SaveChangesAsync();
                await chain.AppendAsync(c.Id, null, "caso aberto", Actor(http), $"{c.Number}: {c.Title}");
                return Results.Created($"/api/v1/cases/{c.Id}", CaseOut.From(c, 0, 0));
            });
        });

        api.MapGet("/cases/{id:int}", async (int id, LabDb db) =>
        {
            var c = await db.Cases.AsNoTracking().Include(x => x.Evidence).FirstOrDefaultAsync(x => x.Id == id);
            if (c is null) return Results.NotFound();
            return Results.Ok(CaseOut.From(c, await db.Timeline.CountAsync(t => t.CaseId == id), await db.Findings.CountAsync(f => f.CaseId == id)));
        });

        api.MapPatch("/cases/{id:int}", async (int id, CasePatch body, LabDb db, CustodyChain chain, TimeProvider clock, HttpContext http) => await chain.InTransactionAsync(async () =>
        {
            var c = await db.Cases.Include(x => x.Evidence).FirstOrDefaultAsync(x => x.Id == id);
            if (c is null) return Results.NotFound();
            if (body.Title is not null && body.Title.Trim().Length < 3)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["title"] = ["informe um título"] });

            // Tudo que recusa o pedido vem antes da primeira gravação.
            if (body.Status == CaseStatus.Closed && string.IsNullOrWhiteSpace(body.Conclusion ?? c.Conclusion))
                return Results.Problem("registre a conclusão antes de encerrar o caso", statusCode: 422);

            var edited = new List<string>();
            void Edit(string label, string? value, string current, Action<string> set)
            {
                if (value?.Trim() is not { } text || text == current) return;
                set(text);
                edited.Add(label);
            }
            Edit("título", body.Title, c.Title, v => c.Title = v);
            Edit("escopo", body.Description, c.Description, v => c.Description = v);
            Edit("responsável", body.LeadInvestigator, c.LeadInvestigator, v => c.LeadInvestigator = v);
            Edit("conclusão", body.Conclusion, c.Conclusion, v => c.Conclusion = v);
            if (edited.Count > 0)
            {
                if (c.Status == CaseStatus.Closed && body.Status != CaseStatus.Open) return ClosedCase();
                await chain.AppendAsync(c.Id, null, "caso alterado", Actor(http), string.Join(", ", edited));
            }
            if (body.Status is { } status && status != c.Status)
            {
                c.Status = status;
                c.ClosedAt = status == CaseStatus.Closed ? clock.GetUtcNow().UtcDateTime : null;
                await chain.AppendAsync(c.Id, null, status == CaseStatus.Closed ? "caso encerrado" : "caso reaberto", Actor(http),
                    status == CaseStatus.Closed ? c.Conclusion : "");
            }
            await db.SaveChangesAsync();
            return Results.Ok(CaseOut.From(c, await db.Timeline.CountAsync(t => t.CaseId == id), await db.Findings.CountAsync(f => f.CaseId == id)));
        }));

        // Evidências ----------------------------------------------------------------------

        api.MapGet("/cases/{id:int}/evidence", async (int id, LabDb db) =>
            (await db.Evidence.AsNoTracking().Where(e => e.CaseId == id).OrderBy(e => e.Id).ToListAsync()).Select(EvidenceOut.From));

        api.MapPost("/cases/{id:int}/evidence", async (int id, [FromForm] IFormFile file, [FromForm] string? description,
            [FromForm] EvidenceKind? kind, [FromForm] string? source, [FromForm] DateTime? acquiredAt, [FromForm] string? expectedSha256,
            LabDb db, EvidenceStore store, CustodyChain chain, TimeProvider clock, HttpContext http) =>
        {
            var c = await db.Cases.FindAsync(id);
            if (c is null) return Results.NotFound();
            if (c.Status == CaseStatus.Closed) return ClosedCase();

            await using var stream = file.OpenReadStream();
            StoredFile saved;
            try
            {
                saved = await store.SaveAsync(stream, http.RequestAborted);
            }
            catch (StoredCopyAlteredException e)
            {
                await chain.AppendAsync(id, null, "recebimento recusado", Actor(http), $"{file.FileName}: {e.Message}");
                return Results.Problem($"{e.Message}. Verifique a integridade das evidências com esse hash antes de registrar outra.", statusCode: 409);
            }
            var expected = expectedSha256?.Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(expected) && expected != saved.Sha256)
            {
                // O arquivo que chegou não é o que foi adquirido: recusa e deixa registrado.
                await chain.AppendAsync(id, null, "recebimento recusado", Actor(http),
                    $"{file.FileName}: SHA-256 recebido {saved.Sha256} difere do informado na aquisição {expected}");
                return Results.Problem($"o SHA-256 do arquivo recebido ({saved.Sha256}) não confere com o informado na aquisição", statusCode: 422);
            }

            // O envio pode levar minutos. Só a gravação fica na transação, e o estado do caso é lido de novo.
            return await chain.InTransactionAsync(async () =>
            {
                await db.Entry(c).ReloadAsync();
                if (c.Status == CaseStatus.Closed) return ClosedCase();
                var now = clock.GetUtcNow().UtcDateTime;
                var e = new Evidence
                {
                    CaseId = id,
                    Label = await NextLabel(db, id),
                    Description = description?.Trim() ?? "",
                    Kind = kind ?? EvidenceKind.File,
                    OriginalName = Path.GetFileName(file.FileName),
                    Size = saved.Size, Md5 = saved.Md5, Sha1 = saved.Sha1, Sha256 = saved.Sha256,
                    StoredPath = saved.Path,
                    Source = source?.Trim() ?? "",
                    AcquiredBy = Actor(http),
                    AcquiredAt = acquiredAt?.ToUniversalTime() ?? now,
                    RegisteredAt = now,
                    LastVerification = string.IsNullOrEmpty(expected) ? Verification.NotVerified : Verification.Intact,
                    LastVerifiedAt = string.IsNullOrEmpty(expected) ? null : now,
                };
                db.Evidence.Add(e);
                await db.SaveChangesAsync();
                await chain.AppendAsync(id, e.Id, "evidência registrada", Actor(http),
                    $"{e.Label} {e.OriginalName} ({e.Size} bytes) SHA-256 {e.Sha256}"
                    + (string.IsNullOrEmpty(expected) ? "" : "; confere com o hash da aquisição"));
                return Results.Created($"/api/v1/evidence/{e.Id}", EvidenceOut.From(e));
            });
        }).DisableAntiforgery();

        api.MapPost("/cases/{id:int}/evidence/external", async (int id, ExternalEvidenceIn body, LabDb db, CustodyChain chain,
            TimeProvider clock, HttpContext http) => await chain.InTransactionAsync(async () =>
        {
            var c = await db.Cases.FindAsync(id);
            if (c is null) return Results.NotFound();
            if (c.Status == CaseStatus.Closed) return ClosedCase();
            if (Missing(("description", body.Description), ("originalName", body.OriginalName), ("sha256", body.Sha256),
                ("source", body.Source), ("acquiredBy", body.AcquiredBy)) is { } missing) return missing;
            var sha = body.Sha256.Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["sha256"] = ["SHA-256 inválido"] });
            var e = new Evidence
            {
                CaseId = id, Label = await NextLabel(db, id), Description = body.Description, Kind = body.Kind,
                OriginalName = body.OriginalName, Size = body.Size, Sha256 = sha,
                Md5 = body.Md5?.ToLowerInvariant() ?? "", Sha1 = body.Sha1?.ToLowerInvariant() ?? "",
                Source = body.Source, AcquiredBy = body.AcquiredBy, AcquiredAt = body.AcquiredAt.ToUniversalTime(),
                RegisteredAt = clock.GetUtcNow().UtcDateTime, LastVerification = Verification.External,
            };
            db.Evidence.Add(e);
            await db.SaveChangesAsync();
            await chain.AppendAsync(id, e.Id, "evidência externa registrada", Actor(http),
                $"{e.Label} {e.OriginalName} ({e.Size} bytes) SHA-256 {e.Sha256}, guardada em {e.Source}");
            return Results.Created($"/api/v1/evidence/{e.Id}", EvidenceOut.From(e));
        }));

        api.MapPost("/evidence/{id:int}/verify", async (int id, LabDb db, EvidenceStore store, CustodyChain chain, TimeProvider clock, HttpContext http) =>
        {
            var e = await db.Evidence.FindAsync(id);
            if (e is null) return Results.NotFound();
            if (e.StoredPath == "") return Results.Problem("evidência externa: verifique o hash na mídia original", statusCode: 409);
            var current = await store.RehashAsync(e.StoredPath, http.RequestAborted);
            return await chain.InTransactionAsync(async () =>
            {
                e.LastVerification = current is null ? Verification.Missing : current == e.Sha256 ? Verification.Intact : Verification.Mismatch;
                e.LastVerifiedAt = clock.GetUtcNow().UtcDateTime;
                await db.SaveChangesAsync();
                var detail = e.LastVerification switch
                {
                    Verification.Intact => $"{e.Label} íntegra: SHA-256 {current}",
                    Verification.Missing => $"{e.Label} não encontrada no armazenamento",
                    _ => $"{e.Label} ALTERADA: esperado {e.Sha256}, calculado {current}",
                };
                await chain.AppendAsync(e.CaseId, e.Id, "integridade verificada", Actor(http), detail);
                return Results.Ok(new { evidence = EvidenceOut.From(e), current, intact = e.LastVerification == Verification.Intact });
            });
        });

        api.MapGet("/evidence/{id:int}/download", async (int id, LabDb db, EvidenceStore store, CustodyChain chain, HttpContext http) =>
        {
            var e = await db.Evidence.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
            if (e is null || e.StoredPath == "") return Results.NotFound();
            if (!File.Exists(store.FullPath(e.StoredPath)))
                return Results.Problem($"{e.Label} não está no armazenamento; registre uma verificação de integridade", statusCode: 409);
            await chain.AppendAsync(e.CaseId, e.Id, "cópia retirada", Actor(http), $"{e.Label} baixada para análise");
            return Results.File(store.FullPath(e.StoredPath), "application/octet-stream", e.OriginalName);
        });

        // Custódia ------------------------------------------------------------------------

        api.MapGet("/cases/{id:int}/custody", async (int id, LabDb db) =>
            await db.Custody.AsNoTracking().Where(c => c.CaseId == id).OrderBy(c => c.Seq).ToListAsync());

        api.MapGet("/cases/{id:int}/custody/verify", async (int id, LabDb db, CustodyChain chain) =>
            await db.Cases.AnyAsync(c => c.Id == id) ? Results.Ok(await chain.VerifyAsync(id)) : Results.NotFound());

        api.MapPost("/cases/{id:int}/custody", async (int id, CustodyIn body, LabDb db, CustodyChain chain, HttpContext http) =>
        {
            if (!Actions.Manual.Contains(body.Action))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["action"] = [$"use uma de: {string.Join(", ", Actions.Manual)}"] });
            if (string.IsNullOrWhiteSpace(body.Details))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["details"] = ["descreva o que aconteceu"] });
            if (!await db.Cases.AnyAsync(c => c.Id == id)) return Results.NotFound();
            if (body.EvidenceId is { } ev && !await db.Evidence.AnyAsync(e => e.Id == ev && e.CaseId == id))
                return Results.NotFound();
            var e = await chain.AppendAsync(id, body.EvidenceId, body.Action, Actor(http), body.Details.Trim());
            return Results.Created($"/api/v1/cases/{id}/custody", e);
        });

        // Linha do tempo e achados --------------------------------------------------------

        api.MapPost("/cases/{id:int}/analysis", async (int id, AnalysisIn body, LabDb db, CustodyChain chain, TimeProvider clock, HttpContext http) => await chain.InTransactionAsync(async () =>
        {
            if (await db.Cases.FindAsync(id) is not { } target) return Results.NotFound();
            if (target.Status == CaseStatus.Closed) return ClosedCase();
            if (body.Events is null || body.Findings is null || string.IsNullOrWhiteSpace(body.Analyzer))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["analysis"] = ["informe analyzer, events e findings"] });
            Evidence? source = null;
            if (body.EvidenceId is { } ev)
            {
                source = await db.Evidence.FirstOrDefaultAsync(e => e.Id == ev && e.CaseId == id);
                if (source is null) return Results.NotFound();
            }
            if (body.Events.Count > 500_000) return Results.Problem("lote grande demais; envie em partes", statusCode: 413);
            var bad = body.Findings.Where(f => !Severities.Contains(f.Severity)).Select(f => f.RuleId).ToList();
            if (bad.Count > 0)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["severity"] = [$"severidade inválida em {string.Join(", ", bad)}"] });

            // O hash do lote entra na custódia: prova qual resultado de análise foi importado, e só uma vez.
            var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(body))));
            if (await db.Custody.AnyAsync(e => e.CaseId == id && e.Action == "análise importada" && e.Details.Contains(digest)))
                return Results.Problem("esta análise já foi importada neste caso", statusCode: 409);

            db.ChangeTracker.AutoDetectChangesEnabled = false;
            db.Timeline.AddRange(body.Events.Select(e => new TimelineEvent
            {
                CaseId = id, EvidenceId = body.EvidenceId, Ref = e.Ref, Timestamp = e.Timestamp.ToUniversalTime(),
                Source = e.Source, Kind = e.Kind, Host = e.Host ?? "", User = e.User ?? "", Ip = e.Ip ?? "",
                Message = e.Message, Raw = e.Raw ?? "",
            }));
            var now = clock.GetUtcNow().UtcDateTime;
            db.Findings.AddRange(body.Findings.Select(f => new Finding
            {
                CaseId = id, RuleId = f.RuleId, Title = f.Title, Severity = f.Severity, Technique = f.Technique ?? "",
                Summary = f.Summary, FirstSeen = f.FirstSeen.ToUniversalTime(), LastSeen = f.LastSeen.ToUniversalTime(),
                EventRefs = f.EventRefs, CreatedAt = now,
            }));
            await db.SaveChangesAsync();

            await chain.AppendAsync(id, body.EvidenceId, "análise importada", Actor(http),
                $"{body.Events.Count} eventos e {body.Findings.Count} achados" + (source is null ? "" : $" de {source.Label}")
                + $" por {body.Analyzer}; SHA-256 do lote {digest}");
            return Results.Ok(new { events = body.Events.Count, findings = body.Findings.Count, sha256 = digest });
        }));

        api.MapGet("/cases/{id:int}/timeline", async (int id, LabDb db, DateTime? from, DateTime? to, string? source, string? kind,
            string? q, string? ip, string? user, string? refs, int? limit, int? offset) =>
        {
            var query = db.Timeline.AsNoTracking().Where(t => t.CaseId == id);
            if (from is { } f) query = query.Where(t => t.Timestamp >= f.ToUniversalTime());
            if (to is { } t2) query = query.Where(t => t.Timestamp <= t2.ToUniversalTime());
            if (!string.IsNullOrEmpty(source)) query = query.Where(t => t.Source == source);
            if (!string.IsNullOrEmpty(kind)) query = query.Where(t => t.Kind == kind);
            if (!string.IsNullOrEmpty(ip)) query = query.Where(t => t.Ip == ip);
            if (!string.IsNullOrEmpty(user)) query = query.Where(t => t.User == user);
            // Porcentagem e sublinhado aparecem em log e precisam ser procurados como texto.
            var pattern = $"%{q?.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_")}%";
            if (!string.IsNullOrEmpty(q)) query = query.Where(t => EF.Functions.Like(t.Message, pattern, "\\"));
            if (!string.IsNullOrEmpty(refs))
            {
                var list = refs.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                query = query.Where(t => list.Contains(t.Ref));
            }
            var total = await query.CountAsync();
            var items = await query.OrderBy(t => t.Timestamp).ThenBy(t => t.Id)
                .Skip(Math.Max(0, offset ?? 0)).Take(Math.Clamp(limit ?? 200, 1, 1000)).ToListAsync();
            return Results.Ok(new { total, items });
        });

        api.MapGet("/cases/{id:int}/timeline/summary", async (int id, LabDb db) =>
        {
            var stamps = await db.Timeline.AsNoTracking().Where(t => t.CaseId == id)
                .Select(t => new { t.Timestamp, t.Source, t.Kind }).ToListAsync();
            if (stamps.Count == 0) return Results.Ok(new { total = 0 });
            var first = stamps.Min(s => s.Timestamp);
            var last = stamps.Max(s => s.Timestamp);
            // Granularidade que dá no máximo ~120 barras: minutos para um incidente de horas, dias para meses.
            long[] sizes = [60, 300, 900, 3600, 21600, 86400];
            var span = (last - first).TotalSeconds;
            var size = sizes.FirstOrDefault(x => span / x <= 120, 86400);
            DateTime Bucket(DateTime t) => new(t.Ticks - t.Ticks % (size * TimeSpan.TicksPerSecond), DateTimeKind.Utc);
            return Results.Ok(new
            {
                total = stamps.Count, first, last, bucketSeconds = size,
                histogram = stamps.GroupBy(s => Bucket(s.Timestamp)).OrderBy(g => g.Key).Select(g => new { at = g.Key, count = g.Count() }),
                sources = stamps.GroupBy(s => s.Source).ToDictionary(g => g.Key, g => g.Count()),
                kinds = stamps.GroupBy(s => s.Kind).OrderByDescending(g => g.Count()).ToDictionary(g => g.Key, g => g.Count()),
            });
        });

        api.MapGet("/cases/{id:int}/findings", async (int id, LabDb db) =>
        {
            var list = await db.Findings.AsNoTracking().Where(f => f.CaseId == id).ToListAsync();
            return list.OrderBy(f => Array.IndexOf(Severities, f.Severity)).ThenBy(f => f.FirstSeen);
        });

        // Relatório -----------------------------------------------------------------------

        api.MapGet("/cases/{id:int}/report", async (int id, string? format, LabDb db, CustodyChain chain, TimeProvider clock, HttpContext http) =>
        {
            var c = await db.Cases.AsNoTracking().Include(x => x.Evidence).FirstOrDefaultAsync(x => x.Id == id);
            if (c is null) return Results.NotFound();
            var data = new ReportData(c,
                await db.Findings.AsNoTracking().Where(f => f.CaseId == id).ToListAsync(),
                await db.Custody.AsNoTracking().Where(x => x.CaseId == id).OrderBy(x => x.Seq).ToListAsync(),
                await db.Timeline.AsNoTracking().Where(t => t.CaseId == id).ToListAsync(),
                await chain.VerifyAsync(id), clock.GetUtcNow().UtcDateTime, Actor(http));
            var html = format != "md";
            var text = html ? CaseReport.Html(data) : CaseReport.Markdown(data);
            var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
            await chain.AppendAsync(id, null, "relatório emitido", Actor(http), $"{(html ? "HTML" : "Markdown")} SHA-256 {digest}");
            http.Response.Headers["X-Report-Sha256"] = digest;
            return Results.Text(text, html ? "text/html; charset=utf-8" : "text/markdown; charset=utf-8");
        });
    }

    private static IResult ClosedCase() =>
        Results.Problem("caso encerrado não pode ser alterado; reabra o caso, e a reabertura fica na custódia", statusCode: 409);

    private static IResult? Missing(params (string Field, string? Value)[] fields)
    {
        var errors = fields.Where(f => f.Value is null).ToDictionary(f => f.Field, _ => new[] { "campo obrigatório" });
        return errors.Count == 0 ? null : Results.ValidationProblem(errors);
    }

    private static async Task<string> NextLabel(LabDb db, int caseId) =>
        $"E-{await db.Evidence.CountAsync(e => e.CaseId == caseId) + 1:000}";

    /// <summary>
    /// Quem está agindo. Cabeçalho HTTP só aceita ASCII, então nomes com acento chegam em
    /// percent-encoding (Lu%C3%ADsa) e são decodificados aqui.
    /// </summary>
    internal static string Actor(HttpContext http)
    {
        if (!http.Request.Headers.TryGetValue("X-Investigator", out var v) || string.IsNullOrWhiteSpace(v))
            return "não identificado";
        string name;
        try { name = Uri.UnescapeDataString(v.ToString()); }
        catch (UriFormatException) { name = v.ToString(); }
        name = new string(name.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return name.Length == 0 ? "não identificado" : name[..Math.Min(name.Length, 80)];
    }
}

/// <summary>Com ForensicLab:ApiKey configurada, toda rota exige a chave; escrita exige também quem está agindo.</summary>
public class AccessFilter(IConfiguration config) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var http = ctx.HttpContext;
        var key = config["ForensicLab:ApiKey"];
        if (!string.IsNullOrEmpty(key))
        {
            var given = http.Request.Headers["X-Api-Key"].ToString();
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(given), Encoding.UTF8.GetBytes(key)))
                return Results.Problem("X-Api-Key ausente ou inválida", statusCode: 401);
        }
        if (!HttpMethods.IsGet(http.Request.Method) && Api.Actor(http) == "não identificado")
            return Results.Problem("informe quem está agindo no cabeçalho X-Investigator: a custódia registra o responsável", statusCode: 400);
        return await next(ctx);
    }
}
