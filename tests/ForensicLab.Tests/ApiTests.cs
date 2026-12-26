using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using ForensicLab.Api.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ForensicLab.Tests;

public class ApiTests : IDisposable
{
    private readonly LabFactory _lab = new();
    private static readonly byte[] Abc = Encoding.ASCII.GetBytes("abc");
    private const string AbcSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    public void Dispose() => _lab.Dispose();

    private async Task<int> NewCase(HttpClient http, string title = "Acesso indevido ao servidor web")
    {
        var r = await http.PostAsJsonAsync("/api/v1/cases", new { title, description = "Intrusão via SSH" });
        Assert.Equal(HttpStatusCode.Created, r.StatusCode);
        return (await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetInt32();
    }

    private static async Task<JsonElement> Json(HttpResponseMessage r) => await r.Content.ReadFromJsonAsync<JsonElement>();

    [Fact]
    public async Task Upload_computes_three_hashes_and_stores_by_content()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var r = await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log"));
        Assert.Equal(HttpStatusCode.Created, r.StatusCode);
        var e = await Json(r);
        Assert.Equal("E-001", e.GetProperty("label").GetString());
        Assert.Equal(AbcSha256, e.GetProperty("sha256").GetString());
        Assert.Equal("a9993e364706816aba3e25717850c26c9cd0d89d", e.GetProperty("sha1").GetString());
        Assert.Equal("900150983cd24fb0d6963f7d28e17f72", e.GetProperty("md5").GetString());
        Assert.Equal("Perita Teste", e.GetProperty("acquiredBy").GetString());

        var stored = Path.Combine(_lab.DataDir, "evidencias", "ba", "78", AbcSha256);
        Assert.True(File.Exists(stored));
        Assert.True(File.GetAttributes(stored).HasFlag(FileAttributes.ReadOnly));

        var second = await Json(await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "copia.log")));
        Assert.Equal("E-002", second.GetProperty("label").GetString());
        Assert.Single(Directory.GetFiles(Path.Combine(_lab.DataDir, "evidencias"), "*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Upload_with_wrong_acquisition_hash_is_refused_and_logged()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var r = await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log", new string('0', 64)));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r.StatusCode);
        var custody = await Json(await http.GetAsync($"/api/v1/cases/{id}/custody"));
        Assert.Equal("recebimento recusado", custody[1].GetProperty("action").GetString());
        Assert.Empty((await Json(await http.GetAsync($"/api/v1/cases/{id}/evidence"))).EnumerateArray());

        var ok = await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log", AbcSha256.ToUpperInvariant()));
        Assert.Equal("Intact", (await Json(ok)).GetProperty("lastVerification").GetString());
    }

    [Fact]
    public async Task Verification_detects_file_changed_on_disk()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var ev = (await Json(await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log")))).GetProperty("id").GetInt32();
        Assert.True((await Json(await http.PostAsync($"/api/v1/evidence/{ev}/verify", null))).GetProperty("intact").GetBoolean());

        var stored = Path.Combine(_lab.DataDir, "evidencias", "ba", "78", AbcSha256);
        File.SetAttributes(stored, FileAttributes.Normal);
        await File.WriteAllTextAsync(stored, "abd");
        var after = await Json(await http.PostAsync($"/api/v1/evidence/{ev}/verify", null));
        Assert.False(after.GetProperty("intact").GetBoolean());
        Assert.Equal("Mismatch", after.GetProperty("evidence").GetProperty("lastVerification").GetString());

        var custody = await Json(await http.GetAsync($"/api/v1/cases/{id}/custody"));
        Assert.Contains("ALTERADA", custody[custody.GetArrayLength() - 1].GetProperty("details").GetString());
    }

    [Fact]
    public async Task Database_refuses_rewriting_custody_and_hashes()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log"));

        using var scope = _lab.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<LabDb>();
        var update = await Assert.ThrowsAsync<SqliteException>(() => db.Database.ExecuteSqlRawAsync("UPDATE CustodyEvents SET Actor = 'x'"));
        Assert.Contains("apenas inclusão", update.Message);
        await Assert.ThrowsAsync<SqliteException>(() => db.Database.ExecuteSqlRawAsync("DELETE FROM CustodyEvents"));
        await Assert.ThrowsAsync<SqliteException>(() => db.Database.ExecuteSqlRawAsync("UPDATE Evidence SET Sha256 = 'x'"));
        await Assert.ThrowsAsync<SqliteException>(() => db.Database.ExecuteSqlRawAsync("DELETE FROM Evidence"));
    }

    [Fact]
    public async Task Chain_verification_points_to_tampered_event()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log"));
        await http.PostAsJsonAsync($"/api/v1/cases/{id}/custody", new { action = "lacrada", details = "lacre 004512" });
        Assert.True((await Json(await http.GetAsync($"/api/v1/cases/{id}/custody/verify"))).GetProperty("valid").GetBoolean());

        // Quem tem acesso ao arquivo do banco pode desligar a trava; a cadeia ainda denuncia.
        using (var scope = _lab.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<LabDb>();
            await db.Database.ExecuteSqlRawAsync("DROP TRIGGER custody_no_update");
            await db.Database.ExecuteSqlRawAsync("UPDATE CustodyEvents SET Details = 'lacre 999999' WHERE Seq = 3");
        }
        var check = await Json(await http.GetAsync($"/api/v1/cases/{id}/custody/verify"));
        Assert.False(check.GetProperty("valid").GetBoolean());
        Assert.Equal(3, check.GetProperty("brokenAtSeq").GetInt32());
    }

    [Fact]
    public async Task Manual_custody_actions_are_whitelisted()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var r = await http.PostAsJsonAsync($"/api/v1/cases/{id}/custody", new { action = "integridade verificada", details = "falso" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Analysis_import_feeds_timeline_findings_and_report()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var ev = (await Json(await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log")))).GetProperty("id").GetInt32();
        var t0 = new DateTime(2026, 12, 1, 3, 0, 0, DateTimeKind.Utc);
        var analysis = new
        {
            evidenceId = ev,
            analyzer = "forensic-analyzer 0.1.0",
            events = Enumerable.Range(0, 6).Select(i => new
            {
                @ref = $"auth.log:{i + 1}", timestamp = t0.AddMinutes(i), source = "auth.log",
                kind = i < 5 ? "login_failure" : "login_success", host = "srv-web-01", user = "deploy", ip = "203.0.113.50",
                message = i < 5 ? "Senha incorreta para deploy" : "Login aceito para deploy", raw = "",
            }).ToList(),
            findings = new[]
            {
                new { ruleId = "FL-001", title = "Força bruta seguida de acesso", severity = "critical", technique = "T1110", summary = "5 falhas e 1 sucesso",
                      firstSeen = t0, lastSeen = t0.AddMinutes(5), eventRefs = new[] { "auth.log:5", "auth.log:6" } },
                new { ruleId = "FL-009", title = "Comando suspeito", severity = "medium", technique = "", summary = "wget",
                      firstSeen = t0.AddMinutes(9), lastSeen = t0.AddMinutes(9), eventRefs = Array.Empty<string>() },
            },
        };
        var imported = await Json(await http.PostAsJsonAsync($"/api/v1/cases/{id}/analysis", analysis));
        Assert.Equal(6, imported.GetProperty("events").GetInt32());

        var success = await Json(await http.GetAsync($"/api/v1/cases/{id}/timeline?kind=login_success"));
        Assert.Equal(1, success.GetProperty("total").GetInt32());
        var window = await Json(await http.GetAsync($"/api/v1/cases/{id}/timeline?from=2026-12-01T03:02:00Z&to=2026-12-01T03:03:00Z"));
        Assert.Equal(2, window.GetProperty("total").GetInt32());
        var byRef = await Json(await http.GetAsync($"/api/v1/cases/{id}/timeline?refs=auth.log:5,auth.log:6"));
        Assert.Equal(2, byRef.GetProperty("total").GetInt32());

        var summary = await Json(await http.GetAsync($"/api/v1/cases/{id}/timeline/summary"));
        Assert.Equal(60, summary.GetProperty("bucketSeconds").GetInt32());

        var findings = await Json(await http.GetAsync($"/api/v1/cases/{id}/findings"));
        Assert.Equal("critical", findings[0].GetProperty("severity").GetString());

        var report = await http.GetAsync($"/api/v1/cases/{id}/report?format=md");
        var text = await report.Content.ReadAsStringAsync();
        Assert.Contains(AbcSha256, text);
        Assert.Contains("Força bruta seguida de acesso", text);
        Assert.Contains("Cadeia íntegra", text);
        var digest = report.Headers.GetValues("X-Report-Sha256").Single();
        var custody = await Json(await http.GetAsync($"/api/v1/cases/{id}/custody"));
        var last = custody[custody.GetArrayLength() - 1];
        Assert.Equal("relatório emitido", last.GetProperty("action").GetString());
        Assert.Contains(digest, last.GetProperty("details").GetString());
        Assert.Contains("análise importada", custody.EnumerateArray().Select(c => c.GetProperty("action").GetString()));

        var html = await (await http.GetAsync($"/api/v1/cases/{id}/report")).Content.ReadAsStringAsync();
        Assert.StartsWith("<!doctype html>", html.TrimStart());
        Assert.DoesNotContain("<script", html);
    }

    [Fact]
    public async Task Closing_requires_conclusion_and_blocks_new_evidence()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await http.PatchAsJsonAsync($"/api/v1/cases/{id}", new { title = "Outro título", status = "Closed" })).StatusCode);
        Assert.Equal("Acesso indevido ao servidor web", (await Json(await http.GetAsync($"/api/v1/cases/{id}"))).GetProperty("title").GetString());
        var closed = await http.PatchAsJsonAsync($"/api/v1/cases/{id}", new { conclusion = "Credencial vazada; acesso contido.", status = "Closed" });
        Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "x.log"))).StatusCode);
    }

    [Fact]
    public async Task Closed_case_only_changes_after_a_recorded_reopening()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        await http.PatchAsJsonAsync($"/api/v1/cases/{id}", new { conclusion = "Acesso contido.", status = "Closed" });

        Assert.Equal(HttpStatusCode.Conflict, (await http.PatchAsJsonAsync($"/api/v1/cases/{id}", new { conclusion = "Outra versão." })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync($"/api/v1/cases/{id}/analysis",
            new { analyzer = "x", events = Array.Empty<object>(), findings = Array.Empty<object>() })).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await http.PatchAsJsonAsync($"/api/v1/cases/{id}", new { conclusion = "Outra versão.", status = "Open" })).StatusCode);
        var actions = (await Json(await http.GetAsync($"/api/v1/cases/{id}/custody"))).EnumerateArray().Select(c => c.GetProperty("action").GetString()).ToList();
        Assert.Equal(["caso aberto", "caso alterado", "caso encerrado", "caso alterado", "caso reaberto"], actions);
    }

    [Fact]
    public async Task Failed_custody_record_undoes_the_change()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        using (var scope = _lab.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<LabDb>().Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER falha BEFORE INSERT ON CustodyEvents BEGIN SELECT RAISE(ABORT, 'disco cheio'); END");

        var r = await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log"));
        Assert.Equal(HttpStatusCode.InternalServerError, r.StatusCode);
        Assert.Empty((await Json(await http.GetAsync($"/api/v1/cases/{id}/evidence"))).EnumerateArray());
    }

    [Fact]
    public async Task Simultaneous_uploads_get_distinct_labels_and_a_valid_chain()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        var uploads = await Task.WhenAll(Enumerable.Range(0, 8).Select(i =>
            http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Encoding.ASCII.GetBytes($"arquivo {i}"), $"{i}.log"))));
        Assert.All(uploads, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));

        var labels = (await Json(await http.GetAsync($"/api/v1/cases/{id}/evidence"))).EnumerateArray().Select(e => e.GetProperty("label").GetString()).ToHashSet();
        Assert.Equal(8, labels.Count);
        Assert.True((await Json(await http.GetAsync($"/api/v1/cases/{id}/custody/verify"))).GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task Erased_chain_is_not_reported_as_intact()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        using (var scope = _lab.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<LabDb>();
            await db.Database.ExecuteSqlRawAsync("DROP TRIGGER custody_no_delete");
            await db.Database.ExecuteSqlRawAsync("DELETE FROM CustodyEvents");
        }
        Assert.False((await Json(await http.GetAsync($"/api/v1/cases/{id}/custody/verify"))).GetProperty("valid").GetBoolean());
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/api/v1/cases/999/custody/verify")).StatusCode);
    }

    [Fact]
    public async Task New_evidence_does_not_inherit_an_altered_stored_copy()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "auth.log"));
        var stored = Path.Combine(_lab.DataDir, "evidencias", "ba", "78", AbcSha256);
        File.SetAttributes(stored, FileAttributes.Normal);
        await File.WriteAllTextAsync(stored, "abd");

        var r = await http.PostAsync($"/api/v1/cases/{id}/evidence", LabFactory.Upload(Abc, "copia.log", AbcSha256));
        Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
    }

    [Fact]
    public async Task Same_analysis_is_imported_once_and_search_treats_wildcards_as_text()
    {
        var http = _lab.Investigator();
        var id = await NewCase(http);
        object Event(string message) => new { @ref = message, timestamp = "2026-12-01T03:00:00Z", source = "web", kind = "http", message };
        var analysis = new { analyzer = "x", events = new[] { Event("disco 100% cheio"), Event("disco 1000 blocos") }, findings = Array.Empty<object>() };
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync($"/api/v1/cases/{id}/analysis", analysis)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync($"/api/v1/cases/{id}/analysis", analysis)).StatusCode);
        Assert.Equal(1, (await Json(await http.GetAsync($"/api/v1/cases/{id}/timeline?q=100%25"))).GetProperty("total").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsJsonAsync($"/api/v1/cases/{id}/analysis", new { analyzer = "x" })).StatusCode);
    }

    [Fact]
    public async Task Case_numbers_are_sequential_per_year()
    {
        var http = _lab.Investigator();
        await NewCase(http, "Primeiro");
        await NewCase(http, "Segundo");
        var cases = await Json(await http.GetAsync("/api/v1/cases"));
        var numbers = cases.EnumerateArray().Select(c => c.GetProperty("number").GetString()!).Order().ToList();
        Assert.EndsWith("-0001", numbers[0]);
        Assert.EndsWith("-0002", numbers[1]);
    }

    [Fact]
    public async Task Writes_require_investigator_and_key_when_configured()
    {
        using var lab = new LabFactory { ApiKey = "chave-de-teste" };
        var anon = lab.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync("/api/v1/cases")).StatusCode);
        var keyOnly = lab.CreateClient();
        keyOnly.DefaultRequestHeaders.Add("X-Api-Key", "chave-de-teste");
        Assert.Equal(HttpStatusCode.OK, (await keyOnly.GetAsync("/api/v1/cases")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await keyOnly.PostAsJsonAsync("/api/v1/cases", new { title = "Sem responsável" })).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await lab.Investigator().PostAsJsonAsync("/api/v1/cases", new { title = "Com responsável" })).StatusCode);
    }
}

public class InvestigatorNameTests : IDisposable
{
    private readonly LabFactory _lab = new();
    public void Dispose() => _lab.Dispose();

    [Fact]
    public async Task Accented_names_survive_the_header()
    {
        var http = _lab.Investigator("Luísa Conceição");
        var created = await http.PostAsJsonAsync("/api/v1/cases", new { title = "Nome com acento" });
        var c = await created.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Luísa Conceição", c.GetProperty("leadInvestigator").GetString());
        var custody = await (await http.GetAsync($"/api/v1/cases/{c.GetProperty("id").GetInt32()}/custody")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Luísa Conceição", custody[0].GetProperty("actor").GetString());
    }
}
