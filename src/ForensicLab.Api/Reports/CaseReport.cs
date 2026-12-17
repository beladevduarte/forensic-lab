using System.Globalization;
using System.Net;
using System.Text;
using ForensicLab.Api.Domain;
using ForensicLab.Api.Services;

namespace ForensicLab.Api.Reports;

public record ReportData(Case Case, List<Finding> Findings, List<CustodyEvent> Custody, List<TimelineEvent> Timeline,
    ChainCheck Chain, DateTime GeneratedAt, string GeneratedBy);

/// <summary>Relatório técnico de investigação, em Markdown (para versionar) e HTML (para imprimir).</summary>
public static class CaseReport
{
    private static readonly string[] Order = ["critical", "high", "medium", "low", "info"];
    private static readonly Dictionary<string, string> SevPt = new()
    {
        ["critical"] = "crítica", ["high"] = "alta", ["medium"] = "média", ["low"] = "baixa", ["info"] = "informativa",
    };
    private static readonly Dictionary<string, string> KindPt = new()
    {
        ["Log"] = "log", ["DiskImage"] = "imagem de disco", ["Memory"] = "memória", ["File"] = "arquivo",
        ["Network"] = "captura de rede", ["Other"] = "outro",
    };
    private static readonly Dictionary<Verification, string> VerPt = new()
    {
        [Verification.Intact] = "íntegra", [Verification.Mismatch] = "ALTERADA", [Verification.Missing] = "ausente",
        [Verification.NotVerified] = "não verificada", [Verification.External] = "externa",
    };

    private static string T(DateTime t) => t.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    // Relatório em português independente da cultura do servidor.
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private static string Size(long b) => b switch
    {
        < 1024 => $"{b} B",
        < 1 << 20 => (b / 1024.0).ToString("0.# KiB", PtBr),
        < 1 << 30 => (b / 1048576.0).ToString("0.# MiB", PtBr),
        _ => (b / 1073741824.0).ToString("0.## GiB", PtBr),
    };

    private static string Describe(Evidence e) =>
        e.Description == "" || e.Description == e.OriginalName ? e.OriginalName : $"{e.Description} ({e.OriginalName})";

    private static List<Finding> Sorted(ReportData d) =>
        d.Findings.OrderBy(f => Array.IndexOf(Order, f.Severity)).ThenBy(f => f.FirstSeen).ToList();

    private static List<TimelineEvent> KeyEvents(ReportData d)
    {
        var refs = d.Findings.SelectMany(f => f.EventRefs).ToHashSet();
        return d.Timeline.Where(t => refs.Contains(t.Ref)).OrderBy(t => t.Timestamp).Take(300).ToList();
    }

    public static string Markdown(ReportData d)
    {
        var c = d.Case;
        var sb = new StringBuilder();
        sb.AppendLine($"# Relatório técnico de investigação: caso {c.Number}");
        sb.AppendLine();
        sb.AppendLine($"**{c.Title}**");
        sb.AppendLine();
        sb.AppendLine("| | |");
        sb.AppendLine("| --- | --- |");
        sb.AppendLine($"| Responsável | {c.LeadInvestigator} |");
        sb.AppendLine($"| Situação | {(c.Status == CaseStatus.Closed ? "encerrado em " + T(c.ClosedAt ?? d.GeneratedAt) : "em andamento")} |");
        sb.AppendLine($"| Aberto em | {T(c.CreatedAt)} |");
        sb.AppendLine($"| Emitido em | {T(d.GeneratedAt)} por {d.GeneratedBy} |");
        sb.AppendLine();
        if (c.Description != "") sb.AppendLine($"## Escopo\n\n{c.Description}\n");
        sb.AppendLine("## Conclusão\n");
        sb.AppendLine(c.Conclusion != "" ? c.Conclusion : "_Ainda não registrada._");
        sb.AppendLine();

        sb.AppendLine("## Evidências\n");
        sb.AppendLine("| Rótulo | Descrição | Tipo | Tamanho | SHA-256 | Adquirida | Verificação |");
        sb.AppendLine("| --- | --- | --- | --- | --- | --- | --- |");
        foreach (var e in c.Evidence.OrderBy(e => e.Label))
            sb.AppendLine($"| {e.Label} | {Describe(e)} | {KindPt.GetValueOrDefault(e.Kind.ToString())} | {Size(e.Size)} | `{e.Sha256}` | {T(e.AcquiredAt)} por {e.AcquiredBy} | {VerPt[e.LastVerification]}{(e.LastVerifiedAt is { } v ? " em " + T(v) : "")} |");
        sb.AppendLine();

        sb.AppendLine("## Integridade da cadeia de custódia\n");
        sb.AppendLine(d.Chain.Valid
            ? $"Cadeia íntegra: {d.Chain.Events} registros encadeados por SHA-256. Hash do último registro antes deste relatório: `{d.Chain.HeadHash}`."
            : $"**Cadeia QUEBRADA no registro {d.Chain.BrokenAtSeq}: {d.Chain.Reason}.** Os registros a partir dele não podem ser considerados confiáveis.");
        sb.AppendLine();

        var findings = Sorted(d);
        sb.AppendLine($"## Achados ({findings.Count})\n");
        foreach (var f in findings)
        {
            sb.AppendLine($"### [{SevPt.GetValueOrDefault(f.Severity, f.Severity)}] {f.Title}");
            sb.AppendLine();
            sb.AppendLine($"{f.Summary}");
            sb.AppendLine();
            sb.AppendLine($"Período: {T(f.FirstSeen)} a {T(f.LastSeen)}" + (f.Technique != "" ? $" · MITRE ATT&CK {f.Technique}" : "") + $" · regra {f.RuleId} · {f.EventRefs.Count} evento(s)");
            sb.AppendLine();
        }

        var key = KeyEvents(d);
        sb.AppendLine($"## Linha do tempo dos eventos relevantes\n");
        sb.AppendLine($"{d.Timeline.Count} eventos no total, de {string.Join(", ", d.Timeline.GroupBy(t => t.Source).Select(g => $"{g.Key} ({g.Count()})"))}. Abaixo, os citados nos achados.\n");
        sb.AppendLine("| Horário (UTC) | Fonte | Tipo | Usuário | IP | Evento |");
        sb.AppendLine("| --- | --- | --- | --- | --- | --- |");
        foreach (var t in key)
            sb.AppendLine($"| {T(t.Timestamp)[..19]} | {t.Source} | {t.Kind} | {t.User} | {t.Ip} | {t.Message.Replace("|", "\\|")} |");
        sb.AppendLine();

        sb.AppendLine("## Registro de custódia\n");
        sb.AppendLine("| # | Quando | Ação | Responsável | Detalhe | Hash |");
        sb.AppendLine("| --- | --- | --- | --- | --- | --- |");
        foreach (var e in d.Custody)
            sb.AppendLine($"| {e.Seq} | {T(e.At)} | {e.Action} | {e.Actor} | {e.Details.Replace("|", "\\|")} | `{e.Hash[..16]}` |");
        sb.AppendLine();
        sb.AppendLine("## Metodologia\n");
        sb.AppendLine("Cada evidência recebida tem MD5, SHA-1 e SHA-256 calculados na mesma leitura e é guardada em armazenamento endereçado pelo próprio SHA-256, somente leitura. ");
        sb.AppendLine("A verificação de integridade recalcula o SHA-256 e compara com o registrado. Cada registro de custódia inclui o hash do anterior; ");
        sb.AppendLine("alterar ou remover qualquer um invalida os seguintes. O banco recusa alteração e exclusão de registros de custódia e dos hashes das evidências. ");
        sb.AppendLine("Os eventos da linha do tempo foram extraídos das evidências por analisador automatizado e devem ser confirmados nas evidências originais.");
        return sb.ToString();
    }

    public static string Html(ReportData d)
    {
        static string E(string s) => WebUtility.HtmlEncode(s);
        var c = d.Case;
        var sb = new StringBuilder();
        sb.Append($$"""
            <!doctype html>
            <html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Caso {{E(c.Number)}} · relatório técnico</title>
            <style>
              @page { size: A4; margin: 18mm 16mm; }
              body { font: 10.5pt/1.5 Georgia, 'Times New Roman', serif; color: #1a1a1a; max-width: 820px; margin: 2rem auto; padding: 0 1rem; }
              h1 { font-size: 18pt; margin: 0 0 .2rem; } h2 { font-size: 13pt; border-bottom: 1px solid #999; padding-bottom: .2rem; margin-top: 2rem; }
              h3 { font-size: 11pt; margin: 1.2rem 0 .2rem; }
              .sub { color: #555; } table { width: 100%; border-collapse: collapse; font-size: 9pt; margin: .6rem 0; }
              th, td { border: 1px solid #bbb; padding: .3rem .4rem; text-align: left; vertical-align: top; }
              th { background: #eee; } code, .mono { font-family: Consolas, 'Courier New', monospace; font-size: 8.5pt; word-break: break-all; }
              .ok { color: #1d5e2f; font-weight: bold; } .bad { color: #9b1c1c; font-weight: bold; }
              .sev { font-family: Arial, sans-serif; font-size: 8pt; text-transform: uppercase; letter-spacing: .05em; padding: .1rem .3rem; border: 1px solid; }
              .critical, .high { color: #9b1c1c; } .medium { color: #8a5a00; } .low, .info { color: #444; }
              .meta td:first-child { width: 28%; background: #f6f6f6; }
              footer { margin-top: 3rem; font-size: 8.5pt; color: #555; border-top: 1px solid #999; padding-top: .5rem; }
            </style></head><body>
            <h1>Relatório técnico de investigação</h1>
            <div class="sub">Caso {{E(c.Number)}} · {{E(c.Title)}}</div>
            <table class="meta">
              <tr><td>Responsável</td><td>{{E(c.LeadInvestigator)}}</td></tr>
              <tr><td>Situação</td><td>{{(c.Status == CaseStatus.Closed ? "Encerrado em " + T(c.ClosedAt ?? d.GeneratedAt) : "Em andamento")}}</td></tr>
              <tr><td>Aberto em</td><td>{{T(c.CreatedAt)}}</td></tr>
              <tr><td>Emitido em</td><td>{{T(d.GeneratedAt)}} por {{E(d.GeneratedBy)}}</td></tr>
            </table>
            """);
        if (c.Description != "") sb.Append($"<h2>Escopo</h2><p>{E(c.Description)}</p>");
        sb.Append($"<h2>Conclusão</h2><p>{(c.Conclusion != "" ? E(c.Conclusion) : "<em>Ainda não registrada.</em>")}</p>");

        sb.Append("<h2>Evidências</h2><table><tr><th>Rótulo</th><th>Descrição</th><th>Tamanho</th><th>Hashes</th><th>Aquisição</th><th>Verificação</th></tr>");
        foreach (var e in c.Evidence.OrderBy(e => e.Label))
        {
            var ver = VerPt[e.LastVerification];
            var cls = e.LastVerification == Verification.Intact ? "ok" : e.LastVerification is Verification.Mismatch or Verification.Missing ? "bad" : "";
            sb.Append($"<tr><td>{E(e.Label)}</td><td>{E(e.Description)}<br><span class=\"mono\">{E(e.OriginalName)}</span><br>{KindPt.GetValueOrDefault(e.Kind.ToString())}</td><td>{Size(e.Size)}</td>"
                + $"<td class=\"mono\">SHA-256 {e.Sha256}{(e.Sha1 != "" ? "<br>SHA-1 " + e.Sha1 : "")}{(e.Md5 != "" ? "<br>MD5 " + e.Md5 : "")}</td>"
                + $"<td>{T(e.AcquiredAt)}<br>{E(e.AcquiredBy)}<br>{E(e.Source)}</td><td class=\"{cls}\">{ver}{(e.LastVerifiedAt is { } v ? "<br>" + T(v) : "")}</td></tr>");
        }
        sb.Append("</table>");

        sb.Append("<h2>Integridade da cadeia de custódia</h2>");
        sb.Append(d.Chain.Valid
            ? $"<p class=\"ok\">Cadeia íntegra: {d.Chain.Events} registros encadeados por SHA-256.</p><p>Hash do último registro antes deste relatório: <code>{d.Chain.HeadHash}</code></p>"
            : $"<p class=\"bad\">Cadeia quebrada no registro {d.Chain.BrokenAtSeq}: {E(d.Chain.Reason)}. Os registros a partir dele não podem ser considerados confiáveis.</p>");

        var findings = Sorted(d);
        sb.Append($"<h2>Achados ({findings.Count})</h2>");
        foreach (var f in findings)
            sb.Append($"<h3><span class=\"sev {f.Severity}\">{SevPt.GetValueOrDefault(f.Severity, f.Severity)}</span> {E(f.Title)}</h3><p>{E(f.Summary)}</p>"
                + $"<p class=\"sub\">{T(f.FirstSeen)} a {T(f.LastSeen)}{(f.Technique != "" ? " · ATT&amp;CK " + E(f.Technique) : "")} · regra {E(f.RuleId)} · {f.EventRefs.Count} evento(s)</p>");

        sb.Append($"<h2>Linha do tempo dos eventos relevantes</h2><p>{d.Timeline.Count} eventos extraídos; abaixo, os citados nos achados.</p>");
        sb.Append("<table><tr><th>Horário (UTC)</th><th>Fonte</th><th>Usuário</th><th>IP</th><th>Evento</th></tr>");
        foreach (var t in KeyEvents(d))
            sb.Append($"<tr><td class=\"mono\">{T(t.Timestamp)[..19]}</td><td>{E(t.Source)}<br>{E(t.Kind)}</td><td>{E(t.User)}</td><td class=\"mono\">{E(t.Ip)}</td><td>{E(t.Message)}</td></tr>");
        sb.Append("</table>");

        sb.Append("<h2>Registro de custódia</h2><table><tr><th>#</th><th>Quando</th><th>Ação</th><th>Responsável</th><th>Detalhe</th><th>Hash</th></tr>");
        foreach (var e in d.Custody)
            sb.Append($"<tr><td>{e.Seq}</td><td class=\"mono\">{T(e.At)}</td><td>{E(e.Action)}</td><td>{E(e.Actor)}</td><td>{E(e.Details)}</td><td class=\"mono\">{e.Hash[..16]}…</td></tr>");
        sb.Append("</table>");
        sb.Append("<h2>Metodologia</h2><p>Cada evidência recebida tem MD5, SHA-1 e SHA-256 calculados na mesma leitura e é guardada em armazenamento endereçado pelo próprio SHA-256, somente leitura. "
            + "A verificação de integridade recalcula o SHA-256 e compara com o registrado. Cada registro de custódia inclui o hash do anterior; alterar ou remover qualquer um invalida os seguintes. "
            + "O banco recusa alteração e exclusão de registros de custódia e dos hashes das evidências.</p>"
            + "<p>Os eventos da linha do tempo foram extraídos por analisador automatizado e devem ser confirmados nas evidências originais.</p>");
        sb.Append($"<footer>Forensic Lab · caso {E(c.Number)} · emitido em {T(d.GeneratedAt)}. O SHA-256 deste documento fica registrado na cadeia de custódia do caso.</footer></body></html>");
        return sb.ToString();
    }
}
