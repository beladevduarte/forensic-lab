namespace ForensicLab.Api.Domain;

// Datas sempre em UTC. DateTime em vez de DateTimeOffset porque o SQLite não ordena DateTimeOffset.

public enum CaseStatus { Open, Closed }

public enum EvidenceKind { Log, DiskImage, Memory, File, Network, Other }

public enum Verification { NotVerified, Intact, Mismatch, Missing, External }

public class Case
{
    public int Id { get; set; }
    public string Number { get; set; } = "";
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    public string LeadInvestigator { get; set; } = "";
    public CaseStatus Status { get; set; } = CaseStatus.Open;
    public string Conclusion { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public DateTime? ClosedAt { get; set; }
    public List<Evidence> Evidence { get; set; } = [];
}

public class Evidence
{
    public int Id { get; set; }
    public int CaseId { get; set; }
    public Case? Case { get; set; }
    /// <summary>Rótulo dentro do caso: E-001, E-002...</summary>
    public string Label { get; set; } = "";
    public string Description { get; set; } = "";
    public EvidenceKind Kind { get; set; }
    public string OriginalName { get; set; } = "";
    public long Size { get; set; }
    public string Md5 { get; set; } = "";
    public string Sha1 { get; set; } = "";
    public string Sha256 { get; set; } = "";
    /// <summary>Caminho no armazenamento endereçado por conteúdo; vazio para evidência externa (imagem de disco guardada fora).</summary>
    public string StoredPath { get; set; } = "";
    public string Source { get; set; } = "";
    public string AcquiredBy { get; set; } = "";
    public DateTime AcquiredAt { get; set; }
    public DateTime RegisteredAt { get; set; }
    public Verification LastVerification { get; set; } = Verification.NotVerified;
    public DateTime? LastVerifiedAt { get; set; }
}

/// <summary>
/// Registro da cadeia de custódia. Cada evento guarda o hash do anterior: alterar ou apagar
/// qualquer um quebra todos os seguintes, e a verificação aponta onde.
/// </summary>
public class CustodyEvent
{
    public long Id { get; set; }
    public int CaseId { get; set; }
    public int? EvidenceId { get; set; }
    public int Seq { get; set; }
    public string Action { get; set; } = "";
    public string Actor { get; set; } = "";
    public DateTime At { get; set; }
    public string Details { get; set; } = "";
    public string PrevHash { get; set; } = "";
    public string Hash { get; set; } = "";
}

public class TimelineEvent
{
    public long Id { get; set; }
    public int CaseId { get; set; }
    public int? EvidenceId { get; set; }
    public DateTime Timestamp { get; set; }
    public string Source { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Host { get; set; } = "";
    public string User { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Message { get; set; } = "";
    public string Raw { get; set; } = "";
    /// <summary>Identificador do evento no analisador, usado pelos achados para apontar as provas.</summary>
    public string Ref { get; set; } = "";
}

public class Finding
{
    public long Id { get; set; }
    public int CaseId { get; set; }
    public string RuleId { get; set; } = "";
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Technique { get; set; } = "";
    public string Summary { get; set; } = "";
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public List<string> EventRefs { get; set; } = [];
    public DateTime CreatedAt { get; set; }
}
