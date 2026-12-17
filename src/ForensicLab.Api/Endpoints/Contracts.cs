using System.ComponentModel.DataAnnotations;
using ForensicLab.Api.Domain;

namespace ForensicLab.Api.Endpoints;

public record CaseIn([property: Required, StringLength(160, MinimumLength = 3)] string Title, string? Description, string? LeadInvestigator);

public record CasePatch(string? Title, string? Description, string? LeadInvestigator, string? Conclusion, CaseStatus? Status);

public record ExternalEvidenceIn(
    string Label, string Description, EvidenceKind Kind, string OriginalName, long Size,
    string Sha256, string? Md5, string? Sha1, string Source, string AcquiredBy, DateTime AcquiredAt);

public record CustodyIn(string Action, string Details, int? EvidenceId);

public record TimelineEventIn(string Ref, DateTime Timestamp, string Source, string Kind, string? Host, string? User, string? Ip,
    string Message, string? Raw);

public record FindingIn(string RuleId, string Title, string Severity, string? Technique, string Summary,
    DateTime FirstSeen, DateTime LastSeen, List<string> EventRefs);

public record AnalysisIn(int? EvidenceId, string Analyzer, List<TimelineEventIn> Events, List<FindingIn> Findings);

public record EvidenceOut(int Id, int CaseId, string Label, string Description, string Kind, string OriginalName, long Size,
    string Md5, string Sha1, string Sha256, bool Stored, string Source, string AcquiredBy, DateTime AcquiredAt,
    DateTime RegisteredAt, string LastVerification, DateTime? LastVerifiedAt)
{
    public static EvidenceOut From(Evidence e) => new(e.Id, e.CaseId, e.Label, e.Description, e.Kind.ToString(), e.OriginalName,
        e.Size, e.Md5, e.Sha1, e.Sha256, e.StoredPath != "", e.Source, e.AcquiredBy, e.AcquiredAt, e.RegisteredAt,
        e.LastVerification.ToString(), e.LastVerifiedAt);
}

public record CaseOut(int Id, string Number, string Title, string Description, string LeadInvestigator, string Status,
    string Conclusion, DateTime CreatedAt, DateTime? ClosedAt, int EvidenceCount, int EventCount, int FindingCount)
{
    public static CaseOut From(Case c, int events, int findings) => new(c.Id, c.Number, c.Title, c.Description,
        c.LeadInvestigator, c.Status.ToString(), c.Conclusion, c.CreatedAt, c.ClosedAt, c.Evidence.Count, events, findings);
}

public static class Actions
{
    // Ações que o investigador registra à mão. As demais o sistema grava sozinho.
    public static readonly HashSet<string> Manual =
        ["transferida", "lacrada", "deslacrada", "copiada", "analisada externamente", "devolvida", "observação"];
}
