using ForensicLab.Api.Domain;
using ForensicLab.Api.Services;

namespace ForensicLab.Tests;

public class ChainTests
{
    private static List<CustodyEvent> Build(int n)
    {
        var list = new List<CustodyEvent>();
        var prev = CustodyChain.Genesis;
        for (var i = 1; i <= n; i++)
        {
            var e = new CustodyEvent
            {
                CaseId = 1, Seq = i, Action = "evidência registrada", Actor = "Perita", Details = $"evento {i}",
                At = new DateTime(2026, 12, 1, 10, i, 0, DateTimeKind.Utc), PrevHash = prev,
            };
            e.Hash = CustodyChain.ComputeHash(e);
            prev = e.Hash;
            list.Add(e);
        }
        return list;
    }

    [Fact]
    public void Intact_chain_is_valid_and_reports_head()
    {
        var chain = Build(5);
        var check = CustodyChain.Verify(chain);
        Assert.True(check.Valid);
        Assert.Equal(chain[^1].Hash, check.HeadHash);
    }

    [Fact]
    public void Edited_event_breaks_at_that_event()
    {
        var chain = Build(5);
        chain[2].Details = "evento 3 reescrito";
        var check = CustodyChain.Verify(chain);
        Assert.False(check.Valid);
        Assert.Equal(3, check.BrokenAtSeq);
        Assert.Contains("alterado", check.Reason);
    }

    [Fact]
    public void Recomputed_hash_still_breaks_the_next_link()
    {
        // Quem altera e recalcula o hash do próprio evento ainda quebra o elo do seguinte.
        var chain = Build(5);
        chain[1].Actor = "Outra pessoa";
        chain[1].Hash = CustodyChain.ComputeHash(chain[1]);
        var check = CustodyChain.Verify(chain);
        Assert.Equal(3, check.BrokenAtSeq);
        Assert.Contains("elo", check.Reason);
    }

    [Fact]
    public void Removed_event_is_detected()
    {
        var chain = Build(5);
        chain.RemoveAt(1);
        var check = CustodyChain.Verify(chain);
        Assert.False(check.Valid);
        Assert.Equal(3, check.BrokenAtSeq);
        Assert.Contains("removido", check.Reason);
    }

    [Fact]
    public void Timestamp_is_part_of_the_hash()
    {
        var chain = Build(2);
        chain[0].At = chain[0].At.AddSeconds(-30);
        Assert.Equal(1, CustodyChain.Verify(chain).BrokenAtSeq);
    }
}

public class ChainFormatTests
{
    // O mesmo vetor está em analyzer/tests/test_chain.py: os dois lados precisam serializar igual.
    [Fact]
    public void Hash_matches_the_documented_vector()
    {
        var e = new CustodyEvent
        {
            Seq = 1, CaseId = 7, EvidenceId = 3, Action = "evidência registrada", Actor = "Perita Teste",
            At = new DateTime(2026, 12, 1, 10, 15, 30, DateTimeKind.Utc).AddTicks(1234560),
            Details = "E-001 auth.log SHA-256 ba78", PrevHash = CustodyChain.Genesis,
        };
        Assert.Equal("6117d7b04fb5aa766b1c9c3c53bf6fccbd9458a6056eeb91aad7ed2aa1c5bfee", CustodyChain.ComputeHash(e));
    }
}
