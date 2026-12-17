using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace ForensicLab.Tests;

public sealed class LabFactory : WebApplicationFactory<Program>
{
    public string DataDir { get; } = Path.Combine(Path.GetTempPath(), "forensic-lab-tests", Guid.NewGuid().ToString("N"));
    public string ApiKey { get; init; } = "";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("ForensicLab:DataDir", DataDir);
        builder.UseSetting("ForensicLab:ApiKey", ApiKey);
        builder.UseSetting("ConnectionStrings:Lab", $"Data Source={Path.Combine(DataDir, "lab.db")};Pooling=False");
    }

    public HttpClient Investigator(string name = "Perita Teste")
    {
        var c = CreateClient();
        c.DefaultRequestHeaders.Add("X-Investigator", Uri.EscapeDataString(name));
        if (ApiKey != "") c.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        return c;
    }

    public static MultipartFormDataContent Upload(byte[] content, string name, string? expectedSha256 = null, string kind = "Log")
    {
        var form = new MultipartFormDataContent();
        var file = new ByteArrayContent(content);
        file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(file, "file", name);
        form.Add(new StringContent("auth.log do servidor web"), "description");
        form.Add(new StringContent(kind), "kind");
        form.Add(new StringContent("srv-web-01, cópia via SSH"), "source");
        if (expectedSha256 is not null) form.Add(new StringContent(expectedSha256), "expectedSha256");
        return form;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!Directory.Exists(DataDir)) return;
        foreach (var f in Directory.EnumerateFiles(DataDir, "*", SearchOption.AllDirectories))
            File.SetAttributes(f, FileAttributes.Normal);
        try { Directory.Delete(DataDir, true); } catch (IOException) { }
    }
}
