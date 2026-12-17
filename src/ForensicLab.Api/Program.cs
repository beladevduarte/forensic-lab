using System.Text.Json.Serialization;
using ForensicLab.Api.Data;
using ForensicLab.Api.Endpoints;
using ForensicLab.Api.Services;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

var dataDir = builder.Configuration["ForensicLab:DataDir"] ?? Path.Combine(builder.Environment.ContentRootPath, "lab-data");
Directory.CreateDirectory(dataDir);
var maxUpload = builder.Configuration.GetValue<long?>("ForensicLab:MaxUploadBytes") ?? 4L * 1024 * 1024 * 1024;

builder.Services.AddDbContext<LabDb>(o => o.UseSqlite(
    builder.Configuration.GetConnectionString("Lab") ?? $"Data Source={Path.Combine(dataDir, "forensic-lab.db")}"));
builder.Services.AddSingleton(new EvidenceStore(builder.Configuration["ForensicLab:StorePath"] ?? Path.Combine(dataDir, "evidencias")));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<CustodyChain>();
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = maxUpload);
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = maxUpload);
builder.Services.AddProblemDetails();

var origins = builder.Configuration["ForensicLab:Cors"]?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? ["http://localhost:4200"];
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins(origins).AllowAnyMethod()
    .WithHeaders("Content-Type", "X-Api-Key", "X-Investigator").WithExposedHeaders("X-Report-Sha256")));

var app = builder.Build();

using (var scope = app.Services.CreateScope())
    scope.ServiceProvider.GetRequiredService<LabDb>().Initialize();

app.UseExceptionHandler();
app.UseCors();
Api.Map(app);
app.Run();

public partial class Program;
