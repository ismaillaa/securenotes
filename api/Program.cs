using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// ---------- Configuration (fournie par variables d'environnement) ----------
// Jwt__Key                  : secret de signature (32 caractères minimum)
// ConnectionStrings__Default: chaîne PostgreSQL (VM3)
var jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("Jwt:Key manquant");
var connStr = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default manquant");
const string Issuer = "securenotes";
var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));

builder.Services.AddDbContext<AppDb>(o => o.UseNpgsql(connStr));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false; // garder "sub" tel quel
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer,
            ValidateAudience = true,
            ValidAudience = Issuer,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();

// ---------- Création des tables au démarrage (retry : la BD peut démarrer après l'API) ----------
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    for (var attempt = 1; ; attempt++)
    {
        try { db.Database.EnsureCreated(); break; }
        catch when (attempt < 10)
        {
            app.Logger.LogWarning("BD indisponible, nouvel essai {Attempt}/10...", attempt);
            Thread.Sleep(3000);
        }
    }
}

app.UseAuthentication();
app.UseAuthorization();

// ---------- Endpoints publics ----------
app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));

app.MapPost("/api/auth/register", async (AuthRequest req, AppDb db) =>
{
    if (string.IsNullOrWhiteSpace(req.Email) || req.Password is null || req.Password.Length < 8)
        return Results.BadRequest(new { error = "Email requis et mot de passe de 8 caractères minimum" });

    var email = req.Email.Trim().ToLowerInvariant();
    if (await db.Users.AnyAsync(u => u.Email == email))
        return Results.Conflict(new { error = "Email déjà utilisé" });

    db.Users.Add(new User
    {
        Email = email,
        PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.Password) // jamais de mot de passe en clair
    });
    await db.SaveChangesAsync();
    return Results.StatusCode(StatusCodes.Status201Created);
});

app.MapPost("/api/auth/login", async (AuthRequest req, AppDb db) =>
{
    if (string.IsNullOrWhiteSpace(req.Email) || req.Password is null)
        return Results.Unauthorized();

    var email = req.Email.Trim().ToLowerInvariant();
    var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email);
    if (user is null || !BCrypt.Net.BCrypt.Verify(req.Password, user.PasswordHash))
        return Results.Unauthorized(); // même réponse : on ne révèle pas si l'email existe

    var token = new JwtSecurityToken(
        issuer: Issuer,
        audience: Issuer,
        claims: [new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
                 new Claim(JwtRegisteredClaimNames.Email, user.Email)],
        expires: DateTime.UtcNow.AddHours(1),
        signingCredentials: new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256));

    return Results.Ok(new { token = new JwtSecurityTokenHandler().WriteToken(token) });
});

// ---------- Endpoints protégés par JWT ----------
var notes = app.MapGroup("/api/notes").RequireAuthorization();

notes.MapGet("/", async (ClaimsPrincipal user, AppDb db) =>
{
    var uid = GetUserId(user);
    var list = await db.Notes
        .Where(n => n.UserId == uid) // chacun ne voit que ses notes
        .OrderByDescending(n => n.CreatedAt)
        .Select(n => new { n.Id, n.Content, n.CreatedAt })
        .ToListAsync();
    return Results.Ok(list);
});

notes.MapPost("/", async (NoteRequest req, ClaimsPrincipal user, AppDb db) =>
{
    if (string.IsNullOrWhiteSpace(req.Content) || req.Content.Length > 1000)
        return Results.BadRequest(new { error = "Contenu requis (1000 caractères max)" });

    var note = new Note { Content = req.Content.Trim(), UserId = GetUserId(user) };
    db.Notes.Add(note);
    await db.SaveChangesAsync();
    return Results.Ok(new { note.Id, note.Content, note.CreatedAt });
});

notes.MapDelete("/{id:int}", async (int id, ClaimsPrincipal user, AppDb db) =>
{
    var uid = GetUserId(user);
    var note = await db.Notes.SingleOrDefaultAsync(n => n.Id == id && n.UserId == uid);
    if (note is null) return Results.NotFound();
    db.Notes.Remove(note);
    await db.SaveChangesAsync();
    return Results.NoContent();
});

app.Run();

static int GetUserId(ClaimsPrincipal user) =>
    int.Parse(user.FindFirstValue(JwtRegisteredClaimNames.Sub)!);

// ---------- Modèles ----------
record AuthRequest(string? Email, string? Password);
record NoteRequest(string? Content);

class User
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
    public string PasswordHash { get; set; } = "";
}

class Note
{
    public int Id { get; set; }
    public string Content { get; set; } = "";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public int UserId { get; set; }
}

class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Note> Notes => Set<Note>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>().HasIndex(u => u.Email).IsUnique();
    }
}
