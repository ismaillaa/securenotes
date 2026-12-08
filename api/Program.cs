using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// ---------- Configuration (variables d'environnement) ----------
// Jwt__Key                   : secret de signature (32 caractères minimum)
// ConnectionStrings__Default : chaîne PostgreSQL
// Admin__Email / Admin__Password : compte administrateur créé au démarrage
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
        o.MapInboundClaims = false; // garder "sub" et "role" tels quels
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer,
            ValidateAudience = true,
            ValidAudience = Issuer,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ClockSkew = TimeSpan.FromMinutes(1),
            RoleClaimType = "role",
            NameClaimType = "email"
        };
    });

// Politique : seuls les administrateurs accèdent à /api/admin
builder.Services.AddAuthorization(o => o.AddPolicy("Admin", p => p.RequireRole(Roles.Admin)));

var app = builder.Build();

// ---------- Démarrage : création des tables + compte admin ----------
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

    var adminEmail = app.Configuration["Admin:Email"]?.Trim().ToLowerInvariant();
    var adminPassword = app.Configuration["Admin:Password"];
    if (!string.IsNullOrEmpty(adminEmail) && !string.IsNullOrEmpty(adminPassword))
    {
        var existingAdmin = db.Users.SingleOrDefault(u => u.Email == adminEmail);
        if (existingAdmin is null)
            db.Users.Add(new User { Email = adminEmail, PasswordHash = BCrypt.Net.BCrypt.HashPassword(adminPassword), Role = Roles.Admin });
        else
            existingAdmin.Role = Roles.Admin;
        db.SaveChanges();
    }
}

app.UseAuthentication();
app.UseAuthorization();

// =====================================================================
// AUTH (public)
// =====================================================================
app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));

app.MapPost("/api/auth/register", async (AuthRequest req, AppDb db) =>
{
    if (string.IsNullOrWhiteSpace(req.Email) || !req.Email.Contains('@'))
        return Results.BadRequest(new { error = "Email invalide" });
    if (req.Password is null || req.Password.Length < 8)
        return Results.BadRequest(new { error = "Mot de passe : 8 caractères minimum" });

    var email = req.Email.Trim().ToLowerInvariant();
    if (await db.Users.AnyAsync(u => u.Email == email))
        return Results.Conflict(new { error = "Email déjà utilisé" });

    db.Users.Add(new User { Email = email, PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.Password) });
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
    if (user.IsBlocked)
        return Results.Json(new { error = "Compte bloqué par un administrateur" }, statusCode: 403);

    var token = new JwtSecurityToken(
        issuer: Issuer,
        audience: Issuer,
        claims: [new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
                 new Claim("email", user.Email),
                 new Claim("role", user.Role)],
        expires: DateTime.UtcNow.AddHours(1),
        signingCredentials: new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256));

    return Results.Ok(new { token = new JwtSecurityTokenHandler().WriteToken(token), role = user.Role, email = user.Email });
});

// =====================================================================
// PROFIL (JWT requis)
// =====================================================================
var me = app.MapGroup("/api/me").RequireAuthorization().AddEndpointFilter(BlockedFilter);

me.MapGet("/", async (ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var user = await db.Users.Where(u => u.Id == uid)
        .Select(u => new { u.Email, u.Role, u.CreatedAt })
        .SingleAsync();
    return Results.Ok(user);
});

me.MapPut("/password", async (PasswordRequest req, ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var user = await db.Users.SingleAsync(u => u.Id == uid);
    if (req.CurrentPassword is null || !BCrypt.Net.BCrypt.Verify(req.CurrentPassword, user.PasswordHash))
        return Results.BadRequest(new { error = "Mot de passe actuel incorrect" });
    if (req.NewPassword is null || req.NewPassword.Length < 8)
        return Results.BadRequest(new { error = "Nouveau mot de passe : 8 caractères minimum" });
    if (req.NewPassword == req.CurrentPassword)
        return Results.BadRequest(new { error = "Le nouveau mot de passe doit être différent" });

    user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.NewPassword);
    await db.SaveChangesAsync();
    return Results.NoContent();
});

// =====================================================================
// NOTES (JWT requis, chacun ne voit que ses notes)
// =====================================================================
var notes = app.MapGroup("/api/notes").RequireAuthorization().AddEndpointFilter(BlockedFilter);

// Liste avec recherche (?search=) et filtre (?category=) ; épinglées en premier
notes.MapGet("/", async (string? search, string? category, ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var query = db.Notes.Where(n => n.UserId == uid);

    if (!string.IsNullOrWhiteSpace(search))
    {
        // échapper les caractères spéciaux de LIKE
        var term = "%" + search.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%";
        query = query.Where(n => EF.Functions.ILike(n.Title, term) || EF.Functions.ILike(n.Content, term));
    }
    if (!string.IsNullOrWhiteSpace(category))
        query = query.Where(n => n.Category == category);

    var list = await query
        .OrderByDescending(n => n.IsPinned)
        .ThenByDescending(n => n.UpdatedAt)
        .Select(n => new { n.Id, n.Title, n.Content, n.Category, n.IsPinned, n.CreatedAt, n.UpdatedAt })
        .ToListAsync();
    return Results.Ok(list);
});

// Compteurs pour la barre latérale
notes.MapGet("/stats", async (ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var mine = db.Notes.Where(n => n.UserId == uid);
    var byCategory = await mine.GroupBy(n => n.Category)
        .Select(g => new { category = g.Key, count = g.Count() })
        .ToListAsync();
    return Results.Ok(new
    {
        total = await mine.CountAsync(),
        pinned = await mine.CountAsync(n => n.IsPinned),
        byCategory
    });
});

notes.MapPost("/", async (NoteRequest req, ClaimsPrincipal principal, AppDb db) =>
{
    var error = Rules.ValidateNote(req);
    if (error is not null) return Results.BadRequest(new { error });

    var note = new Note
    {
        Title = req.Title!.Trim(),
        Content = req.Content?.Trim() ?? "",
        Category = req.Category ?? Rules.Categories[0],
        UserId = GetUserId(principal)
    };
    db.Notes.Add(note);
    await db.SaveChangesAsync();
    return Results.Ok(new { note.Id });
});

notes.MapPut("/{id:int}", async (int id, NoteRequest req, ClaimsPrincipal principal, AppDb db) =>
{
    var error = Rules.ValidateNote(req);
    if (error is not null) return Results.BadRequest(new { error });

    var uid = GetUserId(principal);
    var note = await db.Notes.SingleOrDefaultAsync(n => n.Id == id && n.UserId == uid);
    if (note is null) return Results.NotFound();

    note.Title = req.Title!.Trim();
    note.Content = req.Content?.Trim() ?? "";
    note.Category = req.Category ?? note.Category;
    note.UpdatedAt = DateTime.UtcNow;
    await db.SaveChangesAsync();
    return Results.NoContent();
});

notes.MapPatch("/{id:int}/pin", async (int id, ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var note = await db.Notes.SingleOrDefaultAsync(n => n.Id == id && n.UserId == uid);
    if (note is null) return Results.NotFound();

    note.IsPinned = !note.IsPinned;
    await db.SaveChangesAsync();
    return Results.Ok(new { note.IsPinned });
});

notes.MapDelete("/{id:int}", async (int id, ClaimsPrincipal principal, AppDb db) =>
{
    var uid = GetUserId(principal);
    var note = await db.Notes.SingleOrDefaultAsync(n => n.Id == id && n.UserId == uid);
    if (note is null) return Results.NotFound();

    db.Notes.Remove(note);
    await db.SaveChangesAsync();
    return Results.NoContent();
});

// =====================================================================
// ADMIN (rôle Admin requis) — l'admin ne lit PAS le contenu des notes
// =====================================================================
var admin = app.MapGroup("/api/admin").RequireAuthorization("Admin").AddEndpointFilter(BlockedFilter);

admin.MapGet("/stats", async (AppDb db) => Results.Ok(new
{
    users = await db.Users.CountAsync(),
    blocked = await db.Users.CountAsync(u => u.IsBlocked),
    notes = await db.Notes.CountAsync()
}));

admin.MapGet("/users", async (AppDb db) =>
{
    var users = await db.Users
        .OrderBy(u => u.CreatedAt)
        .Select(u => new
        {
            u.Id, u.Email, u.Role, u.IsBlocked, u.CreatedAt,
            notes = db.Notes.Count(n => n.UserId == u.Id)
        })
        .ToListAsync();
    return Results.Ok(users);
});

admin.MapPatch("/users/{id:int}/block", async (int id, ClaimsPrincipal principal, AppDb db) =>
{
    if (id == GetUserId(principal))
        return Results.BadRequest(new { error = "Impossible de bloquer son propre compte" });

    var user = await db.Users.FindAsync(id);
    if (user is null) return Results.NotFound();

    user.IsBlocked = !user.IsBlocked;
    await db.SaveChangesAsync();
    return Results.Ok(new { user.Id, user.IsBlocked });
});

app.Run();

// ---------- Fonctions utilitaires ----------
static int GetUserId(ClaimsPrincipal user) =>
    int.Parse(user.FindFirstValue(JwtRegisteredClaimNames.Sub)!);

// Un compte bloqué perd l'accès immédiatement, même avec un JWT encore valide
static async ValueTask<object?> BlockedFilter(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
{
    var db = ctx.HttpContext.RequestServices.GetRequiredService<AppDb>();
    var uid = GetUserId(ctx.HttpContext.User);
    if (!await db.Users.AnyAsync(u => u.Id == uid && !u.IsBlocked))
        return Results.Json(new { error = "Compte bloqué par un administrateur" }, statusCode: 403);
    return await next(ctx);
}

// ---------- Modèles ----------
record AuthRequest(string? Email, string? Password);
record PasswordRequest(string? CurrentPassword, string? NewPassword);
record NoteRequest(string? Title, string? Content, string? Category);

static class Roles
{
    public const string User = "User";
    public const string Admin = "Admin";
}

static class Rules
{
    public static readonly string[] Categories = ["Perso", "Travail", "Études", "Idées"];

    public static string? ValidateNote(NoteRequest r)
    {
        if (string.IsNullOrWhiteSpace(r.Title) || r.Title.Trim().Length > 100)
            return "Titre requis (100 caractères max)";
        if (r.Content is not null && r.Content.Length > 5000)
            return "Contenu : 5000 caractères max";
        if (r.Category is not null && !Categories.Contains(r.Category))
            return "Catégorie invalide";
        return null;
    }
}

class User
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string Role { get; set; } = Roles.User;
    public bool IsBlocked { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

class Note
{
    public int Id { get; set; }
    public string Title { get; set; } = "";
    public string Content { get; set; } = "";
    public string Category { get; set; } = "Perso";
    public bool IsPinned { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public int UserId { get; set; }
}

class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Note> Notes => Set<Note>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>().HasIndex(u => u.Email).IsUnique();
        b.Entity<Note>().HasIndex(n => n.UserId);
    }
}
