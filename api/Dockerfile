# ---- Étape 1 : build ----
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY SecureNotes.Api.csproj .
RUN dotnet restore
COPY . .
RUN dotnet publish -c Release -o /app --no-restore

# ---- Étape 2 : image finale légère ----
FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app .
# Sécurité : l'API ne tourne pas en root
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecureNotes.Api.dll"]
