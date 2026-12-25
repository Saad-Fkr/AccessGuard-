FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY AccessGuard/AccessGuard.csproj AccessGuard/
RUN dotnet restore AccessGuard/AccessGuard.csproj

COPY AccessGuard/ AccessGuard/
RUN dotnet publish AccessGuard/AccessGuard.csproj -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

RUN mkdir -p /data && chown -R $APP_UID:$APP_UID /data

COPY --from=build /app/publish .

ENV ASPNETCORE_URLS=http://+:8080
ENV AccessGuard__DataPath=/data

EXPOSE 8080

USER $APP_UID
ENTRYPOINT ["sh", "-c", "ASPNETCORE_URLS=http://+:${PORT:-8080} exec dotnet AccessGuard.dll"]
