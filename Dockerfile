FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY AccessGuard/AccessGuard.csproj AccessGuard/
RUN dotnet restore AccessGuard/AccessGuard.csproj

COPY AccessGuard/ AccessGuard/
RUN dotnet publish AccessGuard/AccessGuard.csproj -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && python3 -m venv /opt/ml-venv \
    && /opt/ml-venv/bin/pip install --no-cache-dir \
         scikit-learn==1.9.1 numpy==2.5.4 pandas==3.1.1 joblib==1.6.0 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /data && chown -R $APP_UID:$APP_UID /data

COPY --from=build /app/publish .
COPY AccessGuard/DarktraceBundle/ /app/DarktraceBundle/

ENV ASPNETCORE_URLS=http://+:8080
ENV AccessGuard__DataPath=/data
ENV ACCESSGUARD_ML_PYTHON=/opt/ml-venv/bin/python
ENV AccessGuard__ExternalSensors__DarktraceLabPath=/app/DarktraceBundle
ENV AccessGuard__ExternalSensors__MlTimeoutSeconds=120

EXPOSE 8080

USER $APP_UID
ENTRYPOINT ["sh", "-c", "ASPNETCORE_URLS=http://+:${PORT:-8080} exec dotnet AccessGuard.dll"]
