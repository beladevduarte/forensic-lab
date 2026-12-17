FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/ForensicLab.Api/ForensicLab.Api.csproj src/ForensicLab.Api/
RUN dotnet restore src/ForensicLab.Api/ForensicLab.Api.csproj
COPY src/ForensicLab.Api/ src/ForensicLab.Api/
RUN dotnet publish src/ForensicLab.Api/ForensicLab.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    ForensicLab__DataDir=/data
RUN mkdir /data && chown app:app /data
USER app
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["dotnet", "ForensicLab.Api.dll"]
