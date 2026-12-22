# Build context: research/one-reading. Network is used only here, at build time.
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
ARG VERSION
WORKDIR /src
COPY dotnet/read.csproj /src/read.csproj.in
COPY dotnet/Program.cs /src/Program.cs
RUN sed "s/@VERSION@/${VERSION}/" read.csproj.in > read.csproj \
 && dotnet publish -c Release -o /out && dotnet list package --include-transitive

FROM mcr.microsoft.com/dotnet/runtime:8.0
COPY --from=build /out /app
ENV TZ=UTC DOTNET_EnableDiagnostics=0
USER 10001:10001
ENTRYPOINT ["dotnet", "/app/read.dll"]
