using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class DesktopIngressCases
{
    private const string Host = "example.com";

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException($"Desktop ingress: {message}");
    }

    internal static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = timeout.Token;
        using var worker = new TcpListener(IPAddress.Loopback, 0);
        worker.Start();
        int workerPort = ((IPEndPoint)worker.LocalEndpoint).Port;
        int allowedSource = 0, lookups = 0;
        bool current = true;
        Task<byte[]> Query(string name, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Check(name == Host, "wrong TLS server name");
            Interlocked.Increment(ref lookups);
            return Task.FromResult("""
                {"Status":0,"TC":false,"Question":[{"name":"example.com","type":1}],
                 "Answer":[{"name":"example.com","type":1,"TTL":20,"data":"93.184.216.34"}]}
                """u8.ToArray());
        }

        DesktopIngressRelay Listen(int port) => new(port, workerPort, () => Volatile.Read(ref current),
            source => source == Volatile.Read(ref allowedSource), Query);

        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Host);
        request.CertificateExtensions.Add(san.Build());
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        // Schannel needs a key handle backed by the user's key provider. .NET cleans it up on disposal.
        using var cert = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pkcs12), null);

        using var first = Listen(0);
        first.Activate();
        using (var untrusted = new TcpClient(AddressFamily.InterNetwork))
        {
            await untrusted.ConnectAsync(IPAddress.Loopback, first.Port, ct);
            await ExpectClosedAsync(untrusted.GetStream(), ct);
            Check(!worker.Pending() && Volatile.Read(ref lookups) == 0, "unauthorized source reached DNS or worker");
        }

        Check(first.Snapshot("first") is { Resolutions: 0, Responses: 0, Forwarded: 0 },
            "rejected connection counted as a Desktop flow");
        await ExchangeAsync(first, revoke: true);
        Check(first.Snapshot("first") == null, "revoked listener retained data");
        Check(!first.Healthy, "revoked listener is still healthy");
        using (var blocked = new TcpClient(AddressFamily.InterNetwork))
        {
            try
            {
                await blocked.ConnectAsync(IPAddress.Loopback, first.Port, ct);
                throw new InvalidOperationException("Revoked listener accepted a new connection.");
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused) { }
        }

        Volatile.Write(ref current, true);
        using var restored = Listen(first.Port);
        restored.Activate();
        Check(restored.Snapshot("next") is { Resolutions: 0, Responses: 0 }, "old lease totals reused");
        await ExchangeAsync(restored, revoke: false);
        Check(Volatile.Read(ref lookups) == 2 && !worker.Pending(), "new lease reused stale DNS or opened extra sockets");

        async Task ExchangeAsync(DesktopIngressRelay endpoint, bool revoke)
        {
            int port = endpoint.Port;
            using var app = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
            Volatile.Write(ref allowedSource, ((IPEndPoint)app.Client.LocalEndPoint!).Port);
            await app.ConnectAsync(IPAddress.Loopback, port, ct);
            var downstream = app.GetStream();
            using var client = new SslStream(downstream, leaveInnerStreamOpen: true);
            // Trust only this test's in-memory certificate, retaining hostname verification.
            var handshake = client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = Host,
                EnabledSslProtocols = SslProtocols.Tls12,
                CertificateChainPolicy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    CustomTrustStore = { cert },
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck
                }
            }, ct);

            using var peer = await worker.AcceptTcpClientAsync(ct);
            var upstream = peer.GetStream();
            await ExpectBytesAsync(upstream, "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n"u8.ToArray(), ct);
            await upstream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), ct);
            using var server = new SslStream(upstream, leaveInnerStreamOpen: true);
            var serverHandshake = server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = cert,
                EnabledSslProtocols = SslProtocols.Tls12
            }, ct);
            var firstHandshake = await Task.WhenAny(handshake, serverHandshake).WaitAsync(ct);
            await firstHandshake;
            await Task.WhenAll(handshake, serverHandshake).WaitAsync(ct);
            Check(client.RemoteCertificate?.GetCertHashString(HashAlgorithmName.SHA256) == cert.GetCertHashString(HashAlgorithmName.SHA256),
                "relay replaced the endpoint certificate");
            var payload = RandomNumberGenerator.GetBytes(4097);
            await client.WriteAsync(payload, ct);
            await ExpectBytesAsync(server, payload, ct);
            await server.WriteAsync(payload, ct);
            await ExpectBytesAsync(client, payload, ct);
            var activity = endpoint.Snapshot("test");
            Check(activity is { Resolutions: 1, Failed: 0, Forwarded: 1, Responses: 1 },
                "DNS and response counts must be per flow, not per read");

            if (revoke)
            {
                // Keep both TLS endpoints open. Only lease expiry may terminate the relay.
                Volatile.Write(ref current, false);
                await Task.WhenAll(ExpectClosedAsync(downstream, ct), ExpectClosedAsync(upstream, ct));
            }
        }
    }

    private static async Task ExpectBytesAsync(Stream stream, byte[] expected, CancellationToken ct)
    {
        var actual = new byte[expected.Length];
        await stream.ReadExactlyAsync(actual, ct);
        Check(actual.AsSpan().SequenceEqual(expected), "CONNECT or relayed payload mismatch");
    }

    private static async Task ExpectClosedAsync(NetworkStream stream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        try { Check(await stream.ReadAsync(new byte[1], timeout.Token) == 0, "received data after rejection"); }
        catch (IOException ex) when (ex.InnerException is SocketException
            { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted }) { }
    }
}
