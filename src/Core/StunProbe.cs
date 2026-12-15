using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace RouteProtect.Core;

public sealed record StunProbeResult(
    bool Ran,
    IPAddress? IPv4,
    IPAddress? IPv6,
    string Summary,
    bool LeaksDirect,
    IPAddress? DomesticIPv4 = null,
    IPAddress? GlobalIPv4 = null,
    bool CrossValidated = false);

// On-demand RFC 5389 UDP STUN reflection probe with domestic + global cross-validation.
// Never invoked automatically outside explicit diagnostics.
public static class StunProbe
{
    internal const ushort BindingRequestType = 0x0001;
    internal const ushort BindingSuccessResponseType = 0x0101;
    internal const uint MagicCookie = 0x2112A442u;
    internal const ushort AttrMappedAddress = 0x0001;
    internal const ushort AttrXorMappedAddress = 0x0020;

    private static readonly (string Host, int Port)[] DomesticServers =
    [
        ("stun.miwifi.com", 3478),
        ("stun.chat.bilibili.com", 3478)
    ];

    private static readonly (string Host, int Port)[] GlobalServers =
    [
        ("stun.cloudflare.com", 3478),
        ("stun.l.google.com", 19302)
    ];

    public static async Task<StunProbeResult> ProbeAsync(IPAddress? expectedTunnelExit, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(2200));
        var ct = deadline.Token;

        var domesticV4Task = ProbeServersAsync(DomesticServers, AddressFamily.InterNetwork, ct, token);
        var globalV4Task = ProbeServersAsync(GlobalServers, AddressFamily.InterNetwork, ct, token);
        var globalV6Task = Socket.OSSupportsIPv6
            ? ProbeServersAsync(GlobalServers, AddressFamily.InterNetworkV6, ct, token)
            : Task.FromResult<IPAddress?>(null);

        await Task.WhenAll(domesticV4Task, globalV4Task, globalV6Task);
        token.ThrowIfCancellationRequested();
        return ClassifyCrossValidated(await domesticV4Task, await globalV4Task, await globalV6Task, expectedTunnelExit);
    }

    internal static StunProbeResult Classify(IPAddress? ipv4, IPAddress? ipv6, IPAddress? expectedTunnelExit)
    {
        IPAddress? expected = NormalizeExpected(expectedTunnelExit);

        if (ipv4 is null && ipv6 is null)
            return new StunProbeResult(true, null, null,
                L10n.T(
                    "UDP STUN 探测无响应（已阻断或无直连反射），未发现直接 UDP/WebRTC 泄露。",
                    "UDP STUN probe got no response (blocked or no direct reflection); no direct UDP/WebRTC leak detected.",
                    "UDP STUN не ответил (заблокировано или нет прямого отражения); утечек UDP/WebRTC не обнаружено."), false);

        bool v4Leak = ipv4 is not null && (expected is null || !ipv4.Equals(expected));
        bool v6Leak = ipv6 is not null && (expected is null || !ipv6.Equals(expected));
        bool leaks = v4Leak || v6Leak;
        string reflected = FormatIps(ipv4, ipv6);

        if (!leaks)
            return new StunProbeResult(true, ipv4, ipv6,
                L10n.T(
                    $"UDP STUN 反射地址（{reflected}）与专用通道出口一致，未发现直连泄露。",
                    $"UDP STUN reflected address ({reflected}) matches dedicated tunnel exit; no direct leak.",
                    $"Отражённый адрес UDP STUN ({reflected}) совпадает с выходом туннеля; прямой утечки нет."), false);

        string diffZh = expected is not null ? $"，与专用通道出口（{expected}）不一致" : "";
        string diffEn = expected is not null ? $" (differs from tunnel exit {expected})" : "";
        string diffRu = expected is not null ? $" (отличается от выхода туннеля {expected})" : "";
        return new StunProbeResult(true, ipv4, ipv6,
            L10n.T(
                $"检测到直连 UDP STUN 反射公网地址（{reflected}）{diffZh}，可能存在 WebRTC/UDP 直连泄露风险。",
                $"Direct UDP STUN reflected public IP ({reflected}){diffEn} — potential WebRTC/UDP leak risk.",
                $"Обнаружено прямое отражение UDP STUN ({reflected}){diffRu} — возможна утечка WebRTC/UDP."), true);
    }

    internal static StunProbeResult ClassifyCrossValidated(
        IPAddress? domesticV4, IPAddress? globalV4, IPAddress? globalV6, IPAddress? expectedTunnelExit)
    {
        IPAddress? expected = NormalizeExpected(expectedTunnelExit);
        bool crossValidated = domesticV4 is not null && globalV4 is not null;

        if (domesticV4 is null && globalV4 is null && globalV6 is null)
        {
            return new StunProbeResult(true, null, null,
                L10n.T(
                    "国内与海外 UDP STUN 探测均无响应（UDP 已阻断或无直连反射），未发现直接 UDP/WebRTC 泄露。",
                    "Both domestic and global UDP STUN probes received no response (UDP blocked); no direct UDP/WebRTC leak.",
                    "Локальные и глобальные серверы UDP STUN не ответили (UDP заблокирован); утечек WebRTC/UDP нет."),
                false, null, null, false);
        }

        bool domesticLeak = domesticV4 is not null && (expected is null || !domesticV4.Equals(expected));
        bool globalV4Leak = globalV4 is not null && (expected is null || !globalV4.Equals(expected));
        bool globalV6Leak = globalV6 is not null && (expected is null || !globalV6.Equals(expected));

        IPAddress? primaryV4 = domesticLeak ? domesticV4 : (globalV4 ?? domesticV4);

        if (domesticLeak)
        {
            string extraZh = globalV4 is not null && !globalV4.Equals(domesticV4) ? $"；海外 STUN 反射 {globalV4}" : "";
            string v6NoteZh = globalV6 is not null ? $"；IPv6 反射 {globalV6}" : "";
            string expectedNoteZh = expected is not null ? $"，与专用通道出口（{expected}）不一致" : "";

            string extraEn = globalV4 is not null && !globalV4.Equals(domesticV4) ? $"; global STUN reflected {globalV4}" : "";
            string v6NoteEn = globalV6 is not null ? $"; IPv6 reflected {globalV6}" : "";
            string expectedNoteEn = expected is not null ? $" (differs from tunnel exit {expected})" : "";

            string extraRu = globalV4 is not null && !globalV4.Equals(domesticV4) ? $"; глобальный STUN: {globalV4}" : "";
            string v6NoteRu = globalV6 is not null ? $"; IPv6: {globalV6}" : "";
            string expectedNoteRu = expected is not null ? $" (отличается от выхода {expected})" : "";

            return new StunProbeResult(true, primaryV4, globalV6,
                L10n.T(
                    $"国内 STUN 节点反射出非代理公网地址（分流直连泄漏：IPv4 {domesticV4}{expectedNoteZh}{extraZh}{v6NoteZh}），存在明确 UDP/WebRTC 真实 IP 暴露风险。",
                    $"Domestic STUN reflected a non-proxied public IP (split-route direct leak: IPv4 {domesticV4}{expectedNoteEn}{extraEn}{v6NoteEn}) — real IP exposure via UDP/WebRTC.",
                    $"Локальный STUN отразил прямой публичный IP (утечка мимо прокси: IPv4 {domesticV4}{expectedNoteRu}{extraRu}{v6NoteRu}) — риск раскрытия реального IP через UDP/WebRTC."),
                true, domesticV4, globalV4, crossValidated);
        }

        if (globalV4Leak || globalV6Leak)
        {
            string reflected = FormatIps(globalV4 ?? domesticV4, globalV6);
            string diffZh = expected is not null ? $"，与专用通道出口（{expected}）不一致" : "";
            string diffEn = expected is not null ? $" (differs from tunnel exit {expected})" : "";
            string diffRu = expected is not null ? $" (отличается от выхода туннеля {expected})" : "";
            return new StunProbeResult(true, primaryV4, globalV6,
                L10n.T(
                    $"检测到海外 UDP STUN 反射直连公网地址（{reflected}）{diffZh}，可能存在 WebRTC/UDP 直连泄露风险。",
                    $"Global UDP STUN reflected direct public IP ({reflected}){diffEn} — potential WebRTC/UDP leak risk.",
                    $"Глобальный UDP STUN отразил прямой публичный IP ({reflected}){diffRu} — возможна утечка WebRTC/UDP."),
                true, domesticV4, globalV4, crossValidated);
        }

        string matched = FormatIps(primaryV4, globalV6);
        return new StunProbeResult(true, primaryV4, globalV6,
            crossValidated
                ? L10n.T(
                    $"国内与海外 STUN 交叉验证均反射地址（{matched}）与专用通道出口一致，UDP 经通道转发。",
                    $"Domestic & global STUN cross-validation reflected ({matched}) matching tunnel exit; UDP proxied.",
                    $"Перекрёстная проверка STUN подтвердила совпадение ({matched}) с выходом туннеля; UDP идёт через прокси.")
                : L10n.T(
                    $"UDP STUN 探测反射地址（{matched}）与专用通道出口一致，UDP 经通道转发。",
                    $"UDP STUN probe reflected ({matched}) matching tunnel exit; UDP proxied.",
                    $"Отражённый адрес UDP STUN ({matched}) совпадает с выходом туннеля; UDP идёт через прокси."),
            false, domesticV4, globalV4, crossValidated);
    }

    internal static byte[] BuildBindingRequest(ReadOnlySpan<byte> transactionId)
    {
        if (transactionId.Length != 12)
            throw new ArgumentException("STUN transaction ID must be 12 bytes.", nameof(transactionId));
        var packet = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), BindingRequestType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 0);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), MagicCookie);
        transactionId.CopyTo(packet.AsSpan(8, 12));
        return packet;
    }

    internal static bool TryParseBindingResponse(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> expectedTxId, out IPAddress? mapped)
    {
        mapped = null;
        if (expectedTxId.Length != 12 || packet.Length < 20) return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]) != BindingSuccessResponseType) return false;

        ushort messageLength = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        if ((messageLength & 3) != 0 || 20 + messageLength > packet.Length) return false;
        if (BinaryPrimitives.ReadUInt32BigEndian(packet[4..8]) != MagicCookie) return false;
        if (!packet.Slice(8, 12).SequenceEqual(expectedTxId)) return false;

        IPAddress? fallbackMapped = null;
        int offset = 20;
        int end = 20 + messageLength;
        while (offset + 4 <= end)
        {
            ushort attrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort attrLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            if (offset + attrLength > end) return false;

            ReadOnlySpan<byte> value = packet.Slice(offset, attrLength);
            if (attrType == AttrXorMappedAddress && TryDecodeAddress(value, xor: true, expectedTxId, out var xorIp))
            {
                mapped = xorIp;
                return true;
            }
            if (attrType == AttrMappedAddress && fallbackMapped is null &&
                TryDecodeAddress(value, xor: false, expectedTxId, out var plainIp))
            {
                fallbackMapped = plainIp;
            }

            int padded = (attrLength + 3) & ~3;
            if (offset + padded > end) break;
            offset += padded;
        }

        if (fallbackMapped is not null)
        {
            mapped = fallbackMapped;
            return true;
        }
        return false;
    }

    private static IPAddress? NormalizeExpected(IPAddress? expectedTunnelExit) =>
        expectedTunnelExit is { IsIPv4MappedToIPv6: true }
            ? expectedTunnelExit.MapToIPv4()
            : expectedTunnelExit;

    private static bool TryDecodeAddress(ReadOnlySpan<byte> value, bool xor, ReadOnlySpan<byte> txId, out IPAddress? ip)
    {
        ip = null;
        if (value.Length < 4) return false;
        byte family = value[1];

        if (family == 0x01)
        {
            if (value.Length != 8) return false;
            Span<byte> addr = stackalloc byte[4];
            value.Slice(4, 4).CopyTo(addr);
            if (xor)
            {
                Span<byte> cookie = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(cookie, MagicCookie);
                for (int i = 0; i < 4; ++i) addr[i] ^= cookie[i];
            }
            var candidate = new IPAddress(addr);
            if (!GuardProtocol.PublicIp(candidate)) return false;
            ip = candidate;
            return true;
        }

        if (family == 0x02)
        {
            if (value.Length != 20) return false;
            Span<byte> addr = stackalloc byte[16];
            value.Slice(4, 16).CopyTo(addr);
            if (xor)
            {
                Span<byte> mask = stackalloc byte[16];
                BinaryPrimitives.WriteUInt32BigEndian(mask[..4], MagicCookie);
                txId.CopyTo(mask[4..]);
                for (int i = 0; i < 16; ++i) addr[i] ^= mask[i];
            }
            var candidate = new IPAddress(addr);
            if (!GuardProtocol.PublicIp(candidate)) return false;
            ip = candidate;
            return true;
        }

        return false;
    }

    private static async Task<IPAddress?> ProbeServersAsync(
        (string Host, int Port)[] servers, AddressFamily family, CancellationToken deadlineToken, CancellationToken callerToken)
    {
        for (int i = 0; i < servers.Length; ++i)
        {
            if (deadlineToken.IsCancellationRequested) break;
            var (host, port) = servers[i];
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(deadlineToken);
            attemptCts.CancelAfter(i == 0 ? TimeSpan.FromMilliseconds(1050) : TimeSpan.FromMilliseconds(1050));
            try
            {
                var ip = await QueryServerAsync(host, port, family, attemptCts.Token);
                if (ip is not null) return ip;
            }
            catch (OperationCanceledException) when (callerToken.IsCancellationRequested) { throw; }
            catch { }
        }
        return null;
    }

    private static async Task<IPAddress?> QueryServerAsync(string host, int port, AddressFamily family, CancellationToken token)
    {
        var addresses = await Dns.GetHostAddressesAsync(host, family, token);
        IPAddress? target = addresses.FirstOrDefault(a => a.AddressFamily == family && GuardProtocol.PublicIp(a));
        if (target is null) return null;

        byte[] txId = new byte[12];
        RandomNumberGenerator.Fill(txId);
        byte[] request = BuildBindingRequest(txId);

        using var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        if (family == AddressFamily.InterNetworkV6)
            socket.DualMode = false;
        socket.Bind(new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0));

        var remote = new IPEndPoint(target, port);
        await socket.SendToAsync(request, SocketFlags.None, remote, token);

        byte[] buffer = new byte[512];
        EndPoint any = new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
        for (int attempt = 0; attempt < 3; ++attempt)
        {
            var received = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, token);
            if (received.RemoteEndPoint is not IPEndPoint sender ||
                !sender.Address.Equals(target) || sender.Port != port)
                continue;
            if (TryParseBindingResponse(buffer.AsSpan(0, received.ReceivedBytes), txId, out var mapped) &&
                mapped is not null && mapped.AddressFamily == family)
                return mapped;
        }
        return null;
    }

    private static string FormatIps(IPAddress? ipv4, IPAddress? ipv6) => (ipv4, ipv6) switch
    {
        ({ } a, { } b) => $"IPv4 {a} / IPv6 {b}",
        ({ } a, null) => $"IPv4 {a}",
        (null, { } b) => $"IPv6 {b}",
        _ => L10n.T("无", "None", "Нет")
    };
}
