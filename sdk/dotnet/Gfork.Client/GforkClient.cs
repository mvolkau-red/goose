// Stage 47C: Zero-dependency .NET 8/9/10 & NativeAOT async `0x474B` binary wire client.
// Supports TCP, AF_UNIX (`UnixDomainSocketEndPoint`), and TLS (`SslStream`) with zero NuGet deps.
#nullable enable
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Gfork.Client;

public readonly record struct GforkResponse(byte Status, uint RequestId, ulong Lsn, byte[] Value);

public sealed class GforkClient : IAsyncDisposable
{
    public const ushort WireMagic = 0x474B;
    public const int ReqHdrBytes = 16;
    public const int RespHdrBytes = 20;
    public const int MaxWireKey = 65536;
    public const int MaxWireVal = 4259916;

    public const byte OpPing = 1;
    public const byte OpGet  = 2;
    public const byte OpSet  = 3;
    public const byte OpDel  = 4;
    public const byte OpIncr = 6;
    public const byte OpLsn  = 7;
    public const byte OpQuit = 8;
    public const byte OpAuth = 16;
    public const byte OpInfo = 17;

    public const byte StatusOk       = 0;
    public const byte StatusNotFound = 1;
    public const byte StatusErr      = 2;

    private readonly Socket _socket;
    private readonly Stream _stream;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly byte[] _respHdrBuf = new byte[RespHdrBytes];
    private uint _nextReqId = 1;

    private GforkClient(Socket socket, Stream stream)
    {
        _socket = socket;
        _stream = stream;
    }

    public static async Task<GforkClient> ConnectTcpAsync(string host, int port, bool useTls = false, string? tlsHost = null, CancellationToken ct = default)
    {
        var sock = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        Stream? stream = null;
        try
        {
            await sock.ConnectAsync(host, port, ct).ConfigureAwait(false);
            stream = new NetworkStream(sock, ownsSocket: false);
            if (useTls)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = ssl;
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = tlsHost ?? host }, ct).ConfigureAwait(false);
            }
            return new GforkClient(sock, stream);
        }
        catch
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            sock.Dispose();
            throw;
        }
    }

    public static async Task<GforkClient> ConnectUnixAsync(string socketPath, CancellationToken ct = default)
    {
        var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await sock.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), ct).ConfigureAwait(false);
            return new GforkClient(sock, new NetworkStream(sock, ownsSocket: false));
        }
        catch
        {
            sock.Dispose();
            throw;
        }
    }

    private static void WriteRequestFrame(byte[] dst, byte op, uint rid, ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
    {
        Span<byte> hdr = dst.AsSpan(0, ReqHdrBytes + key.Length + value.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr[0..2], WireMagic);
        hdr[2] = op;
        hdr[3] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[4..8], rid);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[8..12], (uint)key.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[12..16], (uint)value.Length);
        if (!key.IsEmpty) key.CopyTo(hdr[ReqHdrBytes..]);
        if (!value.IsEmpty) value.CopyTo(hdr[(ReqHdrBytes + key.Length)..]);
    }

    public async ValueTask<GforkResponse> CallAsync(byte op, ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> value, CancellationToken ct = default)
    {
        if (key.Length > MaxWireKey) throw new ArgumentOutOfRangeException(nameof(key), $"gfork_wire: key length {key.Length} exceeds max {MaxWireKey}");
        if (value.Length > MaxWireVal) throw new ArgumentOutOfRangeException(nameof(value), $"gfork_wire: value length {value.Length} exceeds max {MaxWireVal}");
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            uint rid = _nextReqId++;
            int total = ReqHdrBytes + key.Length + value.Length;
            byte[] rented = ArrayPool<byte>.Shared.Rent(total);
            try
            {
                WriteRequestFrame(rented, op, rid, key.Span, value.Span);
                await _stream.WriteAsync(rented.AsMemory(0, total), ct).ConfigureAwait(false);
                await _stream.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }

            await _stream.ReadExactlyAsync(_respHdrBuf.AsMemory(0, RespHdrBytes), ct).ConfigureAwait(false);
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(_respHdrBuf.AsSpan(0, 2));
            if (magic != WireMagic) throw new IOException($"gfork_wire: bad magic 0x{magic:X4}");
            byte status = _respHdrBuf[2];
            uint rRid = BinaryPrimitives.ReadUInt32LittleEndian(_respHdrBuf.AsSpan(4, 4));
            ulong lsn = BinaryPrimitives.ReadUInt64LittleEndian(_respHdrBuf.AsSpan(8, 8));
            uint vlen = BinaryPrimitives.ReadUInt32LittleEndian(_respHdrBuf.AsSpan(16, 4));
            if (vlen > MaxWireVal) throw new IOException($"gfork_wire: value length {vlen} exceeds max {MaxWireVal}");
            byte[] payload = vlen == 0 ? Array.Empty<byte>() : new byte[vlen];
            if (vlen > 0)
                await _stream.ReadExactlyAsync(payload.AsMemory(0, (int)vlen), ct).ConfigureAwait(false);
            if (rRid != rid) throw new IOException($"gfork_wire: mismatched req_id {rRid} != {rid}");
            return new GforkResponse(status, rRid, lsn, payload);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask<string> PingAsync(CancellationToken ct = default)
    {
        var r = await CallAsync(OpPing, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        return Encoding.UTF8.GetString(r.Value);
    }

    public ValueTask<GforkResponse> SetAsync(string key, ReadOnlyMemory<byte> value, CancellationToken ct = default)
        => CallAsync(OpSet, Encoding.UTF8.GetBytes(key), value, ct);

    public async ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var r = await CallAsync(OpGet, Encoding.UTF8.GetBytes(key), ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        if (r.Status == StatusOk) return r.Value;
        if (r.Status == StatusNotFound) return null;
        throw new IOException($"gfork_wire: server error ({r.Status}): {Encoding.UTF8.GetString(r.Value)}");
    }

    public ValueTask<GforkResponse> DeleteAsync(string key, CancellationToken ct = default)
        => CallAsync(OpDel, Encoding.UTF8.GetBytes(key), ReadOnlyMemory<byte>.Empty, ct);

    public ValueTask<GforkResponse> AuthAsync(string token, CancellationToken ct = default)
        => CallAsync(OpAuth, Encoding.UTF8.GetBytes(token), ReadOnlyMemory<byte>.Empty, ct);

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync().ConfigureAwait(false);
        _socket.Dispose();
        _gate.Dispose();
    }
}
