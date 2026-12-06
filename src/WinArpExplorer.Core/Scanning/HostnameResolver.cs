using System.Net;
using System.Net.Sockets;

namespace WinArpExplorer.Core.Scanning;

public interface IHostnameResolver
{
    Task<string> ResolveAsync(IPAddress ipAddress, TimeSpan timeout, CancellationToken cancellationToken = default);
}

public sealed class ReverseDnsHostnameResolver : IHostnameResolver
{
    public async Task<string> ResolveAsync(IPAddress ipAddress, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);

            Task<IPHostEntry> dnsTask = Dns.GetHostEntryAsync(ipAddress.ToString(), timeoutCts.Token);
            IPHostEntry entry = await dnsTask.ConfigureAwait(false);
            string hostName = entry.HostName?.Trim() ?? string.Empty;
            if (string.Equals(hostName, ipAddress.ToString(), StringComparison.OrdinalIgnoreCase))
                return string.Empty;
            return hostName;
        }
        catch (OperationCanceledException)
        {
            return string.Empty;
        }
        catch (SocketException)
        {
            return string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
}
