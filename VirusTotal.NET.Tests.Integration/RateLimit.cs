using System;
using System.Threading;

namespace UnitTests
{
    /// <summary>
    /// Keeps the live tests under the VirusTotal public API limit of 4 requests a minute. Every test that
    /// calls the service waits here first, so a whole run takes about 16 seconds for each request it makes.
    /// </summary>
    internal static class RateLimit
    {
        private static readonly TimeSpan MinimumGap = TimeSpan.FromSeconds(16);
        private static readonly object Lock = new object();

        private static DateTime _lastRequestUtc = DateTime.MinValue;

        public static void Wait()
        {
            lock (Lock)
            {
                TimeSpan wait = _lastRequestUtc + MinimumGap - DateTime.UtcNow;

                if (wait > TimeSpan.Zero)
                    Thread.Sleep(wait);

                _lastRequestUtc = DateTime.UtcNow;
            }
        }
    }
}